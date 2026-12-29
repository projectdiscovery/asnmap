package asnmap

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	url "net/url"
	"os"
	"strings"
	"time"

	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/utils/auth/pdcp"
	"github.com/projectdiscovery/utils/env"
	fileutil "github.com/projectdiscovery/utils/file"
	stringsutil "github.com/projectdiscovery/utils/strings"
	updateutils "github.com/projectdiscovery/utils/update"
	urlutil "github.com/projectdiscovery/utils/url"
	"golang.org/x/net/idna"
	"golang.org/x/net/proxy"
)

const (
	serverURL = "https://asn.projectdiscovery.io/"
	// the largest ASN responses arrive in a few seconds, so this only trips on a stalled server
	requestTimeout = 30 * time.Second
)

var (
	PDCPApiKey      = env.GetEnvOrDefault("PDCP_API_KEY", "")
	ErrUnAuthorized = errors.New("unauthorized: 401 (get free api key to configure from https://cloud.projectdiscovery.io/?ref=api_key)")
	// ErrNoResults is the API answering that it has nothing for an input. It is
	// an answer about the input, not a lookup that failed, and callers decide
	// what an empty answer means.
	ErrNoResults = errors.New("no results")
)

// noResultsError is a 400 from the API. Its message is the one the client has
// always printed for that status, and errors.Is reports it as ErrNoResults, so
// a caller can tell an answer about the input from a lookup that failed without
// the log line changing.
type noResultsError struct{ msg string }

func (e *noResultsError) Error() string { return e.msg }

func (e *noResultsError) Is(target error) bool { return target == ErrNoResults }

func init() {
	if PDCPApiKey == "" {
		pch := pdcp.PDCPCredHandler{}
		if creds, err := pch.GetCreds(); err == nil {
			PDCPApiKey = creds.APIKey
		}
	}
}

type Client struct {
	url  *url.URL
	http *http.Client
}

// generatefullURL creates the complete URL with path, scheme, and host
func generateFullURL(host string) (*url.URL, error) {
	rawURL, err := url.Parse(host)
	if err != nil {
		return nil, err
	}

	if !stringsutil.EqualFoldAny(rawURL.Scheme, "http", "https") {
		return nil, errors.New("host should start with http or https")
	}

	rawURL.Path = "api/v1/asnmap"
	return rawURL, nil
}

// If SERVER_URL env provider use that else use serverURL constant
func getURL() (*url.URL, error) {
	url := os.Getenv("SERVER_URL")
	if url == "" {
		url = serverURL
	}
	return generateFullURL(url)
}

func NewClient() (*Client, error) {
	URL, err := getURL()
	if err != nil {
		return nil, err
	}

	client := Client{
		url:  URL,
		http: &http.Client{Timeout: requestTimeout, CheckRedirect: checkRedirect},
	}
	return &client, nil
}

// checkRedirect keeps the X-PDCP-Key header on the host the request was sent
// to. net/http copies every header to a redirect target and drops only
// Authorization, Cookie and the like when the host changes, so the API key
// followed any redirect to another host. A redirect to the same host, or to a
// subdomain of it, keeps it, as net/http does for its own sensitive headers.
func checkRedirect(req *http.Request, via []*http.Request) error {
	if len(via) >= 10 {
		return errors.New("stopped after 10 redirects")
	}
	if len(via) == 0 || req.URL == nil || via[0].URL == nil {
		return nil
	}
	// drop the key on another host, and on a hop from https to plain http,
	// where it would travel in cleartext. net/http copies the first request's
	// headers to every hop, so check the whole chain: once a hop has left the
	// host or gone to plain http, a later hop that comes back still goes where
	// that hop chose.
	prev := via[0].URL
	for _, hop := range append(via[1:len(via):len(via)], req) {
		if hop.URL == nil || !staysOnHost(via[0].URL, prev, hop.URL) {
			req.Header.Del("X-PDCP-Key")
			break
		}
		prev = hop.URL
	}
	return nil
}

// staysOnHost reports whether a redirect hop from prev to next keeps to
// origin's host or a subdomain of it, without going from https to plain http.
func staysOnHost(origin, prev, next *url.URL) bool {
	if (origin.Scheme == "https" || prev.Scheme == "https") && next.Scheme != "https" {
		return false
	}
	return isDomainOrSubdomain(next.Hostname(), origin.Hostname())
}

// isDomainOrSubdomain reports whether sub is parent or a subdomain of it. An
// IP address has no subdomains.
func isDomainOrSubdomain(sub, parent string) bool {
	sub, parent = normalizeHost(sub), normalizeHost(parent)
	if sub == parent {
		return true
	}
	// net.ParseIP rejects an IPv6 address with a zone, and a zone such as
	// "::1%.api.example.com" would otherwise match by suffix, so a host with
	// ":" or "%" is never a subdomain, as in net/http
	if strings.ContainsAny(sub, ":%") || net.ParseIP(parent) != nil || net.ParseIP(sub) != nil {
		return false
	}
	return strings.HasSuffix(sub, "."+parent)
}

// normalizeHost lowercases host, drops one trailing root dot and converts an
// internationalized name to its ASCII form, so that equal names compare equal.
func normalizeHost(host string) string {
	// convert first, as net/http does before it dials: lowercasing first
	// turns U+0130 into "i", so a name net/http dials as xn--... would
	// compare equal to the request host
	if ascii, err := idna.Lookup.ToASCII(host); err == nil {
		host = ascii
	}
	return strings.TrimSuffix(strings.ToLower(host), ".")
}

// SetProxy adds a proxy to the client
func (c *Client) SetProxy(proxyList []string) (*url.URL, error) {
	var (
		proxyUrl *url.URL
		err      error
	)
	for _, p := range proxyList {
		switch {
		case fileutil.FileExists(p):
			proxyUrl, err = c.setProxyFromFile(p)
		default:
			proxyUrl, err = c.setProxy(p)
		}
		if err == nil && proxyUrl != nil {
			return proxyUrl, nil
		}
	}
	return nil, errors.New("no valid proxy found")
}

// setProxyFromFile reads the file contents and tries to set the proxy
func (c *Client) setProxyFromFile(fileName string) (*url.URL, error) {
	file, err := os.Open(fileName)
	if err != nil {
		return nil, err
	}
	defer func() { _ = file.Close() }()
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		proxy := strings.TrimSpace(scanner.Text())
		if proxy == "" {
			continue
		}
		proxyUrl, err := c.setProxy(proxy)
		if err == nil && proxyUrl != nil {
			return proxyUrl, nil
		}
	}
	return nil, fmt.Errorf("no valid proxy found in file '%s'", fileName)
}

// setProxy sets a proxy to the client
func (c *Client) setProxy(proxyString string) (*url.URL, error) {
	// parse the proxy url string
	proxyurl, err := url.Parse(proxyString)
	if err != nil {
		return nil, err
	}

	port := proxyurl.Port()
	if port == "" {
		port = defaultProxyPort(proxyurl.Scheme)
	}

	// try to connect to the proxy, JoinHostPort keeps IPv6 literals dialable
	conn, err := net.DialTimeout("tcp", net.JoinHostPort(proxyurl.Hostname(), port), time.Second*5)
	if err != nil {
		return nil, err
	}
	_ = conn.Close()

	switch proxyurl.Scheme {
	case "http", "https":
		c.http.Transport = &http.Transport{
			Proxy: http.ProxyURL(proxyurl),
		}
		return proxyurl, nil
	case "socks5":
		var auth *proxy.Auth
		if userinfo := proxyurl.User; userinfo != nil {
			auth = &proxy.Auth{User: userinfo.Username()}
			auth.Password, _ = userinfo.Password()
		}
		dialer, err := proxy.SOCKS5("tcp", net.JoinHostPort(proxyurl.Hostname(), port), auth, proxy.Direct)
		if err != nil {
			return nil, err
		}
		contextDialer, ok := dialer.(proxy.ContextDialer)
		if !ok {
			return nil, errors.New("socks5 dialer does not support DialContext")
		}
		c.http.Transport = &http.Transport{
			DialContext: contextDialer.DialContext,
		}
		return proxyurl, nil
	default:
		return nil, fmt.Errorf("invalid proxy scheme: %s", proxyurl.Scheme)
	}
}

// defaultProxyPort returns the port a proxy URL without an explicit one uses
func defaultProxyPort(scheme string) string {
	switch scheme {
	case "https":
		return "443"
	case "socks5":
		return "1080"
	default:
		return "80"
	}
}

func (c Client) makeRequest(reqURL string) ([]byte, error) {
	if c.http == nil {
		return nil, errors.New("http client is not initialized")
	}

	req, err := http.NewRequest(http.MethodGet, reqURL, nil)
	if err != nil {
		return nil, err
	}
	if PDCPApiKey == "" {
		gologger.Error().Label("asnmap-api").Msgf("missing or invalid api key (get free api key & configure it from https://cloud.projectdiscovery.io/?ref=api_key)")
		return nil, ErrUnAuthorized
	}
	req.Header.Set("X-PDCP-Key", PDCPApiKey)
	res, err := c.do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode == http.StatusUnauthorized {
		gologger.Error().Msgf("missing or invalid api key (get free api key & configure it from https://cloud.projectdiscovery.io/?ref=api_key)")
		return nil, ErrUnAuthorized
	}

	if res.StatusCode == http.StatusBadRequest {
		body, _ := io.ReadAll(res.Body)
		bodyStr := strings.TrimSpace(string(body))
		// The API answers a 400 when it has nothing for an input, or when the
		// input is not something it can look up. Both are answers about the
		// input rather than a lookup that failed, so they carry the sentinel and
		// the runner can keep a run that found nothing apart from a run whose
		// lookups failed.
		return nil, &noResultsError{msg: fmt.Sprintf("bad request: %s", bodyStr)}
	}

	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("unexpected status: %s", res.Status)
	}

	resBody, err := io.ReadAll(res.Body)
	if err != nil {
		return nil, err
	}
	return resBody, nil
}

func (c Client) GetDataWithCustomInput(inputToQuery, inputToUseInResponse string) ([]*Response, error) {
	results, err := c.GetData(inputToQuery)
	if err != nil {
		return nil, err
	}
	for _, result := range results {
		result.Input = inputToUseInResponse
	}
	return results, nil
}

func (c Client) GetData(input string, medatadas ...string) ([]*Response, error) {
	return c.getData(input, IdentifyInput(input))
}

// GetOrgData looks up input as an organization name, even if it looks like
// a domain, an IP address or an ASN
func (c Client) GetOrgData(input string) ([]*Response, error) {
	return c.getData(input, Org)
}

func (c Client) getData(input string, inputType InputType) ([]*Response, error) {
	inputToStore := input
	params := urlutil.NewOrderedParams()
	switch inputType {
	case ASN:
		inputToStore = strings.TrimPrefix(strings.ToLower(input), "as")
		params.Add("asn", inputToStore)
	case ASNID:
		params.Add("asn", input)
	case IP:
		params.Add("ip", input)
	case Org:
		params.Add("org", input)
	case Unknown:
		return nil, errors.New("unknown type")
	}

	params.Decode(updateutils.GetpdtmParams(Version))

	// copy so concurrent calls don't share the query
	reqURL := *c.url
	reqURL.RawQuery = params.Encode()

	resp, err := c.makeRequest(reqURL.String())
	if err != nil {
		return nil, err
	}

	results := []*Response{}
	err = json.Unmarshal(resp, &results)
	if err != nil {
		return nil, err
	}

	// drop null entries and insert original input in all remaining responses
	filtered := results[:0]
	for _, result := range results {
		if result == nil {
			continue
		}
		result.Input = inputToStore
		filtered = append(filtered, result)
	}

	return filtered, nil
}
