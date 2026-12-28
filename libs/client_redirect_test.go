package asnmap

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// The PDCP key follows a redirect only to the same host or a subdomain of
// it, never to another host.
func TestMakeRequestKeepsKeyOnTheRequestHost(t *testing.T) {
	oldKey := PDCPApiKey
	PDCPApiKey = "s3cr3t"
	t.Cleanup(func() { PDCPApiKey = oldKey })

	var mu sync.Mutex
	var originKeys, otherKeys []string
	otherServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		otherKeys = append(otherKeys, r.Header.Get("X-PDCP-Key"))
		mu.Unlock()
		_, _ = w.Write([]byte("[]"))
	}))
	t.Cleanup(otherServer.Close)
	_, otherPort, err := net.SplitHostPort(otherServer.Listener.Addr().String())
	require.NoError(t, err)

	originServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		originKeys = append(originKeys, r.Header.Get("X-PDCP-Key"))
		mu.Unlock()
		switch r.URL.Path {
		case "/same":
			http.Redirect(w, r, "/done", http.StatusFound)
		case "/cross":
			http.Redirect(w, r, "http://other.test:"+otherPort+"/stolen", http.StatusFound)
		default:
			_, _ = w.Write([]byte("[]"))
		}
	}))
	t.Cleanup(originServer.Close)

	client, err := NewClient()
	require.NoError(t, err)
	dialer := &net.Dialer{Timeout: time.Second}
	client.http.Transport = &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if strings.HasPrefix(addr, "other.test:") {
				addr = otherServer.Listener.Addr().String()
			}
			return dialer.DialContext(ctx, network, addr)
		},
	}

	_, err = client.makeRequest(originServer.URL + "/same")
	require.NoError(t, err)
	_, err = client.makeRequest(originServer.URL + "/cross")
	require.NoError(t, err)

	mu.Lock()
	defer mu.Unlock()
	require.Equal(t, []string{"s3cr3t", "s3cr3t", "s3cr3t"}, originKeys, "a same-host redirect keeps the key")
	require.Equal(t, []string{""}, otherKeys, "the other host must not receive the key")
}

func TestIsDomainOrSubdomain(t *testing.T) {
	require.True(t, isDomainOrSubdomain("asn.projectdiscovery.io", "asn.projectdiscovery.io"))
	require.True(t, isDomainOrSubdomain("v2.asn.example.com", "asn.example.com"))
	require.True(t, isDomainOrSubdomain("ASN.Example.com", "asn.example.com"))
	require.False(t, isDomainOrSubdomain("example.com", "asn.example.com"))
	require.False(t, isDomainOrSubdomain("evilasn.example.com", "asn.example.com"))
	require.False(t, isDomainOrSubdomain("1.2.3.4", "2.3.4"))
	require.True(t, isDomainOrSubdomain("api.example.com.", "api.example.com"))
	require.True(t, isDomainOrSubdomain("xn--bcher-kva.example", "bücher.example"))
	require.True(t, isDomainOrSubdomain("api.bücher.example", "xn--bcher-kva.example"))
	// a zoned IPv6 address is never a subdomain, whatever its zone says
	require.False(t, isDomainOrSubdomain("2001:db8::1%.api.example.com", "api.example.com"))
	require.False(t, isDomainOrSubdomain("::1%25.api.example.com", "api.example.com"))
}

func TestCheckRedirectDropsKeyOnDowngrade(t *testing.T) {
	hop := func(from, to string) *http.Request {
		origin, err := http.NewRequest(http.MethodGet, from, nil)
		require.NoError(t, err)
		next, err := http.NewRequest(http.MethodGet, to, nil)
		require.NoError(t, err)
		next.Header.Set("X-PDCP-Key", "secret")
		require.NoError(t, checkRedirect(next, []*http.Request{origin}))
		return next
	}
	require.Empty(t, hop("https://asn.example.com/a", "http://asn.example.com/b").Header.Get("X-PDCP-Key"))
	require.Equal(t, "secret", hop("https://asn.example.com/a", "https://asn.example.com/b").Header.Get("X-PDCP-Key"))
	require.Equal(t, "secret", hop("http://asn.example.com/a", "http://asn.example.com/b").Header.Get("X-PDCP-Key"))
}

// A redirect chain that leaves the host and comes back must not carry the key
// on the way back either: that hop goes where the other host chose.
func TestCheckRedirectKeepsKeyOffAfterLeavingTheHost(t *testing.T) {
	newReq := func(u string) *http.Request {
		r, err := http.NewRequest(http.MethodGet, u, nil)
		require.NoError(t, err)
		return r
	}
	back := newReq("https://asn.example.com/chosen")
	back.Header.Set("X-PDCP-Key", "secret")
	via := []*http.Request{newReq("https://asn.example.com/a"), newReq("https://other.example/b")}
	require.NoError(t, checkRedirect(back, via))
	require.Empty(t, back.Header.Get("X-PDCP-Key"))

	stay := newReq("https://asn.example.com/c")
	stay.Header.Set("X-PDCP-Key", "secret")
	require.NoError(t, checkRedirect(stay, []*http.Request{newReq("https://asn.example.com/a"), newReq("https://v2.asn.example.com/b")}))
	require.Equal(t, "secret", stay.Header.Get("X-PDCP-Key"))
}

// A downgrade anywhere in the chain drops the key for good, also when the
// chain started on plain http: http, then https, then http again.
func TestCheckRedirectDropsKeyOnAnyDowngrade(t *testing.T) {
	run := func(chain ...string) string {
		via := make([]*http.Request, 0, len(chain)-1)
		for _, u := range chain[:len(chain)-1] {
			r, err := http.NewRequest(http.MethodGet, u, nil)
			require.NoError(t, err)
			via = append(via, r)
		}
		next, err := http.NewRequest(http.MethodGet, chain[len(chain)-1], nil)
		require.NoError(t, err)
		next.Header.Set("X-PDCP-Key", "secret")
		require.NoError(t, checkRedirect(next, via))
		return next.Header.Get("X-PDCP-Key")
	}
	require.Empty(t, run("http://asn.example.com/a", "https://asn.example.com/b", "http://asn.example.com/c"))
	require.Empty(t, run("https://asn.example.com/a", "http://asn.example.com/b", "https://asn.example.com/c"))
	require.Equal(t, "secret", run("http://asn.example.com/a", "http://asn.example.com/b"))
	require.Equal(t, "secret", run("http://asn.example.com/a", "https://asn.example.com/b"))
}
