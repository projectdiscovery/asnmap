package asnmap

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// boundedClient returns a client pointed at srv, with an API key so makeRequest
// gets past its first check.
func boundedClient(t *testing.T, srv *httptest.Server) Client {
	t.Helper()
	previous := PDCPApiKey
	PDCPApiKey = "test-key"
	t.Cleanup(func() { PDCPApiKey = previous })

	u, err := generateFullURL(srv.URL)
	require.NoError(t, err)
	return Client{url: u, http: srv.Client()}
}

// A response that never ends must not be read into memory: the client stops at
// the bound and says so.
func TestResponseBodyIsBounded(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		chunk := strings.Repeat("A", 64<<10)
		for written := 0; written <= maxResponseBodyBytes; written += len(chunk) {
			if _, err := w.Write([]byte(chunk)); err != nil {
				return
			}
		}
	}))
	defer srv.Close()

	c := boundedClient(t, srv)
	body, err := c.makeRequest(c.url.String())
	require.Error(t, err, "a body past the bound is refused")
	require.Contains(t, err.Error(), "response body exceeded")
	require.Empty(t, body)
}

// The body a bad request quotes is cut too: it is written to a log line.
func TestBadRequestBodyIsCut(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(strings.Repeat("E", 1<<20)))
	}))
	defer srv.Close()

	c := boundedClient(t, srv)
	_, err := c.makeRequest(c.url.String())
	require.Error(t, err)
	require.LessOrEqual(t, len(err.Error()), maxErrorBodyBytes+len("bad request: "),
		"the quoted body is cut at the bound")
}

// The bound is a limit, not a refusal of an ordinary answer.
func TestResponseBodyUnderTheBoundIsRead(t *testing.T) {
	const payload = `[{"input":"1.1.1.1","as_number":"13335"}]`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(payload))
	}))
	defer srv.Close()

	c := boundedClient(t, srv)
	body, err := c.makeRequest(c.url.String())
	require.NoError(t, err)
	require.Equal(t, payload, string(body))
}
