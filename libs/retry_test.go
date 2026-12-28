package asnmap

import (
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func newTestClient(t *testing.T, handler http.HandlerFunc) *Client {
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)
	t.Setenv("SERVER_URL", srv.URL)

	apiKey := PDCPApiKey
	PDCPApiKey = "test"
	t.Cleanup(func() { PDCPApiKey = apiKey })

	client, err := NewClient()
	require.Nil(t, err)
	return client
}

func TestRetryOnRateLimit(t *testing.T) {
	var calls atomic.Int32
	client := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) <= 2 {
			w.Header().Set("Retry-After", "0")
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		_, _ = w.Write([]byte(`[{"first_ip":"1.1.1.0","last_ip":"1.1.1.255","asn":13335,"country":"US","org":"cloudflarenet"}]`))
	})

	got, err := client.GetData("AS13335")
	require.Nil(t, err)
	require.Len(t, got, 1)
	require.Equal(t, int32(3), calls.Load())
}

func TestRetryGivesUp(t *testing.T) {
	var calls atomic.Int32
	client := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.Header().Set("Retry-After", "0")
		w.WriteHeader(http.StatusServiceUnavailable)
	})

	_, err := client.GetData("AS13335")
	require.ErrorContains(t, err, "503")
	require.Equal(t, int32(maxRetries+1), calls.Load())
}

func TestUnexpectedStatusIsClear(t *testing.T) {
	client := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte("<html>forbidden</html>"))
	})

	_, err := client.GetData("AS13335")
	require.ErrorContains(t, err, "403")
	require.NotContains(t, err.Error(), "invalid character")
}

func TestRetryWait(t *testing.T) {
	require.Equal(t, time.Second, retryWait("", 0))
	require.Equal(t, 4*time.Second, retryWait("", 2))
	require.Equal(t, 2*time.Second, retryWait("soon", 1))
	require.Equal(t, 5*time.Second, retryWait("5", 0))
	require.Equal(t, maxRetryWait, retryWait("3600", 0))
}

// Retry-After may be an HTTP date, and a server that sends one is telling the
// client when it may come back. Reading only delta-seconds ignored the date and
// retried after the backoff instead, before the moment the server asked for.
func TestRetryWaitHonoursAnHTTPDate(t *testing.T) {
	// http.TimeFormat has second granularity, so a date two seconds ahead is
	// between one and two seconds of waiting.
	when := time.Now().Add(3 * time.Second)
	wait := retryWait(when.UTC().Format(http.TimeFormat), 0)
	require.GreaterOrEqual(t, wait, 2*time.Second, "the date is honoured, not replaced by the one-second backoff")
	require.LessOrEqual(t, wait, 3*time.Second)
}

// A date far in the future is still capped, so one misbehaving server cannot
// stall the run.
func TestRetryWaitCapsAFarFutureDate(t *testing.T) {
	when := time.Now().Add(10 * time.Minute)
	require.Equal(t, maxRetryWait, retryWait(when.UTC().Format(http.TimeFormat), 0))
}

// The end-to-end shape: a rate limit with a date a second ahead is waited out
// rather than retried after the backoff.
func TestRetryOnRateLimitWithAnHTTPDate(t *testing.T) {
	var calls atomic.Int32
	var firstCall time.Time
	client := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) == 1 {
			firstCall = time.Now()
			w.Header().Set("Retry-After", time.Now().Add(3*time.Second).UTC().Format(http.TimeFormat))
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		_, _ = w.Write([]byte(`[{"first_ip":"1.1.1.0","last_ip":"1.1.1.255","asn":13335,"country":"US","org":"cloudflarenet"}]`))
	})

	got, err := client.GetData("AS13335")
	require.Nil(t, err)
	require.Len(t, got, 1)
	require.GreaterOrEqual(t, time.Since(firstCall), 2*time.Second,
		"the retry waited for the date the server gave, not the one-second backoff")
}
