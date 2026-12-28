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
	// http.TimeFormat has second granularity, so the deadline is what the parsed
	// date says, not "three seconds from now": the bounds come from the deadline
	// and from the instants around the call, so a run that crosses a whole
	// second does not fail the test.
	header := time.Now().Add(3 * time.Second).UTC().Truncate(time.Second).Format(http.TimeFormat)
	deadline, err := http.ParseTime(header)
	require.NoError(t, err)

	before := time.Now()
	wait := retryWait(header, 0)
	after := time.Now()

	require.LessOrEqual(t, wait, deadline.Sub(before), "the wait never runs past the deadline the server gave")
	require.GreaterOrEqual(t, wait, deadline.Sub(after), "and it waits for the deadline, not the one-second backoff")
	require.Greater(t, wait, time.Second, "which at this deadline is more than the backoff")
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
	var deadline time.Time
	client := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) == 1 {
			header := time.Now().Add(3 * time.Second).UTC().Truncate(time.Second).Format(http.TimeFormat)
			firstCall = time.Now()
			deadline, _ = http.ParseTime(header)
			w.Header().Set("Retry-After", header)
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		_, _ = w.Write([]byte(`[{"first_ip":"1.1.1.0","last_ip":"1.1.1.255","asn":13335,"country":"US","org":"cloudflarenet"}]`))
	})

	got, err := client.GetData("AS13335")
	require.Nil(t, err)
	require.Len(t, got, 1)
	// The lower bound comes from the deadline the server sent, less the time the
	// request itself took before the wait started.
	require.GreaterOrEqual(t, time.Since(firstCall), deadline.Sub(firstCall)-100*time.Millisecond,
		"the retry waited for the date the server gave, not the one-second backoff")
}
