package runner

import (
	"bytes"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	asnmap "github.com/projectdiscovery/asnmap/libs"
	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/gologger/formatter"
	"github.com/projectdiscovery/gologger/levels"
	"github.com/projectdiscovery/gologger/writer"

	"github.com/stretchr/testify/require"
)

// newTestServer points the client at a local server instead of the live API
func newTestServer(t *testing.T, handler http.HandlerFunc) {
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)
	t.Setenv("SERVER_URL", srv.URL)

	apiKey := asnmap.PDCPApiKey
	asnmap.PDCPApiKey = "test"
	t.Cleanup(func() { asnmap.PDCPApiKey = apiKey })
}

func TestRunner(t *testing.T) {
	newTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		switch {
		case q.Get("ip") == "104.16.99.52":
			_, _ = w.Write([]byte(`[{"first_ip":"104.16.0.0","last_ip":"104.31.255.255","asn":13335,"country":"US","org":"cloudflarenet"}]`))
		case q.Get("asn") == "14421":
			_, _ = w.Write([]byte(`[{"first_ip":"216.101.17.0","last_ip":"216.101.17.255","asn":14421,"country":"US","org":"theravance"}]`))
		case q.Get("org") == "microsoft":
			_, _ = w.Write([]byte(`[{"first_ip":"13.64.0.0","last_ip":"13.107.255.255","asn":8075,"country":"US","org":"microsoft"}]`))
		default:
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"no results found"}`))
		}
	})

	tests := []struct {
		name     string
		options  *Options
		expected []*asnmap.Response
	}{
		{"IP", &Options{Ip: []string{"104.16.99.52"}}, []*asnmap.Response{
			{FirstIp: "104.16.0.0", LastIp: "104.31.255.255", Input: "104.16.99.52", ASN: 13335, Country: "US", Org: "cloudflarenet"},
		}},
		{"ASN", &Options{Asn: []string{"AS14421"}}, []*asnmap.Response{
			{FirstIp: "216.101.17.0", LastIp: "216.101.17.255", Input: "14421", ASN: 14421, Country: "US", Org: "theravance"},
		}},
		{"Org", &Options{Org: []string{"microsoft"}}, []*asnmap.Response{
			{FirstIp: "13.64.0.0", LastIp: "13.107.255.255", Input: "microsoft", ASN: 8075, Country: "US", Org: "microsoft"},
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var got []*asnmap.Response
			tt.options.OnResult = func(o []*asnmap.Response) { got = append(got, o...) }
			r, err := New(tt.options)
			require.Nil(t, err)
			t.Cleanup(func() { _ = r.Close() })

			require.Nil(t, r.prepareInput())
			require.Nil(t, r.process())
			require.Equal(t, tt.expected, got)
		})
	}
}

// an organization name can look like a domain or an ASN, but -org must still
// look it up as an organization
func TestOrgInputIsLookedUpAsOrg(t *testing.T) {
	for _, org := range []string{"booking.com", "360", "AS360"} {
		t.Run(org, func(t *testing.T) {
			newTestServer(t, func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Query().Get("org") != org {
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				_, _ = w.Write([]byte(`[{"first_ip":"192.0.2.0","last_ip":"192.0.2.255","asn":64496,"country":"US","org":"test"}]`))
			})

			var got []*asnmap.Response
			r, err := New(&Options{
				Org:      []string{org},
				OnResult: func(o []*asnmap.Response) { got = append(got, o...) },
			})
			require.Nil(t, err)
			t.Cleanup(func() { _ = r.Close() })

			require.Nil(t, r.prepareInput())
			require.Nil(t, r.process())
			require.Equal(t, []*asnmap.Response{
				{FirstIp: "192.0.2.0", LastIp: "192.0.2.255", Input: org, ASN: 64496, Country: "US", Org: "test"},
			}, got)
		})
	}
}

// the same text given with -org and as another input needs both lookups
func TestOrgInputIsKeptNextToSameText(t *testing.T) {
	var mu sync.Mutex
	var queries []string
	newTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		for _, param := range []string{"asn", "org"} {
			if v := r.URL.Query().Get(param); v != "" {
				queries = append(queries, param+"="+v)
			}
		}
		_, _ = w.Write([]byte("[]"))
	})

	r, err := New(&Options{
		FileInput: []string{"AS360", "example"},
		Org:       []string{"AS360", " AS360 ", "example"},
		OnResult:  func([]*asnmap.Response) {},
	})
	require.Nil(t, err)
	t.Cleanup(func() { _ = r.Close() })

	require.Nil(t, r.prepareInput())
	require.Nil(t, r.process())
	require.ElementsMatch(t, []string{"asn=360", "org=AS360", "org=example"}, queries)
}

func TestProcessForDomainInput(t *testing.T) {
	// the domain still resolves through DNS, only the API is local
	newTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`[{"first_ip":"142.250.0.0","last_ip":"142.250.82.255","asn":15169,"country":"US","org":"google"}]`))
	})

	var got []*asnmap.Response
	options := &Options{
		Domain:   []string{"google.com"},
		OnResult: func(o []*asnmap.Response) { got = append(got, o...) },
	}
	r, err := New(options)
	require.Nil(t, err)
	t.Cleanup(func() { _ = r.Close() })

	require.Nil(t, r.prepareInput())
	require.Nil(t, r.process())
	// every resolved IP maps to the same range, so it is reported once
	require.Equal(t, []*asnmap.Response{
		{FirstIp: "142.250.0.0", LastIp: "142.250.82.255", Input: "google.com", ASN: 15169, Country: "US", Org: "google"},
	}, got)
}

func TestProcessSkipsFailedInput(t *testing.T) {
	newTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("asn") == "1" {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"no results found"}`))
			return
		}
		_, _ = w.Write([]byte(`[{"first_ip":"1.1.1.0","last_ip":"1.1.1.255","asn":13335,"country":"US","org":"cloudflarenet"}]`))
	})

	var got []*asnmap.Response
	// AS1 sorts first, so a failure there must not stop AS13335
	options := &Options{
		Asn:      []string{"AS1", "AS13335"},
		OnResult: func(o []*asnmap.Response) { got = append(got, o...) },
	}
	r, err := New(options)
	require.Nil(t, err)
	defer func() { _ = r.Close() }()

	require.Nil(t, r.prepareInput())
	require.Nil(t, r.process())
	require.Len(t, got, 1)
	require.Equal(t, 13335, got[0].ASN)
}

func TestProcessConcurrent(t *testing.T) {
	var inFlight, maxInFlight atomic.Int32
	newTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		n := inFlight.Add(1)
		defer inFlight.Add(-1)
		for {
			m := maxInFlight.Load()
			if n <= m || maxInFlight.CompareAndSwap(m, n) {
				break
			}
		}
		// hold each request so overlapping ones are observable
		time.Sleep(50 * time.Millisecond)
		_, _ = fmt.Fprintf(w, `[{"first_ip":"1.1.1.0","last_ip":"1.1.1.255","asn":%s,"country":"US","org":"test"}]`, r.URL.Query().Get("asn"))
	})

	var asns []string
	for i := 1; i <= 20; i++ {
		asns = append(asns, fmt.Sprintf("AS%d", i))
	}
	var (
		mu  sync.Mutex
		got = map[int]bool{}
	)
	options := &Options{
		Asn:     asns,
		Threads: 5,
		OnResult: func(o []*asnmap.Response) {
			mu.Lock()
			defer mu.Unlock()
			for _, r := range o {
				got[r.ASN] = true
			}
		},
	}
	r, err := New(options)
	require.Nil(t, err)
	defer func() { _ = r.Close() }()

	require.Nil(t, r.prepareInput())
	require.Nil(t, r.process())
	require.Len(t, got, 20)
	require.Greater(t, maxInFlight.Load(), int32(1))
	require.LessOrEqual(t, maxInFlight.Load(), int32(5))
}

func TestSkippedInputIsReported(t *testing.T) {
	newTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("asn") == "1" {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"no results found"}`))
			return
		}
		_, _ = w.Write([]byte(`[{"first_ip":"1.1.1.0","last_ip":"1.1.1.255","asn":13335,"country":"US","org":"cloudflarenet"}]`))
	})

	capture := &logCapture{}
	gologger.DefaultLogger.SetMaxLevel(levels.LevelInfo)
	gologger.DefaultLogger.SetFormatter(formatter.NewCLI(true))
	gologger.DefaultLogger.SetWriter(capture)
	t.Cleanup(func() {
		gologger.DefaultLogger.SetMaxLevel(levels.LevelInfo)
		gologger.DefaultLogger.SetFormatter(formatter.NewCLI(false))
		gologger.DefaultLogger.SetWriter(writer.NewCLI())
	})

	options := &Options{Asn: []string{"AS1", "AS13335"}}
	r, err := New(options)
	require.Nil(t, err)
	t.Cleanup(func() { _ = r.Close() })

	require.Nil(t, r.prepareInput())
	require.Nil(t, r.process())

	logged := capture.String()
	require.Contains(t, logged, "[ERR] skipping AS1")
	require.NotContains(t, logged, "[WRN]")
}

type logCapture struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (c *logCapture) Write(data []byte, _ levels.Level) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.buf.Write(data)
}

func (c *logCapture) String() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.buf.String()
}

// A run in which every lookup failed printed nothing and exited 0, which said
// the same thing as a run that looked and found nothing.
func TestAllLookupsFailingIsReported(t *testing.T) {
	// 403 is not retried, so the test does not sit through the backoff
	newTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
	})

	var results int
	r, err := New(&Options{
		Asn:      []string{"AS1", "AS2"},
		OnResult: func(o []*asnmap.Response) { results += len(o) },
	})
	require.Nil(t, err)
	t.Cleanup(func() { _ = r.Close() })

	require.Nil(t, r.prepareInput())
	err = r.process()
	require.Error(t, err, "a run whose lookups all failed is a failure")
	require.Contains(t, err.Error(), "2 lookups failed")
	require.Contains(t, err.Error(), "403")
	require.Equal(t, 0, results, "nothing was delivered")
}

// The other side of the boundary: the API answering that it has nothing for an
// input is an answer, so a run that found nothing is a success and prints
// nothing.
func TestAllInputsWithNoResultsIsNotAFailure(t *testing.T) {
	newTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"error":"no results found"}`))
	})

	var results int
	r, err := New(&Options{
		Asn:      []string{"AS1", "AS2"},
		OnResult: func(o []*asnmap.Response) { results += len(o) },
	})
	require.Nil(t, err)
	t.Cleanup(func() { _ = r.Close() })

	require.Nil(t, r.prepareInput())
	require.Nil(t, r.process(), "an empty answer from the API is not a failed lookup")
	require.Equal(t, 0, results, "and nothing is printed")
}

// One failing lookup next to a successful one is not a failed run: the run
// delivered, and the failure was reported as it always was.
func TestOneFailingLookupAmongResultsIsNotAFailure(t *testing.T) {
	newTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("asn") == "2" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		_, _ = w.Write([]byte(`[{"first_ip":"1.1.1.0","last_ip":"1.1.1.255","asn":13335,"country":"US","org":"cloudflarenet"}]`))
	})

	var results int
	r, err := New(&Options{
		Asn:      []string{"AS1", "AS2"},
		OnResult: func(o []*asnmap.Response) { results += len(o) },
	})
	require.Nil(t, err)
	t.Cleanup(func() { _ = r.Close() })

	require.Nil(t, r.prepareInput())
	require.Nil(t, r.process())
	require.Equal(t, 1, results, "the answer that arrived is delivered")
}

// One lookup failing next to a lookup that answered "nothing" is not a failed
// run: the answer may be empty, and the API saying so is still an answer.
func TestFailureNextToAnEmptyAnswerIsNotAFailure(t *testing.T) {
	for _, tc := range []struct {
		name  string
		empty func(http.ResponseWriter)
	}{
		{"400 no results", func(w http.ResponseWriter) {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"no results found"}`))
		}},
		{"200 empty list", func(w http.ResponseWriter) {
			_, _ = w.Write([]byte(`[]`))
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			newTestServer(t, func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Query().Get("asn") == "2" {
					w.WriteHeader(http.StatusForbidden)
					return
				}
				tc.empty(w)
			})

			var results int
			r, err := New(&Options{
				Asn:      []string{"AS1", "AS2"},
				OnResult: func(o []*asnmap.Response) { results += len(o) },
			})
			require.Nil(t, err)
			t.Cleanup(func() { _ = r.Close() })

			require.Nil(t, r.prepareInput())
			require.Nil(t, r.process(), "a lookup answered, so the run is not a failure")
			require.Equal(t, 0, results)
		})
	}
}

// A Runner can be reused, and each run reports only its own outcome: a run that
// delivered must not hide the next run's failure.
func TestReusedRunnerReportsItsOwnOutcome(t *testing.T) {
	var fail atomic.Bool
	newTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		if fail.Load() {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		_, _ = w.Write([]byte(`[{"first_ip":"1.1.1.0","last_ip":"1.1.1.255","asn":13335,"country":"US","org":"cloudflarenet"}]`))
	})

	r, err := New(&Options{Asn: []string{"AS1"}, OnResult: func([]*asnmap.Response) {}})
	require.Nil(t, err)
	t.Cleanup(func() { _ = r.Close() })

	require.Nil(t, r.Run(), "the first run delivered")
	fail.Store(true)
	require.Error(t, r.Run(), "the second run reports its own failure, not the first run's success")
}

// And a failure must not survive into the next run that only found nothing.
func TestReusedRunnerForgetsAPreviousFailure(t *testing.T) {
	var noResults atomic.Bool
	newTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		if !noResults.Load() {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"error":"no results found"}`))
	})

	r, err := New(&Options{Asn: []string{"AS1"}, OnResult: func([]*asnmap.Response) {}})
	require.Nil(t, err)
	t.Cleanup(func() { _ = r.Close() })

	require.Error(t, r.Run(), "the first run failed")
	noResults.Store(true)
	require.Nil(t, r.Run(), "an empty answer is not the previous run's failure")
}

// A domain that cannot be resolved is a lookup that failed, so a run of only
// such inputs is a failure rather than a quiet success with no output.
func TestUnresolvableDomainIsAFailedLookup(t *testing.T) {
	newTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`[{"first_ip":"1.1.1.0","last_ip":"1.1.1.255","asn":13335,"country":"US","org":"cloudflarenet"}]`))
	})

	// a resolver that refuses every connection, so both the A and the AAAA
	// lookup fail and the domain cannot be resolved at all
	r, err := New(&Options{
		Domain:    []string{"example.com"},
		Resolvers: []string{"127.0.0.1:1"},
		OnResult:  func([]*asnmap.Response) {},
	})
	require.Nil(t, err)
	t.Cleanup(func() { _ = r.Close() })

	require.Nil(t, r.prepareInput())
	err = r.process()
	require.Error(t, err, "a domain that never resolved means the run delivered nothing because its lookups failed")
	require.Contains(t, err.Error(), "example.com")
}

// What a domain resolution means for the run, without needing DNS: an error is
// a failed lookup, and a domain that resolved with no addresses is an answer.
func TestDomainResolutionOutcome(t *testing.T) {
	r := &Runner{options: &Options{}}

	r.recordDomainResolution("example.com", 0, errors.New("could not resolve"))
	require.Equal(t, 1, r.failures, "a resolution error is a failed lookup")
	require.Equal(t, 0, r.answers)

	r = &Runner{options: &Options{}}
	r.recordDomainResolution("example.com", 0, nil)
	require.Equal(t, 0, r.failures, "a domain with no addresses is not a failure")
	require.Equal(t, 1, r.answers, "it is an answer with nothing in it")

	r = &Runner{options: &Options{}}
	r.recordDomainResolution("example.com", 2, nil)
	require.Equal(t, 0, r.failures)
	require.Equal(t, 1, r.answers)
}
