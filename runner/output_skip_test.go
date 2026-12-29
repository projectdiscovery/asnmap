package runner

import (
	"bytes"
	"strings"
	"testing"

	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/gologger/formatter"
	"github.com/projectdiscovery/gologger/levels"
	"github.com/projectdiscovery/gologger/writer"
	"github.com/stretchr/testify/require"

	asnmap "github.com/projectdiscovery/asnmap/libs"
)

// one malformed record must not drop the valid ones or fail the run
func TestWriteOutputSkipsMalformedRanges(t *testing.T) {
	good := &asnmap.Response{FirstIp: "1.1.1.0", LastIp: "1.1.1.255", ASN: 1, Input: "AS1"}
	bad := &asnmap.Response{FirstIp: "1.1.1.0", LastIp: "2001:db8::1", ASN: 1, Input: "AS1"}
	for name, options := range map[string]*Options{"plain": {}, "json": {DisplayInJSON: true}, "csv": {DisplayInCSV: true}} {
		t.Run(name, func(t *testing.T) {
			var out bytes.Buffer
			options.Output = &out
			r := &Runner{options: options}
			require.NoError(t, r.writeOutput([]*asnmap.Response{bad, good}))
			require.Contains(t, out.String(), "1.1.1.0/24")
		})
	}
}

// An answer that is entirely IPv6 printed nothing at all, so a run that found
// an IPv6-only range looked exactly like a run that found nothing.
func TestIPv6OnlyAnswerNamesTheFlag(t *testing.T) {
	capture := &logCapture{}
	gologger.DefaultLogger.SetMaxLevel(levels.LevelInfo)
	gologger.DefaultLogger.SetFormatter(formatter.NewCLI(true))
	gologger.DefaultLogger.SetWriter(capture)
	t.Cleanup(func() {
		gologger.DefaultLogger.SetMaxLevel(levels.LevelInfo)
		gologger.DefaultLogger.SetFormatter(formatter.NewCLI(false))
		gologger.DefaultLogger.SetWriter(writer.NewCLI())
	})

	var out bytes.Buffer
	options := &Options{}
	options.Output = &out
	r := &Runner{options: options}
	require.Nil(t, r.writeOutput([]*asnmap.Response{{
		FirstIp: "2606:4700::",
		LastIp:  "2606:4700::ffff",
		Input:   "AS13335",
		ASN:     13335,
		Org:     "cloudflarenet",
		Country: "US",
	}}))

	require.Empty(t, strings.TrimSpace(out.String()), "the default output prints no IPv6 range")
	require.Contains(t, capture.String(), "-v6", "the run says how to print them")

	// and once per run, not once per record
	before := strings.Count(capture.String(), "-v6")
	require.Nil(t, r.writeOutput([]*asnmap.Response{{
		FirstIp: "2606:4701::",
		LastIp:  "2606:4701::ffff",
		Input:   "AS13335",
		ASN:     13335,
		Org:     "cloudflarenet",
		Country: "US",
	}}))
	require.Equal(t, before, strings.Count(capture.String(), "-v6"), "the hint is printed once")
}
