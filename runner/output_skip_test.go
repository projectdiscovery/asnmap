package runner

import (
	"bytes"
	"testing"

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

// A record whose range cannot be parsed still carries an ASN, a name and a
// country. Dropping it from the structured output loses those, so it is
// reported with no range and a warning instead.
func TestStructuredOutputKeepsARecordWithoutItsRange(t *testing.T) {
	for name, options := range map[string]*Options{"json": {DisplayInJSON: true}, "csv": {DisplayInCSV: true}} {
		t.Run(name, func(t *testing.T) {
			var out bytes.Buffer
			options.Output = &out
			r := &Runner{options: options}

			require.Nil(t, r.writeOutput([]*asnmap.Response{{
				FirstIp: "not-an-ip",
				LastIp:  "also-bad",
				Input:   "AS13335",
				ASN:     13335,
				Org:     "cloudflarenet",
				Country: "US",
			}}))

			got := out.String()
			require.Contains(t, got, "cloudflarenet", "the record is reported")
			require.NotContains(t, got, "not-an-ip", "without inventing a range")
		})
	}
}
