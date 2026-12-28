package asnmap

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestIdentifyInput(t *testing.T) {
	tt := []struct {
		name           string
		input          string
		expectedOutput InputType
	}{
		{"IP", "10.101.101.10", IP},
		{"ASN", "AS14421", ASN},
		{"Org", "PPLINKNET", Org},
		{"Org", "AS", Org},
		{"Org", "AS-CHOOPA", Org},
		{"Top level domain", "google.com", Domain},
		{"Country level domain", "bbc.co.uk", Domain},
		{"Second level domain", "cornell.edu", Domain},
		{"Third level domain", "bigstuff.cornell.edu", Domain},
		{"Fourth level domain", "www.bass.blm.gov", Domain},
		{"Domain with number", "www.99acres.com", Domain},
	}

	for _, tc := range tt {
		t.Run(tc.name, func(t *testing.T) {
			res := IdentifyInput(tc.input)
			require.Equal(t, res, tc.expectedOutput)
		})
	}
}

func TestMapToResults(t *testing.T) {
	tt := []struct {
		name           string
		inputResponse  []*Response
		expectedOutput *Result
	}{
		{
			name: "ASN",
			inputResponse: []*Response{
				{
					FirstIp: "216.101.17.0",
					LastIp:  "216.101.17.255",
					Input:   "AS14421",
					ASN:     14421,
					Country: "US",
					Org:     "THERAVANCE"},
			},
			expectedOutput: &Result{
				Timestamp:  "",
				Input:      "AS14421",
				ASN:        "AS14421",
				ASN_org:    "THERAVANCE",
				AS_country: "US",
				AS_range:   []string{"216.101.17.0/24"},
			},
		},
	}
	for _, tc := range tt {
		t.Run(tc.name, func(t *testing.T) {
			output, err := MapToResults(tc.inputResponse)
			require.Nil(t, err)

			if len(output) == 0 {
				t.Fatalf("Expected at least one result, got none.")
			}

			// Ignoring timestamp from acutal output
			output[0].Timestamp = ""
			require.Equal(t, tc.expectedOutput, output[0])
		})
	}
}

// The input field echoes the input, and only an ASN reference gets the AS
// prefix: an organization named 360 used to be reported as input "AS360", and a
// record the API answered without an ASN was reported as AS0.
func TestMapToResultsEchoesTheInput(t *testing.T) {
	for _, tc := range []struct {
		name       string
		input      string
		asn        int
		wantInput  string
		wantNumber string
	}{
		{"organization that is a number", "360", 13335, "360", "AS13335"},
		{"asn reference as given", "AS13335", 13335, "AS13335", "AS13335"},
		{"asn id as given", "13335", 13335, "13335", "AS13335"},
		{"ip", "1.1.1.1", 13335, "1.1.1.1", "AS13335"},
		{"domain", "example.com", 13335, "example.com", "AS13335"},
		{"no asn in the answer", "360", 0, "360", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			results, err := MapToResults([]*Response{{
				FirstIp: "1.1.1.0",
				LastIp:  "1.1.1.255",
				Input:   tc.input,
				ASN:     tc.asn,
				Country: "US",
				Org:     "cloudflarenet",
			}})
			require.NoError(t, err)
			require.Len(t, results, 1)
			require.Equal(t, tc.wantInput, results[0].Input)
			require.Equal(t, tc.wantNumber, results[0].ASN)
		})
	}
}
