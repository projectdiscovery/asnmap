package asnmap

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestGetDataSkipsNullEntries(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`[null, {"first_ip":"192.0.2.0","last_ip":"192.0.2.255","asn":64496,"country":"US","org":"example"}, null]`))
	}))
	defer srv.Close()

	u, err := generateFullURL(srv.URL)
	require.NoError(t, err)

	origKey := PDCPApiKey
	PDCPApiKey = "test-key"
	defer func() { PDCPApiKey = origKey }()

	client := &Client{url: u, http: srv.Client()}

	got, err := client.GetData("192.0.2.1")
	require.NoError(t, err)
	require.Equal(t, []*Response{
		{FirstIp: "192.0.2.0", LastIp: "192.0.2.255", Input: "192.0.2.1", ASN: 64496, Country: "US", Org: "example"},
	}, got)

	gotCustom, err := client.GetDataWithCustomInput("192.0.2.1", "example.test")
	require.NoError(t, err)
	require.Equal(t, []*Response{
		{FirstIp: "192.0.2.0", LastIp: "192.0.2.255", Input: "example.test", ASN: 64496, Country: "US", Org: "example"},
	}, gotCustom)
}

func TestGetDataAllNullEntries(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`[null]`))
	}))
	defer srv.Close()

	u, err := generateFullURL(srv.URL)
	require.NoError(t, err)

	origKey := PDCPApiKey
	PDCPApiKey = "test-key"
	defer func() { PDCPApiKey = origKey }()

	client := &Client{url: u, http: srv.Client()}
	got, err := client.GetData("192.0.2.1")
	require.NoError(t, err)
	require.Empty(t, got)
}
