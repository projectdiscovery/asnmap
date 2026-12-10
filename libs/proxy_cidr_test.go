package asnmap

import (
	"net"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestSetProxyIPv6AndAuth(t *testing.T) {
	ln, err := net.Listen("tcp", "[::1]:0")
	if err != nil {
		t.Skip("no ipv6 loopback")
	}
	defer func() { _ = ln.Close() }()
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			_ = conn.Close()
		}
	}()
	_, port, _ := net.SplitHostPort(ln.Addr().String())

	for _, proxyURL := range []string{"http://[::1]:" + port, "socks5://user:pass@[::1]:" + port} {
		client, err := NewClient()
		require.NoError(t, err)
		_, err = client.SetProxy([]string{proxyURL})
		require.NoError(t, err, proxyURL)
	}
}

func TestDefaultProxyPort(t *testing.T) {
	require.Equal(t, "80", defaultProxyPort("http"))
	require.Equal(t, "443", defaultProxyPort("https"))
	require.Equal(t, "1080", defaultProxyPort("socks5"))
}

func TestGetCIDRMalformedRanges(t *testing.T) {
	_, err := GetCIDR([]*Response{{FirstIp: "1.1.1.0", LastIp: "2001:db8::1"}})
	require.Error(t, err, "a range across address families must be an error, not a panic")
	_, err = GetCIDR([]*Response{{FirstIp: "1.1.1.0"}})
	require.Error(t, err)
	cidrs, err := GetCIDR([]*Response{{FirstIp: "1.1.1.0", LastIp: "1.1.1.255"}})
	require.NoError(t, err)
	require.Len(t, cidrs, 1)
}
