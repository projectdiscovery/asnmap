package asnmap

import (
	"net"
	"testing"

	"github.com/miekg/dns"
	"github.com/stretchr/testify/require"
)

// startFakeDNS starts a local UDP DNS server. Questions of a type listed in
// broken get a malformed reply; A and AAAA questions otherwise get one answer.
func startFakeDNS(t *testing.T, broken map[uint16]bool) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	srv := &dns.Server{PacketConn: pc, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		q := r.Question[0]
		if broken[q.Qtype] {
			_, _ = w.Write([]byte{0xff, 0xff, 0xff})
			return
		}
		m := new(dns.Msg)
		m.SetReply(r)
		switch q.Qtype {
		case dns.TypeA:
			m.Answer = append(m.Answer, &dns.A{Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.ParseIP("192.0.2.1")})
		case dns.TypeAAAA:
			m.Answer = append(m.Answer, &dns.AAAA{Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: 60}, AAAA: net.ParseIP("2001:db8::1")})
		}
		_ = w.WriteMsg(m)
	})}
	started := make(chan struct{})
	srv.NotifyStartedFunc = func() { close(started) }
	go func() { _ = srv.ActivateAndServe() }()
	<-started
	t.Cleanup(func() { _ = srv.Shutdown() })
	return pc.LocalAddr().String()
}

func TestResolveDomainPartialFailure(t *testing.T) {
	t.Run("AAAA lookup fails, A records are kept", func(t *testing.T) {
		addr := startFakeDNS(t, map[uint16]bool{dns.TypeAAAA: true})
		got, err := ResolveDomain("example.test", addr)
		require.NoError(t, err)
		require.Equal(t, []string{"192.0.2.1"}, got)
	})
	t.Run("A lookup fails, AAAA records are still tried and kept", func(t *testing.T) {
		addr := startFakeDNS(t, map[uint16]bool{dns.TypeA: true})
		got, err := ResolveDomain("example.test", addr)
		require.NoError(t, err)
		require.Equal(t, []string{"2001:db8::1"}, got)
	})
	t.Run("both lookups fail, an error is returned", func(t *testing.T) {
		addr := startFakeDNS(t, map[uint16]bool{dns.TypeA: true, dns.TypeAAAA: true})
		got, err := ResolveDomain("example.test", addr)
		require.Error(t, err)
		require.Empty(t, got)
	})
	t.Run("both succeed", func(t *testing.T) {
		addr := startFakeDNS(t, nil)
		got, err := ResolveDomain("example.test", addr)
		require.NoError(t, err)
		require.Equal(t, []string{"192.0.2.1", "2001:db8::1"}, got)
	})
}
