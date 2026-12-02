package asnmap

import (
	"context"
	"encoding/binary"
	"net"
	"net/http"
	"testing"
	"time"
)

// socks5AuthServer is a minimal SOCKS5 server that requires
// username/password authentication (RFC 1929) and accepts any CONNECT.
type socks5AuthServer struct {
	ln       net.Listener
	user     string
	password string
}

func newSocks5AuthServer(t *testing.T, user, password string) *socks5AuthServer {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("could not listen: %v", err)
	}
	s := &socks5AuthServer{ln: ln, user: user, password: password}
	go s.serve()
	return s
}

func (s *socks5AuthServer) Close() { _ = s.ln.Close() }

func (s *socks5AuthServer) serve() {
	for {
		conn, err := s.ln.Accept()
		if err != nil {
			return
		}
		go s.handle(conn)
	}
}

func (s *socks5AuthServer) handle(conn net.Conn) {
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))

	// greeting: VER NMETHODS METHODS...
	head := make([]byte, 2)
	if _, err := io_ReadFull(conn, head); err != nil || head[0] != 0x05 {
		return
	}
	methods := make([]byte, int(head[1]))
	if _, err := io_ReadFull(conn, methods); err != nil {
		return
	}
	offered := false
	for _, m := range methods {
		if m == 0x02 {
			offered = true
		}
	}
	if !offered {
		// no acceptable methods
		_, _ = conn.Write([]byte{0x05, 0xFF})
		return
	}
	// choose username/password auth
	if _, err := conn.Write([]byte{0x05, 0x02}); err != nil {
		return
	}

	// auth subnegotiation: VER ULEN UNAME PLEN PASSWD
	ver := make([]byte, 2)
	if _, err := io_ReadFull(conn, ver); err != nil {
		return
	}
	ulen := int(ver[1])
	ubuf := make([]byte, ulen+1)
	if _, err := io_ReadFull(conn, ubuf); err != nil {
		return
	}
	plen := int(ubuf[ulen])
	pbuf := make([]byte, plen)
	if _, err := io_ReadFull(conn, pbuf); err != nil {
		return
	}
	if string(ubuf[:ulen]) != s.user || string(pbuf) != s.password {
		_, _ = conn.Write([]byte{0x01, 0x01}) // failure
		return
	}
	if _, err := conn.Write([]byte{0x01, 0x00}); err != nil { // success
		return
	}

	// CONNECT request: VER CMD RSV ATYP DST.ADDR DST.PORT
	req := make([]byte, 4)
	if _, err := io_ReadFull(conn, req); err != nil || req[0] != 0x05 {
		return
	}
	var skip int
	switch req[3] {
	case 0x01:
		skip = 4
	case 0x04:
		skip = 16
	case 0x03:
		lb := make([]byte, 1)
		if _, err := io_ReadFull(conn, lb); err != nil {
			return
		}
		skip = int(lb[0])
	default:
		return
	}
	if _, err := io_ReadFull(conn, make([]byte, skip+2)); err != nil {
		return
	}
	// success reply: VER REP RSV ATYP BND.ADDR BND.PORT
	reply := []byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0}
	binary.BigEndian.PutUint16(reply[8:], 8080)
	_, _ = conn.Write(reply)
}

func io_ReadFull(conn net.Conn, buf []byte) (int, error) {
	total := 0
	for total < len(buf) {
		n, err := conn.Read(buf[total:])
		total += n
		if err != nil {
			return total, err
		}
	}
	return total, nil
}

func TestSetProxySocks5Auth(t *testing.T) {
	server := newSocks5AuthServer(t, "scanuser", "scanpass")
	defer server.Close()

	c := &Client{http: &http.Client{Timeout: 5 * time.Second}}
	if _, err := c.setProxy("socks5://scanuser:scanpass@" + server.ln.Addr().String()); err != nil {
		t.Fatalf("setProxy: %v", err)
	}

	transport, ok := c.http.Transport.(*http.Transport)
	if !ok || transport.DialContext == nil {
		t.Fatalf("socks5 proxy did not configure a DialContext transport")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := transport.DialContext(ctx, "tcp", "93.184.216.34:80")
	if err != nil {
		t.Fatalf("dial through authenticated socks5 proxy: %v", err)
	}
	_ = conn.Close()
}
