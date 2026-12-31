package asnmap

import (
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestSetProxy_RejectsInvalidSchemeAndEmptyHostBeforeDial(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()

	dialed := make(chan struct{}, 1)
	go func() {
		_ = ln.(*net.TCPListener).SetDeadline(time.Now().Add(2 * time.Second))
		conn, err := ln.Accept()
		if err == nil {
			_ = conn.Close()
			dialed <- struct{}{}
		}
	}()

	c, err := NewClient()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.setProxy("ftp://" + ln.Addr().String()); err == nil || !strings.Contains(err.Error(), "invalid proxy scheme") {
		t.Fatalf("expected invalid proxy scheme error, got %v", err)
	}
	if _, err := c.setProxy("http://"); err == nil || !strings.Contains(err.Error(), "invalid proxy host") {
		t.Fatalf("expected invalid proxy host error, got %v", err)
	}
	select {
	case <-dialed:
		t.Fatal("setProxy must not dial TCP before validating scheme and host")
	case <-time.After(150 * time.Millisecond):
	}
}

func TestSetProxyFromFile_ReturnsScannerError(t *testing.T) {
	p := filepath.Join(t.TempDir(), "proxies.txt")
	data := strings.Repeat("a", 70*1024) + "\n"
	if err := os.WriteFile(p, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := NewClient()
	if err != nil {
		t.Fatal(err)
	}
	_, err = c.SetProxy([]string{p})
	if err == nil || !strings.Contains(err.Error(), "token too long") {
		t.Fatalf("expected scanner error instead of generic missing-proxy message, got %v", err)
	}
}

func TestSetProxy_WrapsLastError(t *testing.T) {
	c, err := NewClient()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.SetProxy([]string{"ftp://127.0.0.1:8080"}); err == nil || !strings.Contains(err.Error(), "invalid proxy scheme") {
		t.Fatalf("expected wrapped invalid proxy scheme error, got %v", err)
	}
	if _, err := c.SetProxy([]string{"http://"}); err == nil || !strings.Contains(err.Error(), "invalid proxy host") {
		t.Fatalf("expected wrapped invalid proxy host error, got %v", err)
	}
	if _, err := c.SetProxy(nil); err == nil || err.Error() != "no valid proxy found" {
		t.Fatalf("expected plain missing proxy error for empty list, got %v", err)
	}
}

func TestSetProxy_RedactsCredentialsInErrors(t *testing.T) {
	c, err := NewClient()
	if err != nil {
		t.Fatal(err)
	}
	const secret = "super-secret-pass"
	const userSecret = "secret-user-token"
	for _, raw := range []string{
		"http://alice:" + secret + "@:8080",
		"http://alice:" + secret + "@host:abc",
		"http://alice:" + secret + "#@host:8080",
		"http:alice:" + secret + "@proxy.example:8080",
		userSecret + ":" + secret + "@proxy.example:8080",
	} {
		_, err := c.SetProxy([]string{raw})
		if err == nil {
			t.Fatalf("expected error for %q", raw)
		}
		if strings.Contains(err.Error(), secret) || strings.Contains(err.Error(), userSecret) {
			t.Fatalf("error leaked proxy credentials for %q: %v", raw, err)
		}
	}
}
