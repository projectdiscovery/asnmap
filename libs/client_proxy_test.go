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
	_, err = c.setProxyFromFile(p)
	if err == nil || strings.Contains(err.Error(), "no valid proxy found") {
		t.Fatalf("expected scanner error instead of generic missing-proxy message, got %v", err)
	}
}
