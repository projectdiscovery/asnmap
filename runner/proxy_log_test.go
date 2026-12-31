package runner

import (
	"bytes"
	"net"
	"sync"
	"testing"

	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/gologger/formatter"
	"github.com/projectdiscovery/gologger/levels"
	"github.com/projectdiscovery/gologger/writer"
	"github.com/stretchr/testify/require"
)

type proxyLogCapture struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (c *proxyLogCapture) Write(data []byte, _ levels.Level) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.buf.Write(data)
}

var _ writer.Writer = (*proxyLogCapture)(nil)

func TestRunnerRun_RedactsProxyCredentialsInLog(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer func() { _ = ln.Close() }()
	go func() {
		conn, acceptErr := ln.Accept()
		if acceptErr == nil {
			_ = conn.Close()
		}
	}()

	const secret = "super-secret-proxy-pass"
	opts := &Options{
		Proxy: []string{"http://alice:" + secret + "@" + ln.Addr().String()},
		// Non-empty target slice prevents Run() from reading stdin; blank entry is skipped by setItem.
		Asn: []string{" "},
	}
	r, err := New(opts)
	require.NoError(t, err)
	defer func() { _ = r.Close() }()

	capture := &proxyLogCapture{}
	gologger.DefaultLogger.SetMaxLevel(levels.LevelInfo)
	gologger.DefaultLogger.SetFormatter(formatter.NewCLI(true))
	gologger.DefaultLogger.SetWriter(capture)
	defer func() {
		gologger.DefaultLogger.SetMaxLevel(levels.LevelInfo)
		gologger.DefaultLogger.SetFormatter(formatter.NewCLI(false))
		gologger.DefaultLogger.SetWriter(writer.NewCLI())
	}()

	require.NoError(t, r.Run())
	capture.mu.Lock()
	logged := capture.buf.String()
	capture.mu.Unlock()
	require.Contains(t, logged, "Using http proxy")
	require.NotContains(t, logged, secret)
}
