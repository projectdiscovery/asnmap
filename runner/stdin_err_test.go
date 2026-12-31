package runner

import (
	"os"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestPrepareInput_ReturnsStdinScannerError(t *testing.T) {
	pr, pw, err := os.Pipe()
	require.NoError(t, err)
	origStdin := os.Stdin
	os.Stdin = pr
	t.Cleanup(func() {
		os.Stdin = origStdin
		_ = pr.Close()
	})

	go func() {
		_, _ = pw.WriteString(strings.Repeat("a", 70*1024) + "\n")
		_ = pw.Close()
	}()

	r, err := New(&Options{})
	require.NoError(t, err)
	t.Cleanup(func() { _ = r.Close() })

	err = r.prepareInput()
	require.Error(t, err)
	require.Contains(t, err.Error(), "token too long")
}
