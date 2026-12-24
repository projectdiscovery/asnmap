package runner

import (
	"os"
	"strings"
	"testing"
	"time"

	"github.com/projectdiscovery/goflags"
	"github.com/stretchr/testify/require"
)

// setStdin replaces os.Stdin with a pipe and returns the end to write to
func setStdin(t *testing.T) *os.File {
	t.Helper()
	reader, writer, err := os.Pipe()
	require.NoError(t, err)
	stdin := os.Stdin
	os.Stdin = reader
	t.Cleanup(func() {
		os.Stdin = stdin
		_ = writer.Close()
		_ = reader.Close()
	})
	return writer
}

func preparedItems(t *testing.T, options *Options) []string {
	t.Helper()
	r, err := New(options)
	require.NoError(t, err)

	done := make(chan error, 1)
	go func() { done <- r.prepareInput() }()
	select {
	case err := <-done:
		require.NoError(t, err)
	case <-time.After(3 * time.Second):
		t.Fatal("prepareInput waits for stdin")
	}
	t.Cleanup(func() { _ = r.Close() })

	var items []string
	r.hm.Scan(func(key, _ []byte) error {
		items = append(items, strings.TrimPrefix(string(key), orgPrefix))
		return nil
	})
	return items
}

func TestStdinIsNotReadWhenTargetsAreGiven(t *testing.T) {
	for name, options := range map[string]*Options{
		"asn":    {Asn: []string{"AS14421"}},
		"ip":     {Ip: []string{"AS14421"}},
		"domain": {Domain: []string{"AS14421"}},
		"org":    {Org: []string{"AS14421"}},
		"file":   {FileInput: []string{"AS14421"}},
	} {
		t.Run(name, func(t *testing.T) {
			// the pipe stays open, as if a parent process holds it
			_, err := setStdin(t).WriteString("AS5650\n")
			require.NoError(t, err)
			require.Equal(t, []string{"AS14421"}, preparedItems(t, options))
		})
	}
}

func TestStdinIsNotReadWhenTargetFlagIsEmpty(t *testing.T) {
	for _, args := range [][]string{
		{"-a", ""},
		{"-i", ""},
		{"-d", ""},
		{"-org", ""},
		{"-f", ""},
	} {
		t.Run(strings.Join(args, " "), func(t *testing.T) {
			t.Setenv("HOME", t.TempDir())
			options := &Options{}
			flagSet := goflags.NewFlagSet()
			setInputFlags(flagSet, options)
			require.NoError(t, flagSet.Parse(args...))

			// the pipe stays open, as if a parent process holds it
			_, err := setStdin(t).WriteString("AS5650\n")
			require.NoError(t, err)
			require.Empty(t, preparedItems(t, options))
		})
	}
}

func TestStdinIsReadWithoutOtherTargets(t *testing.T) {
	stdin := setStdin(t)
	_, err := stdin.WriteString("AS5650\nAS14421\n")
	require.NoError(t, err)
	require.NoError(t, stdin.Close())
	require.ElementsMatch(t, []string{"AS5650", "AS14421"}, preparedItems(t, &Options{}))
}
