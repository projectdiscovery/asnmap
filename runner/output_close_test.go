package runner

import (
	"os"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestRunReportsCSVHeaderWriteFailure(t *testing.T) {
	if _, err := os.Stat("/dev/full"); err != nil {
		t.Skip("requires /dev/full")
	}

	r, err := New(&Options{OutputFile: "/dev/full", DisplayInCSV: true})
	require.NoError(t, err)

	err = r.Run()
	require.Error(t, err)
	require.Contains(t, err.Error(), "no space left")
}
