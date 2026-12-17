package asnmap

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"golang.org/x/net/idna"
)

func TestIDNALongLabelRejected(t *testing.T) {
	_, err := idna.ToASCII(strings.Repeat("中", 300))
	require.Error(t, err)
}
