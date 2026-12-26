package runner

import (
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/projectdiscovery/goflags"
	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/gologger/formatter"
	"github.com/projectdiscovery/gologger/levels"
	"github.com/projectdiscovery/gologger/writer"
	"github.com/stretchr/testify/require"
)

func TestValidateASNInput(t *testing.T) {
	for _, asn := range []string{"AS13335", "as13335", "13335"} {
		options := &Options{Asn: []string{asn}}
		require.NoError(t, options.validateOptions(), asn)
	}
	for _, asn := range []string{"ASX", "google", "AS"} {
		options := &Options{Asn: []string{asn}}
		require.Error(t, options.validateOptions(), asn)
	}
}

func TestOrgFlagReadsFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "orgs.txt")
	err := os.WriteFile(path, []byte("Google, Inc\n\n# comment\nCloudflare\n"), 0o644)
	require.NoError(t, err)

	options := parseInputFlags(t, "-org", path)
	require.Equal(t, goflags.StringSlice{"Google, Inc", "Cloudflare"}, options.Org)

	inline := parseInputFlags(t, "-org", "Google, Inc")
	require.Equal(t, goflags.StringSlice{"Google, Inc"}, inline.Org)
}

type captureWriter struct{ lines []string }

func (w *captureWriter) Write(data []byte, _ levels.Level) {
	w.lines = append(w.lines, string(data))
}

func TestConfigFileSetsLogLevel(t *testing.T) {
	// keep the default config and the credentials of the user out of the test
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, ".config"))

	args := os.Args
	capture := &captureWriter{}
	gologger.DefaultLogger.SetFormatter(formatter.NewCLI(true))
	gologger.DefaultLogger.SetWriter(capture)
	t.Cleanup(func() {
		os.Args = args
		cfgFile = ""
		gologger.DefaultLogger.SetMaxLevel(levels.LevelInfo)
		gologger.DefaultLogger.SetFormatter(formatter.NewCLI(false))
		gologger.DefaultLogger.SetWriter(writer.NewCLI())
	})

	parse := func(config string) {
		path := filepath.Join(t.TempDir(), "config.yaml")
		require.NoError(t, os.WriteFile(path, []byte(config), 0o600))
		capture.lines = nil
		cfgFile = ""
		gologger.DefaultLogger.SetMaxLevel(levels.LevelInfo)
		os.Args = []string{"asnmap", "-config", path, "-duc", "-a", "AS13335"}
		ParseOptions()
		gologger.Info().Msg("info message")
		gologger.Verbose().Msg("verbose message")
	}

	parse("silent: true\n")
	require.Empty(t, capture.lines)

	parse("verbose: true\n")
	require.Contains(t, strings.Join(capture.lines, "\n"), "verbose message")
}

func parseInputFlags(t *testing.T, args ...string) *Options {
	t.Helper()
	options := &Options{}
	flagSet := goflags.NewFlagSet()
	flagSet.CommandLine = flag.NewFlagSet("asnmap", flag.ContinueOnError)
	setInputFlags(flagSet, options)
	require.NoError(t, flagSet.CommandLine.Parse(args))
	return options
}
