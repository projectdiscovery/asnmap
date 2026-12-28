package runner

import (
	"bufio"
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"

	asnmap "github.com/projectdiscovery/asnmap/libs"
	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/hmap/store/hybrid"
	fileutil "github.com/projectdiscovery/utils/file"
	sliceutil "github.com/projectdiscovery/utils/slice"
	syncutil "github.com/projectdiscovery/utils/sync"
)

// orgPrefix marks the names given with -org that look like a domain, an IP
// address or an ASN, so that they are still looked up as an organization. It is
// a part of the key, since the same text can also be given as another input.
const orgPrefix = "org\x00"

const (
	// maxReportedCauses caps the causes named in the error a run with nothing
	// delivered reports, so a long list of inputs stays one readable line
	maxReportedCauses = 3
	// maxRecordedCauses caps what is kept for that line
	maxRecordedCauses = 10
)

type Runner struct {
	options  *Options
	hm       *hybrid.HybridMap
	client   *asnmap.Client
	outputMu sync.Mutex
	// outcomeMu guards the three fields below, which decide whether a run that
	// printed nothing was a run that found nothing or a run whose lookups failed
	outcomeMu sync.Mutex
	delivered bool
	answers   int
	failures  int
	causes    []string
}

func New(options *Options) (*Runner, error) {
	client, err := asnmap.NewClient()
	if err != nil {
		return nil, err
	}
	return &Runner{options: options, client: client}, nil
}

func (r *Runner) Close() error {
	if r.hm != nil {
		err := r.hm.Close()
		if err != nil {
			return err
		}
	}

	return nil
}

func (r *Runner) Run() error {
	// A Runner can be reused, and each run reports only its own outcome.
	r.resetOutcome()
	if len(r.options.Proxy) > 0 {
		if proxyURL, err := r.client.SetProxy(r.options.Proxy); err != nil {
			return fmt.Errorf("could not set proxy: %s", err)
		} else {
			gologger.Info().Msgf("Using %s proxy %s", proxyURL.Scheme, proxyURL.String())
		}
	}

	var outputWriters []io.Writer
	if r.options.OutputFile != "" {
		file, err := os.Create(r.options.OutputFile)
		if err != nil {
			return err
		}
		defer func() {
			if err := file.Close(); err != nil {
				gologger.Error().Msgf("Could not close output file %s: %s\n", r.options.OutputFile, err)
			}
		}()
		outputWriters = append(outputWriters, file)
	}

	outputWriters = append(outputWriters, os.Stdout)
	r.options.Output = io.MultiWriter(outputWriters...)

	if r.options.DisplayInCSV {
		w := csv.NewWriter(r.options.Output)
		w.Comma = '|'

		for _, record := range csvHeaders {
			if err := w.Write(record); err != nil {
				return err
			}
		}
		w.Flush()
		if err := w.Error(); err != nil {
			return err
		}
	}

	if err := r.prepareInput(); err != nil {
		return err
	}

	return r.process()
}

// process looks up every input with up to Threads concurrent workers
func (r *Runner) process() error {
	wg, err := syncutil.New(syncutil.WithSize(max(r.options.Threads, 1)))
	if err != nil {
		return err
	}
	var (
		errMu      sync.Mutex
		errProcess error
	)
	r.hm.Scan(func(key, _ []byte) error {
		errMu.Lock()
		err := errProcess
		errMu.Unlock()
		// stop scheduling new inputs once a worker hit a fatal error
		if err != nil {
			return err
		}
		item, isOrg := strings.CutPrefix(string(key), orgPrefix)
		wg.Add()
		go func() {
			defer wg.Done()
			if err := r.processItem(item, isOrg); err != nil {
				errMu.Lock()
				if errProcess == nil {
					errProcess = err
				}
				errMu.Unlock()
			}
		}()
		return nil
	})
	wg.Wait()
	if errProcess != nil {
		return errProcess
	}
	return r.nothingDeliveredError()
}

// nothingDeliveredError reports a run in which every lookup failed: nothing was
// printed, so without this the exit code said the same thing as a run that
// looked and found nothing.
func (r *Runner) nothingDeliveredError() error {
	r.outcomeMu.Lock()
	defer r.outcomeMu.Unlock()
	if r.delivered || r.answers > 0 || r.failures == 0 {
		return nil
	}
	shown := r.causes
	if len(shown) > maxReportedCauses {
		shown = shown[:maxReportedCauses]
	}
	cause := strings.Join(shown, "; ")
	if r.failures > len(shown) {
		cause = fmt.Sprintf("%s; and %d more", cause, r.failures-len(shown))
	}
	if r.failures == 1 {
		return fmt.Errorf("the lookup failed and nothing was delivered: %s", cause)
	}
	return fmt.Errorf("all %d lookups failed and nothing was delivered: %s", r.failures, cause)
}

// recordFailure counts a lookup that failed for a reason other than the API
// having nothing for the input.
func (r *Runner) recordFailure(item string, err error) {
	r.outcomeMu.Lock()
	defer r.outcomeMu.Unlock()
	r.failures++
	if len(r.causes) < maxRecordedCauses {
		r.causes = append(r.causes, fmt.Sprintf("%s: %s", item, err))
	}
}

// markAnswered records that a lookup answered, whether or not the answer held
// anything: the API having nothing for an input is still an answer.
func (r *Runner) markAnswered() {
	r.outcomeMu.Lock()
	defer r.outcomeMu.Unlock()
	r.answers++
}

// resetOutcome clears the outcome of a previous run.
func (r *Runner) resetOutcome() {
	r.outcomeMu.Lock()
	defer r.outcomeMu.Unlock()
	r.delivered = false
	r.answers = 0
	r.failures = 0
	r.causes = nil
}

// recordDomainResolution records what resolving a domain meant for the run. A
// domain that cannot be resolved is a lookup that failed, the same as a request
// that never got an answer; a domain that resolved with no addresses is an
// answer with nothing in it.
func (r *Runner) recordDomainResolution(item string, resolved int, err error) {
	if err != nil {
		gologger.Error().Msgf("could not resolve %s: %v", item, err)
		r.recordFailure(item, err)
		return
	}
	if resolved == 0 {
		gologger.Verbose().Msgf("No records found for %v", item)
	}
	r.markAnswered()
}

// markDelivered records that at least one response reached the output.
func (r *Runner) markDelivered() {
	r.outcomeMu.Lock()
	defer r.outcomeMu.Unlock()
	r.delivered = true
}

func (r *Runner) processItem(item string, isOrg bool) error {
	switch {
	case !isOrg && asnmap.IdentifyInput(item) == asnmap.Domain:
		resolvedIps, err := asnmap.ResolveDomain(item, r.options.Resolvers...)
		if err != nil || len(resolvedIps) == 0 {
			r.recordDomainResolution(item, len(resolvedIps), err)
			return nil
		}

		var responses []asnmap.Response
		for _, resolvedIp := range resolvedIps {
			ls, err := r.client.GetDataWithCustomInput(resolvedIp, item)
			if errors.Is(err, asnmap.ErrUnAuthorized) {
				return err
			}
			if err != nil {
				gologger.Error().Msgf("skipping %s (%s): %s", item, resolvedIp, err)
				// The API having nothing for this input is an answer, not a
				// lookup that failed, so it does not make the run a failure.
				if errors.Is(err, asnmap.ErrNoResults) {
					r.markAnswered()
				} else {
					r.recordFailure(item, err)
				}
				continue
			}
			r.markAnswered()

			for _, l := range ls {
				if !sliceutil.Contains(responses, *l) {
					responses = append(responses, *l)
				}
			}
		}

		for _, response := range responses {
			if err := r.writeOutput([]*asnmap.Response{&response}); err != nil {
				return err
			}
		}

	default:
		var ls []*asnmap.Response
		var err error
		if isOrg {
			ls, err = r.client.GetOrgData(item)
		} else {
			ls, err = r.client.GetData(item)
		}
		if errors.Is(err, asnmap.ErrUnAuthorized) {
			return err
		}
		if err != nil {
			gologger.Error().Msgf("skipping %s: %s", item, err)
			// The API having nothing for this input is an answer, not a lookup
			// that failed, so it does not make the run a failure.
			if errors.Is(err, asnmap.ErrNoResults) {
				r.markAnswered()
			} else {
				r.recordFailure(item, err)
			}
			return nil
		}
		r.markAnswered()
		if len(ls) == 0 {
			gologger.Verbose().Msgf("No records found for %v", item)
			r.markAnswered()
			return nil
		}
		if err := r.writeOutput(ls); err != nil {
			return err
		}
	}

	return nil
}

func (r *Runner) setItem(v string) {
	item := strings.TrimSpace(v)
	if item != "" {
		_ = r.hm.Set(item, nil)
	}
}

func (r *Runner) setOrgItem(v string) {
	item := strings.TrimSpace(v)
	if item != "" && asnmap.IdentifyInput(item) != asnmap.Org {
		item = orgPrefix + item
	}
	r.setItem(item)
}

func (r *Runner) prepareInput() error {
	var err error
	r.hm, err = hybrid.New(hybrid.DefaultDiskOptions)
	if err != nil {
		return err
	}
	// stdin is read only when there is no other input: a pipe that a parent process
	// keeps open never ends, and in a shell loop stdin is the list of the loop
	if !r.options.hasTargets() && fileutil.HasStdin() {
		scanner := bufio.NewScanner(os.Stdin)
		for scanner.Scan() {
			r.setItem(scanner.Text())
		}
	}

	for _, item := range r.options.FileInput {
		r.setItem(item)
	}

	for _, item := range r.options.Asn {
		r.setItem(item)
	}

	for _, item := range r.options.Ip {
		r.setItem(item)
	}

	for _, item := range r.options.Domain {
		r.setItem(item)
	}

	for _, item := range r.options.Org {
		r.setOrgItem(item)
	}

	return nil
}
