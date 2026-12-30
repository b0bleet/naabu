package main

import (
	"context"
	"encoding/json"
	"os"
	"os/signal"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/logrusorgru/aurora"
	_ "github.com/projectdiscovery/fdmax/autofdmax"
	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/naabu/v2/internal/pdcp"
	"github.com/projectdiscovery/naabu/v2/pkg/port"
	"github.com/projectdiscovery/naabu/v2/pkg/protocol"
	"github.com/projectdiscovery/naabu/v2/pkg/result"
	"github.com/projectdiscovery/naabu/v2/pkg/runner"
	pdcpauth "github.com/projectdiscovery/utils/auth/pdcp"
)

const (
	// shutdownWaitTimeout is how long an interrupted enumeration is given to stop
	shutdownWaitTimeout = 5 * time.Second
	// shutdownLogTimeout is how long each message can delay the exit
	shutdownLogTimeout = 250 * time.Millisecond
	// shutdownBlockedTimeout is how long the results are given to be shown once a message
	// has already been waiting for shutdownLogTimeout
	shutdownBlockedTimeout = time.Second
)

func main() {
	// Parse the command line flags and read config files
	options := runner.ParseOptions()

	// validation for local results file upload
	if options.AssetFileUpload != "" {
		_ = setupOptionalAssetUpload(options)
		file, err := os.Open(options.AssetFileUpload)
		if err != nil {
			gologger.Fatal().Msgf("Could not open file: %s\n", err)
		}
		defer func() {
			if err := file.Close(); err != nil {
				gologger.Error().Msgf("Could not close file: %s\n", err)
			}
		}()
		dec := json.NewDecoder(file)
		for dec.More() {
			var r runner.Result
			err := dec.Decode(&r)
			if err != nil {
				gologger.Fatal().Msgf("Could not decode jsonl file: %s\n", err)
			}
			service := &port.Service{
				DeviceType:  r.DeviceType,
				ExtraInfo:   r.ExtraInfo,
				HighVersion: r.HighVersion,
				Hostname:    r.Hostname,
				LowVersion:  r.LowVersion,
				Method:      r.Method,
				Name:        r.Name,
				OSType:      r.OSType,
				Product:     r.Product,
				Proto:       r.Proto,
				RPCNum:      r.RPCNum,
				ServiceFP:   r.ServiceFP,
				Tunnel:      r.Tunnel,
				Version:     r.Version,
				Confidence:  r.Confidence,
			}
			options.OnResult(&result.HostResult{
				Host: r.Host,
				IP:   r.IP,
				Ports: []*port.Port{
					{
						Port:     r.Port,
						Protocol: protocol.ParseProtocol(r.Protocol),
						TLS:      r.TLS,
						Service:  service,
					},
				},
			})
		}
		options.OnClose()
		return
	}

	// setup optional asset upload
	_ = setupOptionalAssetUpload(options)

	naabuRunner, err := runner.NewRunner(options)
	if err != nil {
		gologger.Fatal().Msgf("Could not create runner: %s\n", err)
	}

	// Setup context with cancelation
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Setup signal handling
	c := make(chan os.Signal, 1)
	signal.Notify(c, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(c)

	// Once interrupted, the default behavior of the signals is restored: another one
	// terminates the process right away, without waiting for the cleanup.
	interrupt := func() {
		signal.Stop(c)
		cancel()
	}
	onInterrupt := func(stopped bool) {
		interruptCleanup(stopped, options, naabuRunner)
	}

	// Start enumeration
	err, interrupted := runWithSignalHandler(ctx, interrupt, c, shutdownWaitTimeout, naabuRunner.RunEnumeration, onInterrupt, os.Exit, naabuRunner.OutputProgress)
	// Nobody handles the signals anymore, they must be able to interrupt what follows
	signal.Stop(c)
	if interrupted {
		return
	}
	if err != nil {
		gologger.Fatal().Msgf("Could not run enumeration: %s\n", err)
	}

	defer func() {
		if err := naabuRunner.Close(); err != nil {
			gologger.Error().Msgf("Couldn't close runner: %s\n", err)
		}
		// On successful execution, cleanup resume config if needed
		if options.ResumeCfg != nil {
			options.ResumeCfg.CleanupResumeConfig()
		}
	}()
}

// pendingLogs is how many calls to logBounded were not able to log yet
var pendingLogs atomic.Int64

// logBounded calls fn, which logs something, and waits for it to return for up to limit.
// That takes forever if the logs are blocked, as nobody is reading them anymore.
func logBounded(limit time.Duration, fn func()) {
	pendingLogs.Add(1)
	runBounded(limit, func() {
		defer pendingLogs.Add(-1)
		fn()
	})
}

// runBounded calls fn and waits for it to return for up to limit, then it's left running
// in background. It returns whether it completed.
func runBounded(limit time.Duration, fn func()) bool {
	done := make(chan struct{})
	go func() {
		defer close(done)
		fn()
	}()

	timer := time.NewTimer(limit)
	defer timer.Stop()
	select {
	case <-done:
		return true
	case <-timer.C:
		return false
	}
}

// runUntilStalled calls fn and waits for it to return for as long as it takes, unless the
// value returned by progress stays the same for stallLimit: then fn is left running in
// background. It returns whether it completed.
func runUntilStalled(stallLimit time.Duration, progress func() int64, fn func()) bool {
	done := make(chan struct{})
	go func() {
		defer close(done)
		fn()
	}()
	return waitUntilStalled(done, stallLimit, progress)
}

// waitUntilStalled waits for done to be closed for as long as it takes, unless the value
// returned by progress stays the same for stallLimit. Without progress, which can be nil, it
// waits for up to stallLimit overall. It returns whether done was closed.
func waitUntilStalled(done <-chan struct{}, stallLimit time.Duration, progress func() int64) bool {
	// select picks randomly when both are ready, it might have been closed at the same time
	isDone := func() bool {
		select {
		case <-done:
			return true
		default:
			return false
		}
	}

	if progress == nil {
		timer := time.NewTimer(stallLimit)
		defer timer.Stop()
		select {
		case <-done:
			return true
		case <-timer.C:
			return isDone()
		}
	}

	lastProgress, lastActivity := progress(), time.Now()
	pollInterval := max(min(stallLimit/4, 50*time.Millisecond), time.Millisecond)
	ticker := time.NewTicker(pollInterval)
	defer ticker.Stop()
	for {
		select {
		case <-done:
			return true
		case <-ticker.C:
		}

		if current := progress(); current != lastProgress {
			lastProgress, lastActivity = current, time.Now()
			continue
		}
		if time.Since(lastActivity) >= stallLimit {
			return isDone()
		}
	}
}

// showPartialResults shows the results of an interrupted enumeration and returns whether
// it's done. That takes as long as needed, since the output file is only written at the end:
// they are only given up once there is no progress for limit. OnResult and the output file
// might take forever, and so do the logs, that might get blocked in the meantime. If they
// already are it's hopeless, as the results are shown in the same way: they are not given
// more than shutdownBlockedTimeout without any progress.
func showPartialResults(naabuRunner *runner.Runner, limit time.Duration) bool {
	if pendingLogs.Load() > 0 {
		limit = min(limit, shutdownBlockedTimeout)
	}
	return runUntilStalled(limit, naabuRunner.OutputProgress, naabuRunner.ShowScanResultOnExit)
}

// interruptCleanup shows the results found so far by an interrupted enumeration, saves
// its progress and closes the runner. If the enumeration didn't stop it's still using
// the runner: the results are not shown and only its temporary file is removed. The same
// applies if showing the results doesn't make any progress for shutdownWaitTimeout, or
// showLimit if specified.
//
// A resumed scan doesn't report the ports found by the interrupted one. If they were
// not reported by the latter either, the progress is discarded: they would be lost.
// Regardless of the progress, an output file that was not written is always logged.
func interruptCleanup(stopped bool, options *runner.Options, naabuRunner *runner.Runner, showLimit ...time.Duration) {
	if stopped && naabuRunner != nil {
		limit := shutdownWaitTimeout
		if len(showLimit) > 0 {
			limit = showLimit[0]
		}
		stopped = showPartialResults(naabuRunner, limit)
	}

	startOver := !stopped || (naabuRunner != nil && !naabuRunner.ResultsReported())
	outputMissing := startOver && options != nil && options.Output != ""

	// Try to save resume config if needed, it can be used concurrently
	if options != nil && options.ResumeCfg != nil && options.ResumeCfg.ShouldSaveResume() {
		resumeCfg := options.ResumeCfg
		if startOver {
			resumeCfg = runner.NewResumeCfg()
		}
		logBounded(shutdownLogTimeout, func() {
			if outputMissing {
				gologger.Error().Msgf("The results were not written to %s, the scan will start over once resumed\n", options.Output)
			} else if startOver {
				gologger.Info().Msgf("The results were not reported, the scan will start over once resumed\n")
			}
			gologger.Info().Msgf("Creating resume file: %s\n", runner.DefaultResumeFilePath())
		})
		if err := resumeCfg.SaveResumeConfig(); err != nil {
			logBounded(shutdownLogTimeout, func() {
				gologger.Error().Msgf("Couldn't create resume file: %s\n", err)
			})
		}
	} else if outputMissing { // there is nothing to resume
		logBounded(shutdownLogTimeout, func() {
			gologger.Error().Msgf("The results were not written to %s\n", options.Output)
		})
	}

	if naabuRunner == nil {
		return
	}

	if !stopped {
		if err := naabuRunner.CleanupTargetsFile(); err != nil {
			logBounded(shutdownLogTimeout, func() {
				gologger.Error().Msgf("Couldn't remove the temporary file with the targets: %s\n", err)
			})
		}
		return
	}

	if err := naabuRunner.Close(); err != nil {
		logBounded(shutdownLogTimeout, func() {
			gologger.Error().Msgf("Couldn't close runner: %s\n", err)
		})
	}
}

// runWithSignalHandler runs the enumeration until it completes, returning its
// error, or until a signal is received. In the latter case the enumeration is
// cancelled and given up to timeout to stop, then onInterrupt is called, with
// whether it did, followed by exit. It only returns that the enumeration was
// interrupted if exit does, as in the tests.
//
// The enumeration might have been reporting its results already, which nobody else can do
// and takes as long as needed. If progress is specified, the timeout starts over each time
// the value it returns changes: it must stay the same unless the results are being reported,
// or a scan that is stuck would never be given up.
//
// Closing sigCh means that no signals will be received, the enumeration goes on.
//
// The outcome is decided here, by a single goroutine, and ctx is only cancelled
// after a signal was chosen: an enumeration that returns because of that can't be
// mistaken for one that completed.
func runWithSignalHandler(
	ctx context.Context,
	cancel context.CancelFunc,
	sigCh <-chan os.Signal,
	timeout time.Duration,
	run func(context.Context) error,
	onInterrupt func(stopped bool),
	exit func(int),
	progress ...func() int64,
) (err error, interrupted bool) {
	var runErr error // only read once enumDone is closed
	enumDone := make(chan struct{})
	go func() {
		defer close(enumDone)
		runErr = run(ctx)
	}()

	var sig os.Signal
	select {
	case <-enumDone:
		return runErr, false
	case received, ok := <-sigCh:
		if !ok {
			<-enumDone
			return runErr, false
		}
		sig = received
	}

	// select picks randomly when both are ready: if the enumeration completed, its
	// results were already handled and the signal came too late
	select {
	case <-enumDone:
		return runErr, false
	default:
	}

	// Cancel context to stop ongoing tasks. Nothing is logged until the wait is over, as
	// that blocks if nobody is reading the logs: it must delay neither of them, nor prevent
	// the process from exiting.
	cancel()

	var outputProgress func() int64
	if len(progress) > 0 {
		outputProgress = progress[0]
	}
	stopped := waitUntilStalled(enumDone, timeout, outputProgress)

	logBounded(shutdownLogTimeout, func() {
		// warnings are not shown by default
		gologger.Info().Msgf("Received signal: %s, exiting...\n", sig)
		if !stopped {
			gologger.Info().Msgf("The scan did not stop within %s, exiting without reporting results\n", timeout)
		}
	})

	onInterrupt(stopped)
	exit(1)
	return nil, true
}

// setupOptionalAssetUpload is used to setup optional asset upload
// this is optional and only initialized when explicitly enabled
func setupOptionalAssetUpload(opts *runner.Options) *pdcp.UploadWriter {
	var mustEnable bool
	// enable on multiple conditions
	if opts.AssetUpload || opts.AssetID != "" || opts.AssetName != "" || pdcp.EnableCloudUpload {
		mustEnable = true
	}
	a := aurora.NewAurora(!opts.NoColor)
	if !mustEnable {
		if !pdcp.HideAutoSaveMsg {
			gologger.Print().Msgf("[%s] UI Dashboard is disabled, Use -dashboard option to enable", a.BrightYellow("WRN"))
		}
		return nil
	}

	gologger.Info().Msgf("To view results in UI dashboard, visit https://cloud.projectdiscovery.io/assets upon completion.")
	h := &pdcpauth.PDCPCredHandler{}
	creds, err := h.GetCreds()
	if err != nil {
		if err != pdcpauth.ErrNoCreds && !pdcp.HideAutoSaveMsg {
			gologger.Verbose().Msgf("Could not get credentials for cloud upload: %s\n", err)
		}
		pdcpauth.CheckNValidateCredentials("naabu")
		return nil
	}
	writer, err := pdcp.NewUploadWriterCallback(context.Background(), creds)
	if err != nil {
		gologger.Error().Msgf("failed to setup UI dashboard: %s", err)
		return nil
	}
	if writer == nil {
		gologger.Error().Msgf("something went wrong, could not setup UI dashboard")
	}
	opts.OnResult = writer.GetWriterCallback()
	opts.OnClose = func() {
		writer.Close()
	}
	// add additional metadata
	if opts.AssetID != "" {
		// silently ignore
		writer.SetAssetID(opts.AssetID)
	}
	if opts.AssetName != "" {
		// silently ignore
		writer.SetAssetGroupName(opts.AssetName)
	}
	if opts.TeamID != "" {
		writer.SetTeamID(opts.TeamID)
	}
	return writer
}
