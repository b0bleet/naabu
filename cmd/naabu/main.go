package main

import (
	"context"
	"encoding/json"
	"os"
	"os/signal"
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

// shutdownWaitTimeout is how long an interrupted enumeration is given to stop
const shutdownWaitTimeout = 5 * time.Second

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

	onInterrupt := func() {
		// Try to save resume config if needed
		if options.ResumeCfg != nil && options.ResumeCfg.ShouldSaveResume() {
			gologger.Info().Msgf("Creating resume file: %s\n", runner.DefaultResumeFilePath())
			if err := options.ResumeCfg.SaveResumeConfig(); err != nil {
				gologger.Error().Msgf("Couldn't create resume file: %s\n", err)
			}
		}

		naabuRunner.ShowScanResultOnExit()

		if err := naabuRunner.Close(); err != nil {
			gologger.Error().Msgf("Couldn't close runner: %s\n", err)
		}
	}

	// Start enumeration
	err, interrupted := runWithSignalHandler(ctx, cancel, c, shutdownWaitTimeout, naabuRunner.RunEnumeration, onInterrupt, os.Exit)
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

// runWithSignalHandler runs the enumeration until it completes, returning its
// error, or until a signal is received. In the latter case the enumeration is
// cancelled and given up to timeout to stop, so that onInterrupt doesn't handle
// the results while they are still being used, then exit is called. It only
// returns that the enumeration was interrupted if exit does, as in the tests.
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
	onInterrupt func(),
	exit func(int),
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
	case sig = <-sigCh:
	}

	// select picks randomly when both are ready: if the enumeration completed, its
	// results were already handled and the signal came too late
	select {
	case <-enumDone:
		return runErr, false
	default:
	}

	gologger.Info().Msgf("Received signal: %s, exiting gracefully...\n", sig)

	// Cancel context to stop ongoing tasks
	cancel()

	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-enumDone:
	case <-timer.C:
		gologger.Warning().Msgf("The scan did not stop within %s, exiting anyway\n", timeout)
	}

	onInterrupt()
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
