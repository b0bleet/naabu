package main

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/gologger/levels"
	"github.com/projectdiscovery/gologger/writer"
	"github.com/projectdiscovery/naabu/v2/pkg/result"
	"github.com/projectdiscovery/naabu/v2/pkg/runner"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// eventLog records what happens during a shutdown, in order
type eventLog struct {
	mu     sync.Mutex
	events []string
}

func (l *eventLog) add(event string) {
	l.mu.Lock()
	defer l.mu.Unlock()

	l.events = append(l.events, event)
}

func (l *eventLog) all() []string {
	l.mu.Lock()
	defer l.mu.Unlock()

	return append([]string(nil), l.events...)
}

// onInterrupt also records whether the enumeration is said to have stopped
func (l *eventLog) onInterrupt(stopped bool) {
	l.add("onInterrupt stopped=" + strconv.FormatBool(stopped))
}

func (l *eventLog) exit(code int) { l.add("exit " + strconv.Itoa(code)) }

// runUntilReturn calls runWithSignalHandler with a new context and requires it to
// return within a time way longer than what's needed, to turn a hang into a failure.
func runUntilReturn(
	t *testing.T,
	sigCh <-chan os.Signal,
	timeout time.Duration,
	run func(context.Context) error,
	onInterrupt func(stopped bool),
	exit func(int),
) (error, bool) {
	t.Helper()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	type outcome struct {
		err         error
		interrupted bool
	}
	done := make(chan outcome, 1)
	go func() {
		err, interrupted := runWithSignalHandler(ctx, cancel, sigCh, timeout, run, onInterrupt, exit)
		done <- outcome{err: err, interrupted: interrupted}
	}()

	select {
	case got := <-done:
		return got.err, got.interrupted
	case <-time.After(30 * time.Second):
		require.FailNow(t, "runWithSignalHandler did not return within 30s")
		return nil, false
	}
}

// logRecorder is a gologger writer that records the messages instead of printing them
type logRecorder struct {
	mu       sync.Mutex
	messages []string
	onWrite  func() // called before recording each message, unless nil
}

func (l *logRecorder) Write(data []byte, _ levels.Level) {
	if l.onWrite != nil {
		l.onWrite()
	}

	l.mu.Lock()
	defer l.mu.Unlock()

	l.messages = append(l.messages, string(data))
}

// count returns how many messages were recorded. None of those who logged them is using
// the logger anymore.
func (l *logRecorder) count() int {
	l.mu.Lock()
	defer l.mu.Unlock()

	return len(l.messages)
}

func (l *logRecorder) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()

	return strings.Join(l.messages, "\n")
}

// recordLogs records the messages shown with the default verbosity until the end of
// the test. Creating a runner might change the verbosity, it has to be done earlier.
func recordLogs(t *testing.T, onWrite func()) *logRecorder {
	t.Helper()

	recorder := &logRecorder{onWrite: onWrite}
	gologger.DefaultLogger.SetWriter(recorder)
	gologger.DefaultLogger.SetMaxLevel(levels.LevelInfo)
	t.Cleanup(func() {
		gologger.DefaultLogger.SetWriter(writer.NewCLI())
		gologger.DefaultLogger.SetMaxLevel(levels.LevelInfo)
	})
	return recorder
}

// TestSignalShutdownWaitsForEnumeration checks that the results are only handled
// once the enumeration, cancelled by the signal, doesn't use them anymore.
func TestSignalShutdownWaitsForEnumeration(t *testing.T) {
	t.Run("slow to stop", func(t *testing.T) {
		var log eventLog
		sigCh := make(chan os.Signal, 1)

		err, interrupted := runUntilReturn(t, sigCh, 20*time.Second, func(ctx context.Context) error {
			sigCh <- os.Interrupt
			<-ctx.Done()
			log.add("cancelled")
			time.Sleep(200 * time.Millisecond)
			log.add("run returned")
			return ctx.Err()
		}, log.onInterrupt, log.exit)

		assert.NoError(t, err, "the error of an interrupted enumeration must not be reported")
		assert.True(t, interrupted)
		assert.Equal(t, []string{"cancelled", "run returned", "onInterrupt stopped=true", "exit 1"}, log.all())
	})

	// The enumeration returns as soon as it's cancelled, which must not be mistaken
	// for a normal completion no matter who notices first.
	t.Run("immediate", func(t *testing.T) {
		for i := 0; i < 200; i++ {
			var log eventLog
			sigCh := make(chan os.Signal, 1)

			err, interrupted := runUntilReturn(t, sigCh, 20*time.Second, func(ctx context.Context) error {
				sigCh <- os.Interrupt
				<-ctx.Done()
				log.add("run returned")
				return ctx.Err()
			}, log.onInterrupt, log.exit)

			require.NoError(t, err, "the error of an interrupted enumeration must not be reported")
			require.True(t, interrupted)
			require.Equal(t, []string{"run returned", "onInterrupt stopped=true", "exit 1"}, log.all())
		}
	})
}

// isolateResumeFile makes the test use its own directory for the resume file and
// returns its path.
func isolateResumeFile(t *testing.T) string {
	t.Helper()

	home := t.TempDir()
	// the last one is only considered on windows
	for _, name := range []string{"HOME", "USERPROFILE"} {
		t.Setenv(name, home)
	}

	path := runner.DefaultResumeFilePath()
	require.True(t, strings.HasPrefix(path, home), "%s is not in %s", path, home)
	return path
}

// savedProgress is the content of the resume file
type savedProgress struct {
	Retry int   `json:"retry"`
	Seed  int64 `json:"seed"`
	Index int64 `json:"index"`
}

func readResumeFile(t *testing.T, path string) savedProgress {
	t.Helper()

	var progress savedProgress
	content, err := os.ReadFile(path)
	require.NoError(t, err, "the progress was not saved")
	require.NoError(t, json.Unmarshal(content, &progress), "%s", content)
	return progress
}

// currentProgress returns what the resume file is expected to contain in order to
// go on from where the scan got to.
func currentProgress(resumeCfg *runner.ResumeCfg) savedProgress {
	resumeCfg.RLock()
	defer resumeCfg.RUnlock()

	return savedProgress{Retry: resumeCfg.Retry, Seed: resumeCfg.Seed, Index: resumeCfg.Index}
}

// isolateTempDir makes the test use its own directory for temporary files
func isolateTempDir(t *testing.T) string {
	t.Helper()

	dir := t.TempDir()
	// the last two are only considered on windows
	for _, name := range []string{"TMPDIR", "TMP", "TEMP"} {
		t.Setenv(name, dir)
	}
	return dir
}

// TestSignalShutdownBoundedTimeout checks that an enumeration that doesn't stop
// can't prevent the process from exiting.
func TestSignalShutdownBoundedTimeout(t *testing.T) {
	const timeout = 150 * time.Millisecond

	t.Run("blocked function", func(t *testing.T) {
		var (
			log           eventLog
			signalledAt   time.Time
			interruptedAt time.Time
		)
		logs := recordLogs(t, nil)
		sigCh := make(chan os.Signal, 1)
		release, returned := make(chan struct{}), make(chan struct{})
		defer func() {
			close(release)
			<-returned
		}()

		err, interrupted := runUntilReturn(t, sigCh, timeout, func(context.Context) error {
			defer close(returned)
			signalledAt = time.Now()
			sigCh <- os.Interrupt
			<-release
			return nil
		}, func(stopped bool) {
			interruptedAt = time.Now()
			log.onInterrupt(stopped)
		}, log.exit)

		assert.NoError(t, err)
		assert.True(t, interrupted)
		require.Equal(t, []string{"onInterrupt stopped=false", "exit 1"}, log.all())

		waited := interruptedAt.Sub(signalledAt)
		assert.GreaterOrEqual(t, waited, timeout, "the enumeration was not given enough time to stop")
		assert.Less(t, waited, 5*time.Second, "the timeout was not respected")
		assert.Contains(t, logs.String(), timeout.String(),
			"the lack of results is not explained with the default verbosity")
	})

	// The scan is still using the runner: its results can't be reported, nor can it
	// be closed. The ports found so far would be lost if the scan was resumed from
	// where it got to: it has to start over.
	t.Run("blocked runner", func(t *testing.T) {
		var results, closed atomic.Int64
		tmpDir := isolateTempDir(t)
		resumeFile := isolateResumeFile(t)
		sigCh := make(chan os.Signal, 1)
		release := make(chan struct{})
		output := filepath.Join(t.TempDir(), "output.txt")

		options := &runner.Options{
			Host:              []string{"127.0.0.1"},
			Ports:             strings.Join(listenLoopback(t, 3), ","),
			ScanType:          runner.ConnectScan,
			Rate:              10, // one connection every 100ms
			Retries:           1,
			SkipHostDiscovery: true,
			Timeout:           2 * time.Second,
			Silent:            true,
			Output:            output,
			// as if it was already resumed from the second port
			ResumeCfg: &runner.ResumeCfg{Seed: 42, Index: 1},
			OnResult:  func(*result.HostResult) { results.Add(1) },
			OnClose:   func() { closed.Add(1) },
			// called once the port is part of the results, the scan waits for it
			OnReceive: func(*result.HostResult) {
				select {
				case sigCh <- os.Interrupt:
				default: // already sent
				}
				<-release
			},
		}
		naabuRunner, err := runner.NewRunner(options)
		require.NoError(t, err)

		var log eventLog
		enumeration := make(chan error, 1)
		runErr, interrupted := runUntilReturn(t, sigCh, timeout, func(ctx context.Context) error {
			err := naabuRunner.RunEnumeration(ctx)
			enumeration <- err
			return err
		}, func(stopped bool) {
			// as main does
			interruptCleanup(stopped, options, naabuRunner)
			log.onInterrupt(stopped)
		}, log.exit)

		assert.NoError(t, runErr)
		assert.True(t, interrupted)
		assert.Equal(t, []string{"onInterrupt stopped=false", "exit 1"}, log.all())
		assert.Empty(t, enumeration, "the scan was meant to be still running")

		assert.NoFileExists(t, output, "the output file was written while the scan was still running")
		assert.Zero(t, results.Load(), "OnResult was called while the scan was still running")
		assert.Zero(t, closed.Load(), "the runner was closed while the scan was still running")
		assert.NotZero(t, currentProgress(options.ResumeCfg), "there was no progress to discard")
		assert.Zero(t, readResumeFile(t, resumeFile), "the ports not reported would be skipped by -resume")

		// ports were found, hence the file with the targets was created
		targetsFiles, err := filepath.Glob(filepath.Join(tmpDir, "stdin-input-*"))
		require.NoError(t, err)
		assert.Empty(t, targetsFiles, "a temporary file would be left behind by the forced exit")

		// the runner must still be usable by the scan, and has to be closed only once
		close(release)
		select {
		case err := <-enumeration:
			assert.NoError(t, err)
		case <-time.After(30 * time.Second):
			require.FailNow(t, "the scan did not return within 30s")
		}
		require.NoError(t, naabuRunner.Close())
		assert.EqualValues(t, 1, closed.Load())
	})
}

// TestSignalShutdownCancelRunsBeforeBlockingLogger checks that a log that can't be
// written, as nobody is reading it anymore, neither prevents the enumeration from
// being cancelled, nor delays the timeout, nor prevents the process from exiting.
func TestSignalShutdownCancelRunsBeforeBlockingLogger(t *testing.T) {
	const timeout = 150 * time.Millisecond

	for name, stops := range map[string]bool{
		"enumeration stops":    true,
		"enumeration is stuck": false,
	} {
		t.Run(name, func(t *testing.T) {
			var (
				log                 eventLog
				cancelled, returned atomic.Bool
				signalledAt         atomic.Int64
			)
			releaseRun, releaseLogger := make(chan struct{}), make(chan struct{})
			unblockLogger := sync.OnceFunc(func() { close(releaseLogger) })
			logs := recordLogs(t, func() {
				assert.True(t, cancelled.Load(), "logged before cancelling the enumeration")
				if stops {
					assert.True(t, returned.Load(), "logged before waiting for the enumeration")
				} else {
					waited := time.Since(time.Unix(0, signalledAt.Load()))
					assert.GreaterOrEqual(t, waited, timeout, "logged before the timeout")
				}
				<-releaseLogger
			})

			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			sigCh := make(chan os.Signal, 1)
			done := make(chan bool, 1)
			go func() {
				defer close(done)
				_, interrupted := runWithSignalHandler(ctx, func() {
					cancelled.Store(true)
					cancel()
				}, sigCh, timeout, func(ctx context.Context) error {
					signalledAt.Store(time.Now().UnixNano())
					sigCh <- os.Interrupt
					if stops {
						<-ctx.Done()
					} else {
						<-releaseRun
					}
					returned.Store(true)
					return ctx.Err()
				}, log.onInterrupt, log.exit)
				done <- interrupted
			}()
			messages := 1 // the signal
			if !stops {
				messages++ // the lack of results
			}
			defer func() {
				close(releaseRun)
				unblockLogger()
				for range done { // the logger is restored once nobody uses it
				}
				// neither those that were not waited for, as the logger was blocked
				require.Eventually(t, func() bool { return logs.count() >= messages },
					10*time.Second, time.Millisecond, "the interruption was not logged: %s", logs)
			}()

			require.Eventually(t, cancelled.Load, 5*time.Second, time.Millisecond,
				"the enumeration was not cancelled while the logger was blocked")

			// the logger is still blocked, and it's going to be until the process exits
			select {
			case interrupted := <-done:
				assert.True(t, interrupted)
			case <-time.After(5 * time.Second):
				require.FailNowf(t, "blocked logger", "it prevents the process from exiting, only got to %v", log.all())
			}
			assert.Empty(t, logs.String(), "the logger was meant to be blocked")
			assert.Equal(t, []string{"onInterrupt stopped=" + strconv.FormatBool(stops), "exit 1"}, log.all())

			unblockLogger()
			require.Eventually(t, func() bool { return logs.count() >= messages },
				10*time.Second, time.Millisecond, "the interruption was not logged: %s", logs)
			assert.Equal(t, []string{"onInterrupt stopped=" + strconv.FormatBool(stops), "exit 1"}, log.all())
			assert.NotEmpty(t, logs.String(), "the interruption was not logged")
		})
	}
}

// newInterruptedOptions returns the options of a slow scan of the given ports, already
// resumed from the second one, that is interrupted as soon as it finds the first port.
func newInterruptedOptions(sigCh chan<- os.Signal, output string, ports []string) *runner.Options {
	return &runner.Options{
		Host:              []string{"127.0.0.1"},
		Ports:             strings.Join(ports, ","),
		ScanType:          runner.ConnectScan,
		Rate:              10, // one connection every 100ms
		Retries:           1,
		SkipHostDiscovery: true,
		Timeout:           2 * time.Second,
		Silent:            true,
		Output:            output,
		ResumeCfg:         &runner.ResumeCfg{Seed: 42, Index: 1},
		OnReceive: func(*result.HostResult) {
			select {
			case sigCh <- os.Interrupt:
			default: // already sent
			}
		},
	}
}

// outputTempFiles returns the temporary files with the results existing in dir
func outputTempFiles(t *testing.T, dir string) []string {
	t.Helper()

	files, err := filepath.Glob(filepath.Join(dir, ".naabu-output-*"))
	require.NoError(t, err)
	return files
}

// TestSignalShutdownBlockedLoggerWithResults is like the test above, with the results of
// a real scan: showing them requires the logger too. As it's not possible, they must not
// be skipped once the scan is resumed.
func TestSignalShutdownBlockedLoggerWithResults(t *testing.T) {
	var (
		log     eventLog
		blocked atomic.Bool
		results atomic.Int64
	)
	resumeFile := isolateResumeFile(t)
	outputDir := t.TempDir()
	output := filepath.Join(outputDir, "output.txt")
	sigCh := make(chan os.Signal, 1)
	options := newInterruptedOptions(sigCh, output, listenLoopback(t, 5))
	options.OnResult = func(*result.HostResult) { results.Add(1) }
	naabuRunner, err := runner.NewRunner(options)
	require.NoError(t, err)

	releaseLogger := make(chan struct{})
	unblockLogger := sync.OnceFunc(func() { close(releaseLogger) })
	logs := recordLogs(t, func() {
		if blocked.Load() {
			<-releaseLogger
		}
	})
	defer func() {
		unblockLogger()
		// in place of the process that exits, everybody has to be done with the logger, the
		// runner and the files before they are restored, closed and removed
		require.Eventually(t, func() bool {
			// either way, nobody is going to write to the output file anymore
			attempted := naabuRunner.ResultsReported() || strings.Contains(logs.String(), "Could not write file")
			return len(log.all()) == 2 && results.Load() == 1 && attempted &&
				strings.Contains(logs.String(), "Received signal") &&
				strings.Contains(logs.String(), "Creating resume file")
		}, 10*time.Second, time.Millisecond, "something is still blocked: %s", logs)
	}()

	startedAt := time.Now()
	runErr, interrupted := runUntilReturn(t, sigCh, shutdownWaitTimeout, func(ctx context.Context) error {
		err := naabuRunner.RunEnumeration(ctx)
		blocked.Store(true) // until the process exits
		return err
	}, func(stopped bool) {
		// as main does
		interruptCleanup(stopped, options, naabuRunner)
		log.onInterrupt(stopped)
	}, log.exit)

	assert.NoError(t, runErr)
	assert.True(t, interrupted)
	assert.Less(t, time.Since(startedAt), 10*time.Second, "the blocked logger delayed the exit")
	assert.Equal(t, []string{"onInterrupt stopped=true", "exit 1"}, log.all())
	assert.Zero(t, results.Load(), "the logger was meant to be blocked")
	assert.NotZero(t, currentProgress(options.ResumeCfg), "there was no progress to discard")
	assert.Zero(t, readResumeFile(t, resumeFile), "the ports not reported would be skipped by -resume")
	assert.NoFileExists(t, output, "the output file is not complete")
	assert.Empty(t, outputTempFiles(t, outputDir), "a temporary file would be left behind by the forced exit")
}

// TestSignalShutdownFailedOutputDiscardsProgress checks that the ports that could not be
// written to the output file are not skipped once the scan is resumed.
func TestSignalShutdownFailedOutputDiscardsProgress(t *testing.T) {
	var log eventLog
	resumeFile := isolateResumeFile(t)
	notFolder := filepath.Join(t.TempDir(), "file.txt")
	require.NoError(t, os.WriteFile(notFolder, nil, 0o600))
	sigCh := make(chan os.Signal, 1)
	options := newInterruptedOptions(sigCh, filepath.Join(notFolder, "output.txt"), listenLoopback(t, 5))
	naabuRunner, err := runner.NewRunner(options)
	require.NoError(t, err)

	runErr, interrupted := runUntilReturn(t, sigCh, shutdownWaitTimeout, naabuRunner.RunEnumeration, func(stopped bool) {
		// as main does
		interruptCleanup(stopped, options, naabuRunner)
		log.onInterrupt(stopped)
	}, log.exit)

	require.NoError(t, runErr)
	require.True(t, interrupted)
	require.Equal(t, []string{"onInterrupt stopped=true", "exit 1"}, log.all())
	assert.NotZero(t, currentProgress(options.ResumeCfg).Index, "there was no progress to discard")
	assert.Zero(t, readResumeFile(t, resumeFile), "the ports not written would be skipped by -resume")
}

// TestSignalShutdownForcedExitLeavesNoOutputTempFile checks that the results that are not
// complete are not left behind if reporting them takes too long: there is nothing to remove,
// as they were never written to a file.
func TestSignalShutdownForcedExitLeavesNoOutputTempFile(t *testing.T) {
	const sentinel = "sentinel\n"

	for name, existing := range map[string]bool{"new file": false, "existing file": true} {
		t.Run(name, func(t *testing.T) {
			var log eventLog
			tmpDir := isolateTempDir(t)
			resumeFile := isolateResumeFile(t)
			outputDir := t.TempDir()
			output := filepath.Join(outputDir, "output.txt")
			if existing {
				require.NoError(t, os.WriteFile(output, []byte(sentinel), 0o600))
			}
			sigCh := make(chan os.Signal, 1)
			options := newInterruptedOptions(sigCh, output, listenLoopback(t, 2))
			options.Stream = true // it doesn't wait for late responses
			options.OnReceive = func(*result.HostResult) {}
			release := make(chan struct{})
			options.OnResult = func(*result.HostResult) {
				sigCh <- os.Interrupt
				<-release
			}
			naabuRunner, err := runner.NewRunner(options)
			require.NoError(t, err)

			enumeration := make(chan error, 1)
			runErr, interrupted := runUntilReturn(t, sigCh, 150*time.Millisecond, func(ctx context.Context) error {
				err := naabuRunner.RunEnumeration(ctx)
				enumeration <- err
				return err
			}, func(stopped bool) {
				for _, dir := range []string{outputDir, tmpDir} {
					assert.Empty(t, outputTempFiles(t, dir), "the results are in a temporary file")
				}
				// as main does
				interruptCleanup(stopped, options, naabuRunner)
				log.onInterrupt(stopped)
			}, log.exit)

			assert.NoError(t, runErr)
			assert.True(t, interrupted)
			assert.Equal(t, []string{"onInterrupt stopped=false", "exit 1"}, log.all())
			for _, dir := range []string{outputDir, tmpDir} {
				assert.Empty(t, outputTempFiles(t, dir), "a temporary file would be left behind by the forced exit")
			}
			if existing {
				content, err := os.ReadFile(output)
				assert.NoError(t, err)
				assert.Equal(t, sentinel, string(content), "the existing output file was changed")
			} else {
				assert.NoFileExists(t, output, "the output file is not complete")
			}
			assert.Zero(t, readResumeFile(t, resumeFile), "the ports not reported would be skipped by -resume")

			close(release)
			select {
			case err := <-enumeration:
				assert.NoError(t, err)
			case <-time.After(30 * time.Second):
				require.FailNow(t, "the scan did not return within 30s")
			}
			require.NoError(t, naabuRunner.Close())
		})
	}
}

// TestSignalShutdownLoggerBlockedWhileReporting is like the one with the logger that is
// already blocked, but that only happens once the results are being shown: the signal was
// logged, there is no way to tell in advance. Neither the process must wait forever, nor the
// results that were not shown must be skipped once the scan is resumed.
func TestSignalShutdownLoggerBlockedWhileReporting(t *testing.T) {
	const (
		sentinel = "sentinel\n"
		limit    = 200 * time.Millisecond
	)

	for name, existing := range map[string]bool{"new file": false, "existing file": true} {
		t.Run(name, func(t *testing.T) {
			var (
				log            eventLog
				block, reached atomic.Bool
				results        atomic.Int64
			)
			tmpDir := isolateTempDir(t)
			resumeFile := isolateResumeFile(t)
			outputDir := t.TempDir()
			output := filepath.Join(outputDir, "output.txt")
			if existing {
				require.NoError(t, os.WriteFile(output, []byte(sentinel), 0o600))
			}
			sigCh := make(chan os.Signal, 1)
			options := newInterruptedOptions(sigCh, output, listenLoopback(t, 5))
			options.OnResult = func(*result.HostResult) { results.Add(1) }
			naabuRunner, err := runner.NewRunner(options)
			require.NoError(t, err)

			cleanup := func(stopped bool) { interruptCleanup(stopped, options, naabuRunner) }
			// checked at runtime for the other tests to not depend on it
			if limited, ok := any(interruptCleanup).(func(bool, *runner.Options, *runner.Runner, ...time.Duration)); ok {
				cleanup = func(stopped bool) { limited(stopped, options, naabuRunner, limit) }
			}

			releaseLogger := make(chan struct{})
			unblockLogger := sync.OnceFunc(func() { close(releaseLogger) })
			logs := recordLogs(t, func() {
				if block.Load() {
					reached.Store(true)
					<-releaseLogger
				}
			})
			defer func() {
				unblockLogger()
				// in place of the process that exits, everybody has to be done with the logger, the
				// runner and the files before they are restored, closed and removed
				require.Eventually(t, func() bool {
					return len(log.all()) == 2 && results.Load() == 1 && naabuRunner.ResultsReported() &&
						strings.Contains(logs.String(), "Creating resume file")
				}, 10*time.Second, time.Millisecond, "something is still blocked: %s", logs)
			}()

			var took time.Duration
			runErr, interrupted := runUntilReturn(t, sigCh, shutdownWaitTimeout, naabuRunner.RunEnumeration, func(stopped bool) {
				assert.Contains(t, logs.String(), "Received signal", "the signal was meant to be logged")
				assert.Zero(t, pendingLogs.Load(), "the logger was not meant to be blocked yet")
				block.Store(true) // until the process exits

				startedAt := time.Now()
				returned := make(chan struct{})
				go func() {
					defer close(returned)
					cleanup(stopped) // as main does
				}()
				select {
				case <-returned:
				case <-time.After(2 * shutdownWaitTimeout):
					assert.Fail(t, "the blocked logger prevents the process from exiting")
					unblockLogger()
					<-returned
				}
				took = time.Since(startedAt)
				log.onInterrupt(stopped)
			}, log.exit)

			assert.NoError(t, runErr)
			assert.True(t, interrupted)
			assert.Equal(t, []string{"onInterrupt stopped=true", "exit 1"}, log.all())
			assert.True(t, reached.Load(), "the logger was meant to be blocked by the results")
			assert.GreaterOrEqual(t, took, limit, "the results were not given enough time to be shown")
			assert.Less(t, took, shutdownWaitTimeout, "the limit was not respected")

			// the logger is still blocked, nothing else happened
			assert.Zero(t, results.Load(), "the logger was meant to be blocked")
			assert.False(t, naabuRunner.ResultsReported())
			if existing {
				content, err := os.ReadFile(output)
				assert.NoError(t, err)
				assert.Equal(t, sentinel, string(content), "the existing output file was changed")
			} else {
				assert.NoFileExists(t, output, "the output file is not complete")
			}
			assert.NotZero(t, currentProgress(options.ResumeCfg), "there was no progress to discard")
			assert.Zero(t, readResumeFile(t, resumeFile), "the ports not reported would be skipped by -resume")
			for _, dir := range []string{outputDir, tmpDir} {
				assert.Empty(t, outputTempFiles(t, dir), "a temporary file would be left behind by the forced exit")
			}
			targetsFiles, err := filepath.Glob(filepath.Join(tmpDir, "stdin-input-*"))
			require.NoError(t, err)
			assert.Empty(t, targetsFiles, "a temporary file would be left behind by the forced exit")
		})
	}
}

// mainHelperEnv has the arguments for TestMainHelper, separated by spaces
const mainHelperEnv = "NAABU_TEST_MAIN_ARGS"

// TestMainHelper is not a test on its own, but the process executed by the ones that need
// the whole program: it behaves as naabu does, with the arguments in mainHelperEnv.
func TestMainHelper(t *testing.T) {
	args := os.Getenv(mainHelperEnv)
	if args == "" {
		t.Skip("executed by other tests")
	}
	os.Args = append([]string{"naabu"}, strings.Fields(args)...)
	main()
	os.Exit(0) // the tests would print their own outcome
}

// TestOutputRedirectedStdout checks that a file the shell redirected the standard output to
// is still the same after a scan with -o /dev/stdout: what the shell writes to it later
// would be lost if it was replaced.
func TestOutputRedirectedStdout(t *testing.T) {
	if _, err := os.Stat("/dev/stdout"); err != nil {
		t.Skipf("requires /dev/stdout: %s", err)
	}
	shell, err := exec.LookPath("sh")
	if err != nil {
		t.Skipf("requires a shell: %s", err)
	}
	executable, err := os.Executable()
	require.NoError(t, err)
	port := listenLoopback(t, 1)[0]

	// $0 is the program, $1 the file
	for name, script := range map[string]string{
		"truncated":         `{ "$0" -test.run='^TestMainHelper$'; echo AFTER-SCAN; } > "$1"`,
		"appended":          `{ "$0" -test.run='^TestMainHelper$'; echo AFTER-SCAN; } >> "$1"`,
		"truncated earlier": `{ echo BEFORE-SCAN; "$0" -test.run='^TestMainHelper$'; echo AFTER-SCAN; } > "$1"`,
		"appended earlier":  `{ echo BEFORE-SCAN; "$0" -test.run='^TestMainHelper$'; echo AFTER-SCAN; } >> "$1"`,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel() // each one takes a while, waiting for late responses

			dir := t.TempDir()
			redirected := filepath.Join(dir, "redirected.txt")
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, shell, "-c", script, executable, redirected)
			cmd.Dir = dir
			cmd.Env = append(os.Environ(), "HOME="+dir, "TMPDIR="+dir, mainHelperEnv+"="+strings.Join([]string{
				"-host", "127.0.0.1", "-port", port, "-scan-type", runner.ConnectScan, "-warm-up-time", "1",
				"-disable-update-check", "-no-stdin", "-silent", "-output", "/dev/stdout",
			}, " "))
			out, err := cmd.CombinedOutput()
			require.NoError(t, err, "%s", out)

			content, err := os.ReadFile(redirected)
			require.NoError(t, err)
			assert.Contains(t, string(content), net.JoinHostPort("127.0.0.1", port)+"\n", "the results are lost")
			assert.Contains(t, string(content), "AFTER-SCAN\n", "what followed the results is lost")
			assert.Empty(t, outputTempFiles(t, dir), "a temporary file was left behind")
		})
	}
}

// TestSignalShutdownInterruptCleanupWithoutRunner checks that what is missing is
// skipped, while the progress is saved regardless of the state of the enumeration.
func TestSignalShutdownInterruptCleanupWithoutRunner(t *testing.T) {
	for _, stopped := range []bool{false, true} {
		t.Run("stopped="+strconv.FormatBool(stopped), func(t *testing.T) {
			resumeFile := isolateResumeFile(t)

			interruptCleanup(stopped, nil, nil)
			interruptCleanup(stopped, &runner.Options{}, nil)
			assert.NoFileExists(t, resumeFile, "there was no progress to save")

			interruptCleanup(stopped, &runner.Options{ResumeCfg: runner.NewResumeCfg()}, nil)
			assert.FileExists(t, resumeFile, "the progress was not saved")
		})
	}
}

// TestSignalShutdownClosedSignalChannel checks that a closed channel, from which it's
// always possible to receive, is not mistaken for a signal.
func TestSignalShutdownClosedSignalChannel(t *testing.T) {
	for name, want := range map[string]error{
		"success": nil,
		"failure": errors.New("could not run"),
	} {
		t.Run(name, func(t *testing.T) {
			var log eventLog
			sigCh := make(chan os.Signal)
			close(sigCh)

			// the timeout is shorter than the enumeration, it must not matter
			err, interrupted := runUntilReturn(t, sigCh, 10*time.Millisecond, func(ctx context.Context) error {
				select {
				case <-ctx.Done():
					log.add("cancelled")
				case <-time.After(200 * time.Millisecond):
				}
				log.add("run returned")
				return want
			}, log.onInterrupt, log.exit)

			assert.Equal(t, want, err)
			assert.False(t, interrupted)
			assert.Equal(t, []string{"run returned"}, log.all())
		})
	}
}

// TestSignalShutdownNormalCompletion checks that without signals the outcome of
// the enumeration is returned as is, and that nothing is left running.
func TestSignalShutdownNormalCompletion(t *testing.T) {
	for name, want := range map[string]error{
		"success": nil,
		"failure": errors.New("could not run"),
	} {
		t.Run(name, func(t *testing.T) {
			var log eventLog
			sigCh := make(chan os.Signal, 1)

			err, interrupted := runUntilReturn(t, sigCh, time.Second, func(ctx context.Context) error {
				log.add("run returned")
				return want
			}, log.onInterrupt, log.exit)

			assert.Equal(t, want, err)
			assert.False(t, interrupted)

			// a signal received afterwards is not handled by a leftover goroutine
			sigCh <- os.Interrupt
			time.Sleep(100 * time.Millisecond)
			assert.Len(t, sigCh, 1, "something is still listening for signals")
			assert.Equal(t, []string{"run returned"}, log.all())
		})
	}

	t.Run("no goroutine leak", func(t *testing.T) {
		const calls = 50

		var log eventLog
		before := runtime.NumGoroutine()
		for i := 0; i < calls; i++ {
			err, interrupted := runUntilReturn(t, make(chan os.Signal, 1), time.Second,
				func(context.Context) error { return nil }, log.onInterrupt, log.exit)
			require.NoError(t, err)
			require.False(t, interrupted)
		}

		// some slack for the goroutines of the runtime and of the dependencies
		assert.Eventually(t, func() bool { return runtime.NumGoroutine() < before+calls/2 },
			10*time.Second, 10*time.Millisecond, "a goroutine is leaked by each call")
		assert.Empty(t, log.all())
	})
}

// listenLoopback binds the given number of ports of 127.0.0.1 until the end of
// the test.
func listenLoopback(t *testing.T, listeners int) []string {
	t.Helper()

	return listenLoopbackFunc(t, listeners, func(map[string]int) {})
}

// listenLoopbackFunc is like listenLoopback, but it also calls onConn each time a
// connection is accepted, with how many were by each port. Calls never overlap.
func listenLoopbackFunc(t *testing.T, listeners int, onConn func(conns map[string]int)) []string {
	t.Helper()

	var (
		mu    sync.Mutex
		conns = make(map[string]int)
		ports []string
	)
	for i := 0; i < listeners; i++ {
		listener, err := net.Listen("tcp4", "127.0.0.1:0")
		require.NoError(t, err)
		port := strconv.Itoa(listener.Addr().(*net.TCPAddr).Port)

		stopped := make(chan struct{})
		go func() {
			defer close(stopped)
			for {
				conn, err := listener.Accept()
				if err != nil {
					return
				}
				_ = conn.Close()

				mu.Lock()
				conns[port]++
				onConn(conns)
				mu.Unlock()
			}
		}()
		t.Cleanup(func() {
			_ = listener.Close()
			<-stopped
		})

		ports = append(ports, port)
	}
	return ports
}

// TestSignalShutdownRealRunnerNoCorruptedOutput checks that the results of an
// interrupted scan are written once, by the signal handler, instead of being
// written at the same time by the enumeration.
func TestSignalShutdownRealRunnerNoCorruptedOutput(t *testing.T) {
	const listeners = 10

	var (
		mu         sync.Mutex
		discovered []string
		results    atomic.Int64
		closed     atomic.Int64
	)
	resumeFile := isolateResumeFile(t)
	sigCh := make(chan os.Signal, 1)
	output := filepath.Join(t.TempDir(), "output.txt")

	options := &runner.Options{
		Host:              []string{"127.0.0.1"},
		Ports:             strings.Join(listenLoopback(t, listeners), ","),
		ScanType:          runner.ConnectScan,
		Rate:              10, // one connection every 100ms
		Retries:           1,
		SkipHostDiscovery: true,
		Timeout:           2 * time.Second,
		Silent:            true,
		Output:            output,
		OnResult:          func(*result.HostResult) { results.Add(1) },
		OnClose:           func() { closed.Add(1) },
		OnReceive: func(hostResult *result.HostResult) {
			mu.Lock()
			defer mu.Unlock()

			for _, p := range hostResult.Ports {
				discovered = append(discovered, net.JoinHostPort(hostResult.IP, strconv.Itoa(p.Port)))
			}
			select {
			case sigCh <- os.Interrupt:
			default: // already sent
			}
		},
	}
	naabuRunner, err := runner.NewRunner(options)
	require.NoError(t, err)

	var log eventLog
	var returned atomic.Bool
	runErr, interrupted := runUntilReturn(t, sigCh, shutdownWaitTimeout, func(ctx context.Context) error {
		err := naabuRunner.RunEnumeration(ctx)
		assert.NoError(t, err)
		assert.NoFileExists(t, output, "the output file was written by the cancelled enumeration")
		assert.Zero(t, results.Load(), "OnResult was called by the cancelled enumeration")
		returned.Store(true)
		return err
	}, func(stopped bool) {
		// as main does
		assert.True(t, returned.Load(), "the results were handled while the scan was still running")
		interruptCleanup(stopped, options, naabuRunner)
		log.onInterrupt(stopped)
	}, log.exit)

	require.NoError(t, runErr)
	require.True(t, interrupted)
	require.Equal(t, []string{"onInterrupt stopped=true", "exit 1"}, log.all())
	assert.EqualValues(t, 1, closed.Load(), "the runner must be closed, once")

	// the ports found were reported, there is no need to scan them again
	progress := readResumeFile(t, resumeFile)
	assert.Equal(t, currentProgress(options.ResumeCfg), progress, "the scan can't be resumed from where it got to")
	assert.NotZero(t, progress.Seed, "the scan can't be resumed without its seed")

	mu.Lock()
	defer mu.Unlock()
	require.NotEmpty(t, discovered)
	assert.Less(t, len(discovered), listeners, "the scan completed despite the signal")

	content, err := os.ReadFile(output)
	require.NoError(t, err, "the partial results must be written")
	assert.True(t, strings.HasSuffix(string(content), "\n"), "the last line is truncated: %q", content)
	assert.ElementsMatch(t, discovered, strings.Split(strings.TrimSuffix(string(content), "\n"), "\n"),
		"the output file must contain each port found exactly once")
	assert.EqualValues(t, 1, results.Load(), "OnResult must be called once for each host")
}

// TestSignalShutdownVerifyInterruptResumeNoDroppedPorts checks that the ports which
// were not reported, as their verification did not complete, are neither lost once
// the scan is resumed.
func TestSignalShutdownVerifyInterruptResumeNoDroppedPorts(t *testing.T) {
	const listeners = 12

	tests := []struct {
		name string
		// interrupt returns whether to send the signal, given the connections by port
		interrupt func(conns map[string]int) bool
		// midScan is whether the scan would be resumed halfway through the ports
		midScan bool
	}{
		{
			name:      "while scanning",
			interrupt: func(conns map[string]int) bool { return len(conns) >= 5 },
			midScan:   true,
		},
		{
			// the first connection to each port comes from the scan, there is one retry
			name: "while verifying",
			interrupt: func(conns map[string]int) bool {
				for _, count := range conns {
					if count >= 2 {
						return true
					}
				}
				return false
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var results atomic.Int64
			resumeFile := isolateResumeFile(t)
			output := filepath.Join(t.TempDir(), "output.txt")
			sigCh := make(chan os.Signal, 1)
			ports := listenLoopbackFunc(t, listeners, func(conns map[string]int) {
				if !tt.interrupt(conns) {
					return
				}
				select {
				case sigCh <- os.Interrupt:
				default: // already sent
				}
			})
			newOptions := func(rate int, resumeCfg *runner.ResumeCfg) *runner.Options {
				return &runner.Options{
					Host:              []string{"127.0.0.1"},
					Ports:             strings.Join(ports, ","),
					ScanType:          runner.ConnectScan,
					Rate:              rate,
					Retries:           1,
					WarmUpTime:        1,
					SkipHostDiscovery: true,
					Timeout:           2 * time.Second,
					Silent:            true,
					Verify:            true,
					ResumeCfg:         resumeCfg,
					Output:            output,
					OnResult:          func(*result.HostResult) { results.Add(1) },
					OnReceive:         func(*result.HostResult) {},
				}
			}

			options := newOptions(10, runner.NewResumeCfg()) // one connection every 100ms
			interruptedRunner, err := runner.NewRunner(options)
			require.NoError(t, err)

			var log eventLog
			runErr, interrupted := runUntilReturn(t, sigCh, shutdownWaitTimeout, interruptedRunner.RunEnumeration, func(stopped bool) {
				// as main does
				interruptCleanup(stopped, options, interruptedRunner)
				log.onInterrupt(stopped)
			}, log.exit)

			require.NoError(t, runErr)
			require.True(t, interrupted)
			require.Equal(t, []string{"onInterrupt stopped=true", "exit 1"}, log.all())
			require.NoFileExists(t, output, "ports not verified were written to the output file")
			require.Zero(t, results.Load(), "ports not verified were sent to OnResult")
			if tt.midScan {
				require.NotZero(t, currentProgress(options.ResumeCfg).Index, "there was no progress to discard")
			}
			assert.Zero(t, readResumeFile(t, resumeFile), "the ports not reported would be skipped by -resume")

			// as -resume does
			resumeCfg := runner.NewResumeCfg()
			require.NoError(t, resumeCfg.ConfigureResume())
			resumedRunner, err := runner.NewRunner(newOptions(100, resumeCfg))
			require.NoError(t, err)
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			require.NoError(t, resumedRunner.RunEnumeration(ctx))
			require.NoError(t, ctx.Err(), "the resumed scan did not complete within 30s")
			require.NoError(t, resumedRunner.Close())

			var expected []string
			for _, port := range ports {
				expected = append(expected, net.JoinHostPort("127.0.0.1", port))
			}
			content, err := os.ReadFile(output)
			require.NoError(t, err, "the output file must be written")
			assert.ElementsMatch(t, expected, strings.Fields(string(content)),
				"each open port must be reported, once, by either of the scans")
		})
	}
}
