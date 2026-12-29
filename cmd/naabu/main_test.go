package main

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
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
// being cancelled nor delays the timeout.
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
			defer func() {
				close(releaseRun)
				unblockLogger()
				for range done { // the logger is restored once nobody uses it
				}
			}()

			require.Eventually(t, cancelled.Load, 5*time.Second, time.Millisecond,
				"the enumeration was not cancelled while the logger was blocked")
			time.Sleep(2 * timeout) // the logger is still blocked
			unblockLogger()

			select {
			case interrupted := <-done:
				assert.True(t, interrupted)
			case <-time.After(30 * time.Second):
				require.FailNow(t, "runWithSignalHandler did not return within 30s")
			}
			assert.Equal(t, []string{"onInterrupt stopped=" + strconv.FormatBool(stops), "exit 1"}, log.all())
			assert.NotEmpty(t, logs.String(), "the interruption was not logged")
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
