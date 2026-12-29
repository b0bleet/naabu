package main

import (
	"context"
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
	})

	// The scan is still using the runner: its results can't be reported, nor can it
	// be closed, but the progress must be saved.
	t.Run("blocked runner", func(t *testing.T) {
		var results, closed atomic.Int64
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
			OnResult:          func(*result.HostResult) { results.Add(1) },
			OnClose:           func() { closed.Add(1) },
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
		assert.FileExists(t, resumeFile, "the progress was not saved")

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

	var ports []string
	for i := 0; i < listeners; i++ {
		listener, err := net.Listen("tcp4", "127.0.0.1:0")
		require.NoError(t, err)

		stopped := make(chan struct{})
		go func() {
			defer close(stopped)
			for {
				conn, err := listener.Accept()
				if err != nil {
					return
				}
				_ = conn.Close()
			}
		}()
		t.Cleanup(func() {
			_ = listener.Close()
			<-stopped
		})

		ports = append(ports, strconv.Itoa(listener.Addr().(*net.TCPAddr).Port))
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
	assert.FileExists(t, resumeFile, "the progress was not saved")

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
