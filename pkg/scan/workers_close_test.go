package scan

import (
	"context"
	"fmt"
	"runtime"
	"runtime/debug"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/projectdiscovery/ipranger"
	"github.com/projectdiscovery/naabu/v2/pkg/port"
	"github.com/projectdiscovery/naabu/v2/pkg/protocol"
	"github.com/projectdiscovery/naabu/v2/pkg/result"
	"github.com/stretchr/testify/require"
)

const (
	workersTestIP = "127.0.0.1"
	// workersTestTimeout only bounds failures, a passing test never waits for it
	workersTestTimeout = 10 * time.Second
	// workersTestGrace is how long something that must not happen is waited for
	workersTestGrace = 50 * time.Millisecond
	workersTestChan  = 64
)

var workerNames = []string{"ICMPResultWorker", "TCPResultWorker", "UDPResultWorker"}

func newWorkersTestRanger(t *testing.T) *ipranger.IPRanger {
	t.Helper()

	ranger, err := ipranger.New()
	require.NoError(t, err)
	t.Cleanup(func() { _ = ranger.Close() })
	require.NoError(t, ranger.Add(workersTestIP))
	return ranger
}

// newWorkersTestScanner builds a scanner on a private handler, so that neither
// privileges nor raw sockets are involved.
func newWorkersTestScanner(ranger *ipranger.IPRanger, state State, onReceive result.ResultFn) (*Scanner, *ListenHandler) {
	handler := NewListenHandler()
	handler.Busy = true
	handler.Phase.Set(state)
	handler.HostDiscoveryChan = make(chan *PkgResult, workersTestChan)
	handler.TcpChan = make(chan *PkgResult, workersTestChan)
	handler.UdpChan = make(chan *PkgResult, workersTestChan)

	return &Scanner{
		IPRanger:             ranger,
		HostDiscoveryResults: result.NewResult(),
		ScanResults:          result.NewResult(),
		ListenHandler:        handler,
		OnReceive:            onReceive,
	}, handler
}

func tcpResult(p int) *PkgResult {
	return &PkgResult{ipv4: workersTestIP, port: &port.Port{Port: p, Protocol: protocol.TCP}}
}

func udpResult(p int) *PkgResult {
	return &PkgResult{ipv4: workersTestIP, port: &port.Port{Port: p, Protocol: protocol.UDP}}
}

func icmpResult() *PkgResult {
	return &PkgResult{ipv4: workersTestIP}
}

func allStacks() string {
	buf := make([]byte, 1<<20)
	for {
		n := runtime.Stack(buf, true)
		if n < len(buf) {
			return string(buf[:n])
		}
		buf = make([]byte, 2*len(buf))
	}
}

// runningWorkers returns the number of goroutines executing each result worker.
func runningWorkers() map[string]int {
	stacks := allStacks()
	running := make(map[string]int)
	for _, name := range workerNames {
		if n := strings.Count(stacks, "(*Scanner)."+name+"("); n > 0 {
			running[name] = n
		}
	}
	return running
}

// requireWorkersRunning waits for exactly one instance of each worker.
func requireWorkersRunning(t *testing.T) {
	t.Helper()

	want := map[string]int{"ICMPResultWorker": 1, "TCPResultWorker": 1, "UDPResultWorker": 1}
	require.Eventually(t, func() bool {
		return fmt.Sprint(runningWorkers()) == fmt.Sprint(want)
	}, workersTestTimeout, time.Millisecond, "expected exactly one instance of each worker")
}

// requireNoWorkerGoroutines waits for everything StartWorkers launched to be
// gone. That no worker is still executing is checked right away, only the exit
// of the goroutines wrapping them is waited for.
func requireNoWorkerGoroutines(t *testing.T) {
	t.Helper()

	require.Empty(t, runningWorkers(), "workers are still running")
	require.Eventually(t, func() bool {
		return !strings.Contains(allStacks(), "(*Scanner).StartWorkers")
	}, workersTestTimeout, time.Millisecond, "goroutines launched by StartWorkers leaked")
}

// goWithRecover runs fn in the background, the returned channel receives nil
// once it returns or an error if it panics.
func goWithRecover(fn func()) <-chan error {
	done := make(chan error, 1)
	go func() {
		defer func() {
			if r := recover(); r != nil {
				done <- fmt.Errorf("panic: %v\n%s", r, debug.Stack())
				return
			}
			done <- nil
		}()
		fn()
	}()
	return done
}

func requireReturns(t *testing.T, what string, done <-chan error) {
	t.Helper()

	select {
	case err := <-done:
		require.NoError(t, err, "%s failed", what)
	case <-time.After(workersTestTimeout):
		t.Fatalf("%s did not return within %s\n%s", what, workersTestTimeout, allStacks())
	}
}

func requireClose(t *testing.T, s *Scanner) {
	t.Helper()

	var err error
	requireReturns(t, "Close", goWithRecover(func() { err = s.Close() }))
	require.NoError(t, err)
}

func requireReleased(t *testing.T, s *Scanner, handler *ListenHandler) {
	t.Helper()

	require.Nil(t, s.ListenHandler, "Close must release the handler")
	require.False(t, handler.Busy, "Close must mark the handler as free")
}

func requireSignal(t *testing.T, what string, signal <-chan struct{}) {
	t.Helper()

	select {
	case <-signal:
	case <-time.After(workersTestTimeout):
		t.Fatalf("timeout waiting for %s", what)
	}
}

func TestScannerCloseJoinsWorkersOnImmediateCancel(t *testing.T) {
	const iterations = 50

	ranger := newWorkersTestRanger(t)

	// closeImmediately cancels and closes the scanner right after starting its
	// workers, with buffered results already queued on every channel and, if
	// produce is set, more of them being sent all along.
	closeImmediately := func(t *testing.T, buffered int, produce bool) {
		for i := 0; i < iterations; i++ {
			// Not synchronized on purpose: only the TCP worker writes it and Close
			// must have joined it before it is read below, or it is a data race.
			received := 0
			s, handler := newWorkersTestScanner(ranger, Scan, func(*result.HostResult) { received++ })

			for p := 1; p <= buffered; p++ {
				handler.HostDiscoveryChan <- icmpResult()
				handler.TcpChan <- tcpResult(p)
				handler.UdpChan <- udpResult(p)
			}

			stop := make(chan struct{})
			var producers sync.WaitGroup
			if produce {
				for ch, pkt := range map[chan *PkgResult]*PkgResult{
					handler.HostDiscoveryChan: icmpResult(),
					handler.TcpChan:           tcpResult(80),
					handler.UdpChan:           udpResult(53),
				} {
					producers.Add(1)
					go func() {
						defer producers.Done()
						for {
							select {
							case ch <- pkt:
							case <-stop:
								return
							}
						}
					}()
				}
			}

			ctx, cancel := context.WithCancel(context.Background())
			s.StartWorkers(ctx)
			if i%2 == 1 {
				// let the workers start, they are closed before even running otherwise
				runtime.Gosched()
			}
			cancel()
			require.NoError(t, s.Close())

			require.Empty(t, runningWorkers(), "workers are still running after Close")
			requireReleased(t, s, handler)
			receivedOnClose := received

			close(stop)
			producers.Wait()
			require.Equal(t, receivedOnClose, received, "OnReceive called after Close")
		}
		// also gives workers that were not joined the time to run and crash
		requireNoWorkerGoroutines(t)
	}

	scenarios := []struct {
		name     string
		buffered int
		produce  bool
	}{
		{name: "idle"},
		{name: "buffered results", buffered: 16},
		{name: "results arriving", buffered: 16, produce: true},
	}

	for _, scenario := range scenarios {
		t.Run(scenario.name, func(t *testing.T) {
			closeImmediately(t, scenario.buffered, scenario.produce)
		})
		t.Run(scenario.name+" GOMAXPROCS=1", func(t *testing.T) {
			prev := runtime.GOMAXPROCS(1)
			defer runtime.GOMAXPROCS(prev)
			closeImmediately(t, scenario.buffered, scenario.produce)
		})
	}

	// Each worker is held in the middle of a result, which makes it certain that
	// Close is called while it is busy.
	inFlight := []struct {
		worker string
		phase  State
		// hold makes the worker block on the next result until release is called
		hold     func(s *Scanner) (release func())
		send     func(handler *ListenHandler) chan *PkgResult
		recorded func(s *Scanner) bool
	}{
		{
			worker: "ICMPResultWorker",
			phase:  HostDiscovery,
			hold: func(s *Scanner) func() {
				s.HostDiscoveryResults.Lock()
				return s.HostDiscoveryResults.Unlock
			},
			send: func(handler *ListenHandler) chan *PkgResult {
				handler.HostDiscoveryChan <- icmpResult()
				return handler.HostDiscoveryChan
			},
			recorded: func(s *Scanner) bool { return s.HostDiscoveryResults.HasIP(workersTestIP) },
		},
		{
			worker: "TCPResultWorker",
			phase:  Scan,
			hold: func(s *Scanner) func() {
				gate := make(chan struct{})
				s.OnReceive = func(*result.HostResult) { <-gate }
				return func() { close(gate) }
			},
			send: func(handler *ListenHandler) chan *PkgResult {
				handler.TcpChan <- tcpResult(80)
				return handler.TcpChan
			},
			recorded: func(s *Scanner) bool { return s.ScanResults.IPHasPort(workersTestIP, tcpResult(80).port) },
		},
		{
			worker: "UDPResultWorker",
			phase:  Scan,
			hold: func(s *Scanner) func() {
				s.ScanResults.Lock()
				return s.ScanResults.Unlock
			},
			send: func(handler *ListenHandler) chan *PkgResult {
				handler.UdpChan <- udpResult(53)
				return handler.UdpChan
			},
			recorded: func(s *Scanner) bool { return s.ScanResults.IPHasPort(workersTestIP, udpResult(53).port) },
		},
	}

	for _, tt := range inFlight {
		t.Run("waits for busy "+tt.worker, func(t *testing.T) {
			s, handler := newWorkersTestScanner(ranger, tt.phase, nil)
			release := tt.hold(s)

			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			s.StartWorkers(ctx)
			ch := tt.send(handler)
			require.Eventually(t, func() bool { return len(ch) == 0 }, workersTestTimeout, time.Millisecond,
				"%s did not pick up the result", tt.worker)

			cancel()
			var closeErr error
			closed := goWithRecover(func() { closeErr = s.Close() })
			select {
			case err := <-closed:
				// the worker is not released, it would crash the whole test binary
				require.NoError(t, err)
				t.Fatalf("Close returned while %s was processing a result", tt.worker)
			case <-time.After(workersTestGrace):
			}

			release()
			requireReturns(t, "Close", closed)
			require.NoError(t, closeErr)
			require.True(t, tt.recorded(s), "the result being processed must be recorded once Close returns")
			requireReleased(t, s, handler)
			requireNoWorkerGoroutines(t)
		})
	}
}

func TestScannerCloseStopsWorkersEvenWithoutContextCancel(t *testing.T) {
	var received atomic.Int32
	signal := make(chan struct{}, workersTestChan)
	s, handler := newWorkersTestScanner(newWorkersTestRanger(t), Scan, func(hostResult *result.HostResult) {
		received.Add(1)
		signal <- struct{}{}
	})

	// never cancelled, Close is the only thing that can stop the workers
	s.StartWorkers(context.Background())
	handler.TcpChan <- tcpResult(80)
	requireSignal(t, "OnReceive", signal)
	requireWorkersRunning(t)

	requireClose(t, s)
	requireReleased(t, s, handler)
	requireNoWorkerGoroutines(t)
	require.EqualValues(t, 1, received.Load())
	require.True(t, s.ScanResults.IPHasPort(workersTestIP, tcpResult(80).port))

	// nobody is left to consume what the handler still receives
	handler.HostDiscoveryChan <- icmpResult()
	handler.TcpChan <- tcpResult(81)
	handler.UdpChan <- udpResult(53)
	time.Sleep(workersTestGrace)
	require.EqualValues(t, 1, received.Load(), "OnReceive called after Close")
	require.Len(t, handler.HostDiscoveryChan, 1, "ICMP result consumed after Close")
	require.Len(t, handler.TcpChan, 1, "TCP result consumed after Close")
	require.Len(t, handler.UdpChan, 1, "UDP result consumed after Close")

	// closing again is harmless
	requireClose(t, s)
	requireReleased(t, s, handler)
}

func TestScannerStopWorkersAndRestart(t *testing.T) {
	ranger := newWorkersTestRanger(t)

	stopWorkers := func(t *testing.T, s *Scanner) {
		t.Helper()
		requireReturns(t, "StopWorkers", goWithRecover(s.StopWorkers))
	}

	t.Run("stop without start", func(t *testing.T) {
		s, handler := newWorkersTestScanner(ranger, Scan, nil)

		stopWorkers(t, s)
		stopWorkers(t, s)
		require.Same(t, handler, s.ListenHandler, "StopWorkers must not release the handler")
		require.True(t, handler.Busy, "StopWorkers must not release the handler")

		requireClose(t, s)
		requireReleased(t, s, handler)
	})

	t.Run("stop then start again", func(t *testing.T) {
		signal := make(chan struct{}, workersTestChan)
		s, handler := newWorkersTestScanner(ranger, Scan, func(*result.HostResult) { signal <- struct{}{} })

		s.StartWorkers(context.Background())
		requireWorkersRunning(t)
		handler.TcpChan <- tcpResult(80)
		requireSignal(t, "OnReceive", signal)

		stopWorkers(t, s)
		requireNoWorkerGoroutines(t)
		require.Same(t, handler, s.ListenHandler, "StopWorkers must not release the handler")
		require.True(t, handler.Busy, "StopWorkers must not release the handler")
		stopWorkers(t, s)

		handler.TcpChan <- tcpResult(81)
		time.Sleep(workersTestGrace)
		require.Len(t, handler.TcpChan, 1, "TCP result consumed after StopWorkers")
		require.Empty(t, signal, "OnReceive called after StopWorkers")

		// the new workers take over, starting from what is queued
		s.StartWorkers(context.Background())
		requireSignal(t, "OnReceive after restart", signal)
		requireWorkersRunning(t)

		requireClose(t, s)
		requireReleased(t, s, handler)
		requireNoWorkerGoroutines(t)
	})

	t.Run("start twice replaces the workers", func(t *testing.T) {
		s, handler := newWorkersTestScanner(ranger, HostDiscovery, nil)

		firstCtx, cancelFirst := context.WithCancel(context.Background())
		defer cancelFirst()
		s.StartWorkers(firstCtx)
		requireWorkersRunning(t)

		secondCtx, cancelSecond := context.WithCancel(context.Background())
		defer cancelSecond()
		requireReturns(t, "second StartWorkers", goWithRecover(func() { s.StartWorkers(secondCtx) }))
		for name, n := range runningWorkers() {
			require.LessOrEqual(t, n, 1, "the first %s is still running", name)
		}
		requireWorkersRunning(t)

		// the new workers do not depend on the context of the first ones
		cancelFirst()
		handler.HostDiscoveryChan <- icmpResult()
		require.Eventually(t, func() bool { return s.HostDiscoveryResults.HasIP(workersTestIP) },
			workersTestTimeout, time.Millisecond, "ICMP result not processed")
		handler.Phase.Set(Scan)
		handler.TcpChan <- tcpResult(80)
		require.Eventually(t, func() bool { return s.ScanResults.IPHasPort(workersTestIP, tcpResult(80).port) },
			workersTestTimeout, time.Millisecond, "TCP result not processed")
		handler.UdpChan <- udpResult(53)
		require.Eventually(t, func() bool { return s.ScanResults.IPHasPort(workersTestIP, udpResult(53).port) },
			workersTestTimeout, time.Millisecond, "UDP result not processed")
		requireWorkersRunning(t)

		requireClose(t, s)
		requireReleased(t, s, handler)
		requireNoWorkerGoroutines(t)
	})

	t.Run("start waits for the workers it replaces", func(t *testing.T) {
		entered := make(chan struct{}, workersTestChan)
		gate := make(chan struct{})
		s, handler := newWorkersTestScanner(ranger, Scan, func(*result.HostResult) {
			entered <- struct{}{}
			<-gate
		})

		s.StartWorkers(context.Background())
		handler.TcpChan <- tcpResult(80)
		requireSignal(t, "OnReceive", entered)

		started := goWithRecover(func() { s.StartWorkers(context.Background()) })
		select {
		case err := <-started:
			require.NoError(t, err)
			t.Fatal("StartWorkers returned while a previous worker was processing a result")
		case <-time.After(workersTestGrace):
		}

		close(gate)
		requireReturns(t, "second StartWorkers", started)
		requireWorkersRunning(t)

		requireClose(t, s)
		requireReleased(t, s, handler)
		requireNoWorkerGoroutines(t)
	})
}

func TestScannerStartWorkersWithNilHandler(t *testing.T) {
	newScanner := func(t *testing.T) *Scanner {
		s, _ := newWorkersTestScanner(newWorkersTestRanger(t), Scan, nil)
		s.ListenHandler = nil
		return s
	}

	workers := []struct {
		name  string
		run   func(*Scanner, context.Context)
		phase State
		// send the n-th result, recorded tells whether it was processed
		send     func(handler *ListenHandler, n int)
		recorded func(s *Scanner, n int) bool
	}{
		{
			name:  "ICMPResultWorker",
			run:   (*Scanner).ICMPResultWorker,
			phase: HostDiscovery,
			send: func(handler *ListenHandler, n int) {
				handler.HostDiscoveryChan <- &PkgResult{ipv4: fmt.Sprintf("127.0.0.%d", n)}
			},
			recorded: func(s *Scanner, n int) bool {
				return s.HostDiscoveryResults.HasIP(fmt.Sprintf("127.0.0.%d", n))
			},
		},
		{
			name:     "TCPResultWorker",
			run:      (*Scanner).TCPResultWorker,
			phase:    Scan,
			send:     func(handler *ListenHandler, n int) { handler.TcpChan <- tcpResult(n) },
			recorded: func(s *Scanner, n int) bool { return s.ScanResults.IPHasPort(workersTestIP, tcpResult(n).port) },
		},
		{
			name:     "UDPResultWorker",
			run:      (*Scanner).UDPResultWorker,
			phase:    Scan,
			send:     func(handler *ListenHandler, n int) { handler.UdpChan <- udpResult(n) },
			recorded: func(s *Scanner, n int) bool { return s.ScanResults.IPHasPort(workersTestIP, udpResult(n).port) },
		},
	}

	for _, worker := range workers {
		t.Run(worker.name+" returns", func(t *testing.T) {
			s := newScanner(t)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			requireReturns(t, worker.name, goWithRecover(func() { worker.run(s, ctx) }))
		})

		// The workers are exported: Close can't join one that was not launched by
		// StartWorkers, it must keep using the handler it started with.
		t.Run(worker.name+" outlives the handler of the scanner", func(t *testing.T) {
			s, handler := newWorkersTestScanner(newWorkersTestRanger(t), worker.phase, nil)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			done := goWithRecover(func() { worker.run(s, ctx) })

			requireRecorded := func(n int) {
				t.Helper()
				deadline := time.Now().Add(workersTestTimeout)
				for !worker.recorded(s, n) {
					select {
					case err := <-done:
						t.Fatalf("%s stopped before processing result %d: %v", worker.name, n, err)
					case <-time.After(time.Millisecond):
					}
					require.True(t, time.Now().Before(deadline), "result %d not processed", n)
				}
			}

			worker.send(handler, 1)
			requireRecorded(1)
			requireClose(t, s)
			requireReleased(t, s, handler)
			// the first one may be received by a select entered before Close
			for n := 2; n <= 3; n++ {
				worker.send(handler, n)
				requireRecorded(n)
			}

			cancel()
			requireReturns(t, worker.name, done)
		})
	}

	t.Run("Close", func(t *testing.T) {
		s := newScanner(t)
		requireClose(t, s)
		require.Nil(t, s.ListenHandler)
	})

	t.Run("StartWorkers then Close", func(t *testing.T) {
		s := newScanner(t)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		requireReturns(t, "StartWorkers", goWithRecover(func() { s.StartWorkers(ctx) }))
		requireNoWorkerGoroutines(t)

		requireClose(t, s)
		requireClose(t, s)
		require.Nil(t, s.ListenHandler)
	})
}
