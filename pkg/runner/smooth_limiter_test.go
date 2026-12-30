package runner

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"net"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Ullaakut/nmap/v3"
	"github.com/projectdiscovery/naabu/v2/pkg/port"
	"github.com/projectdiscovery/naabu/v2/pkg/protocol"
	"github.com/projectdiscovery/naabu/v2/pkg/result"
	"github.com/projectdiscovery/naabu/v2/pkg/result/confidence"
	"github.com/projectdiscovery/naabu/v2/pkg/scan"
	"github.com/projectdiscovery/ratelimit"
	"github.com/remeh/sizedwaitgroup"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Pacing is asserted through lower bounds on elapsed time: a slow or stalled
// machine delays tokens, it never makes the limiter grant them early. Upper
// bounds only tell a prompt return from one that waited for a token, so the two
// outcomes are kept hundreds of milliseconds apart.

// Runner.limiter must accept both limiters.
var (
	_ rateLimiter = (*smoothLimiter)(nil)
	_ rateLimiter = (*ratelimit.Limiter)(nil)
)

const (
	// smoothCatchUp is how much of the schedule the limiter may recover after a
	// timer that fired late.
	smoothCatchUp = 2 * time.Millisecond
	// smoothPrompt bounds a call that gives up without waiting for a token.
	smoothPrompt = 50 * time.Millisecond
	// smoothHang turns a call that never returns into a failure.
	smoothHang = 10 * time.Second
)

// takeSmoothTokens takes n tokens from a single goroutine and returns when each
// one was granted, relative to the moment right before the first call.
func takeSmoothTokens(t *testing.T, limiter rateLimiter, n int) []time.Duration {
	t.Helper()

	done := make(chan []time.Duration, 1)
	go func() {
		granted := make([]time.Duration, 0, n)
		start := time.Now()
		for range n {
			limiter.Take()
			granted = append(granted, time.Since(start))
		}
		done <- granted
	}()

	select {
	case granted := <-done:
		return granted
	case <-time.After(smoothHang):
		require.FailNowf(t, "limiter blocked", "%d tokens were not granted within %s", n, smoothHang)
		return nil
	}
}

// takeSmoothConcurrently takes n tokens overall from goroutines released at the
// same instant. It returns when each token was granted, relative to that instant
// and in ascending order. onGrant, if set, runs after each token.
func takeSmoothConcurrently(t *testing.T, limiter rateLimiter, goroutines, n int, onGrant func()) []time.Duration {
	t.Helper()

	var (
		mu      sync.Mutex
		wg      sync.WaitGroup
		taken   atomic.Int64
		start   time.Time
		granted = make([]time.Duration, 0, n)
		begin   = make(chan struct{})
		done    = make(chan struct{})
	)
	for range goroutines {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-begin
			for taken.Add(1) <= int64(n) {
				limiter.Take()
				at := time.Since(start)
				if onGrant != nil {
					onGrant()
				}
				mu.Lock()
				granted = append(granted, at)
				mu.Unlock()
			}
		}()
	}
	start = time.Now()
	close(begin)
	go func() {
		wg.Wait()
		close(done)
	}()

	select {
	case <-done:
		slices.Sort(granted)
		return granted
	case <-time.After(smoothHang):
		require.FailNowf(t, "limiter blocked", "%d tokens were not granted within %s", n, smoothHang)
		return nil
	}
}

// requireNoSmoothBurst checks every run of consecutive tokens taken by a single
// goroutine. Token i+1 is only requested once token i was recorded, so tokens i
// to j span at least j-i-1 intervals, minus what a late timer may recover. This
// holds no matter how the goroutine is scheduled.
func requireNoSmoothBurst(t *testing.T, granted []time.Duration, interval time.Duration) {
	t.Helper()

	for i := range granted {
		for j := i + 2; j < len(granted); j++ {
			atLeast := time.Duration(j-i-1)*interval - smoothCatchUp
			require.GreaterOrEqualf(t, granted[j]-granted[i], atLeast,
				"tokens %d to %d were granted in a burst, one is due every %s", i, j, interval)
		}
	}
}

// TestRateIntervalExact checks the interval to the nanosecond. The timing based
// tests need some slack, which would hide an interval that is rounded down and
// therefore slightly faster than the configured rate.
func TestRateIntervalExact(t *testing.T) {
	tests := []struct {
		rate int
		want time.Duration
	}{
		// not positive: one per second. math.MinInt is math.MinInt64 on 64-bit
		// platforms and keeps the test compiling on the others.
		{rate: math.MinInt, want: time.Second},
		{rate: -5, want: time.Second},
		{rate: -1, want: time.Second},
		{rate: 0, want: time.Second},
		// divisors of one second: rounding up must not add anything
		{rate: 1, want: time.Second},
		{rate: 2, want: 500 * time.Millisecond},
		{rate: 25, want: 40 * time.Millisecond},
		{rate: 1000, want: time.Millisecond},
		// anything else is rounded up
		{rate: 3, want: 333_333_334 * time.Nanosecond},
		{rate: 7, want: 142_857_143 * time.Nanosecond},
		{rate: 1500, want: 666_667 * time.Nanosecond},
		{rate: 999_999_999, want: 2 * time.Nanosecond},
		// one nanosecond is the shortest interval: never zero, never overflowing
		{rate: 1_000_000_000, want: time.Nanosecond},
		{rate: 1_000_000_001, want: time.Nanosecond},
		{rate: math.MaxInt, want: time.Nanosecond},
	}
	for _, tt := range tests {
		t.Run(fmt.Sprintf("rate=%d", tt.rate), func(t *testing.T) {
			// compare integers, a time.Duration is rounded when printed
			require.Equal(t, tt.want.Nanoseconds(), rateInterval(tt.rate).Nanoseconds())
		})
	}

	for _, rate := range []int{math.MinInt, -5, 0} {
		t.Run(fmt.Sprintf("limiter with rate=%d", rate), func(t *testing.T) {
			limiter := newSmoothLimiter(context.Background(), rate)
			defer limiter.Stop()
			takeSmoothTokens(t, limiter, 1)

			// one per second, as opposed to unlimited
			ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
			defer cancel()
			require.Error(t, limiter.TakeContext(ctx), "the second token is due after one second")
		})
	}
	for _, rate := range []int{1_000_000_000, math.MaxInt} {
		t.Run(fmt.Sprintf("limiter with rate=%d", rate), func(t *testing.T) {
			limiter := newSmoothLimiter(context.Background(), rate)
			defer limiter.Stop()
			takeSmoothTokens(t, limiter, 1000)
		})
	}
}

// TestSmoothLimiterPacing checks that tokens are spread evenly instead of being
// released together at the start of each one second window.
func TestSmoothLimiterPacing(t *testing.T) {
	const (
		rate     = 25
		interval = 40 * time.Millisecond
	)

	t.Run("tokens are evenly spaced", func(t *testing.T) {
		limiter := newSmoothLimiter(context.Background(), rate)
		defer limiter.Stop()

		granted := takeSmoothTokens(t, limiter, 10)

		early := 0
		for _, at := range granted {
			if at < interval {
				early++
			}
		}
		assert.LessOrEqual(t, early, 2, "tokens granted within the first %s: %v", interval, granted)
		// theoretical: 9 * 40ms = 360ms
		require.GreaterOrEqual(t, granted[9], 300*time.Millisecond, "10 tokens were granted in a burst: %v", granted)
		requireNoSmoothBurst(t, granted, interval)
	})

	t.Run("an idle limiter does not save up tokens", func(t *testing.T) {
		limiter := newSmoothLimiter(context.Background(), rate)
		defer limiter.Stop()

		takeSmoothTokens(t, limiter, 1)
		time.Sleep(200 * time.Millisecond) // worth 5 tokens

		granted := takeSmoothTokens(t, limiter, 5)

		// theoretical: 4 * 40ms = 160ms
		require.GreaterOrEqual(t, granted[4], 130*time.Millisecond,
			"tokens due while idle were released in a burst: %v", granted)
		requireNoSmoothBurst(t, granted, interval)
	})

	// Recovering the delay of late timers must stay within smoothCatchUp, which
	// only shows at rates with more than one token due in that time.
	t.Run("late timers are recovered within bounds", func(t *testing.T) {
		for _, idle := range []time.Duration{0, 4 * time.Millisecond, 6 * time.Millisecond, 20 * time.Millisecond} {
			limiter := newSmoothLimiter(context.Background(), 5000)
			limiter.Take()
			time.Sleep(idle) // worth up to 100 tokens
			granted := takeSmoothTokens(t, limiter, 100)
			limiter.Stop()
			requireNoSmoothBurst(t, granted, 200*time.Microsecond)
		}
	})

	// Timers fire up to about one millisecond late. Without recovering that
	// delay, any rate above about 1000/s would be capped there.
	t.Run("late timers do not starve high rates", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("timers may be later than what the limiter recovers")
		}
		const (
			highRate = 10_000
			tokens   = 2000 // 200ms, or 2s at 1000/s
			attempts = 3    // a busy machine may delay one of them
		)
		var elapsed time.Duration
		for range attempts {
			limiter := newSmoothLimiter(context.Background(), highRate)
			elapsed = takeSmoothTokens(t, limiter, tokens)[tokens-1]
			limiter.Stop()
			if elapsed < time.Second {
				return
			}
		}
		require.Failf(t, "limiter too slow", "%d tokens at %d/s took %s", tokens, highRate, elapsed)
	})
}

// TestSmoothLimiterConcurrentNeverExceedsRate checks that the rate also holds
// when many goroutines take tokens at once, as the probes of a scan do.
//
// golang.org/x/time/rate reads the clock before locking, so that goroutines
// overtaking each other are credited the same time twice. That depends on how
// they are scheduled, hence the number of rates and rounds. A limiter without
// such a race passes regardless of the scheduling.
func TestSmoothLimiterConcurrentNeverExceedsRate(t *testing.T) {
	const (
		goroutines = 200
		rounds     = 2
	)

	for _, rate := range []int{2000, 5000, 10_000, 20_000, 50_000} {
		t.Run(fmt.Sprintf("rate=%d", rate), func(t *testing.T) {
			tokens := rate / 5 // about 200ms
			// the first token is immediate, each of the others takes 1/rate seconds
			atLeast := time.Duration(tokens-1) * time.Second / time.Duration(rate) * 98 / 100

			for range rounds {
				limiter := newSmoothLimiter(context.Background(), rate)
				granted := takeSmoothConcurrently(t, limiter, goroutines, tokens, nil)
				limiter.Stop()

				require.Len(t, granted, tokens)
				elapsed := granted[tokens-1]
				require.GreaterOrEqual(t, elapsed, atLeast, "%d tokens were granted at %.0f/s instead of %d/s",
					tokens, float64(tokens-1)/elapsed.Seconds(), rate)
			}
		})
	}
}

// smoothOutcome is how a call to TakeContext ended.
type smoothOutcome struct {
	err error
	at  time.Time
}

func takeSmoothAsync(ctx context.Context, limiter rateLimiter) <-chan smoothOutcome {
	done := make(chan smoothOutcome, 1)
	go func() {
		err := limiter.TakeContext(ctx)
		done <- smoothOutcome{err: err, at: time.Now()}
	}()
	return done
}

func waitSmoothOutcome(t *testing.T, done <-chan smoothOutcome) smoothOutcome {
	t.Helper()

	select {
	case outcome := <-done:
		return outcome
	case <-time.After(smoothHang):
		require.FailNow(t, "limiter blocked", "the call did not return within %s", smoothHang)
		return smoothOutcome{}
	}
}

// parkSmoothGoroutines blocks n goroutines on deep stacks until the test ends.
func parkSmoothGoroutines(t *testing.T, n int) {
	t.Helper()

	var ready, parked sync.WaitGroup
	release := make(chan struct{})
	t.Cleanup(func() {
		close(release)
		parked.Wait()
	})

	var park func(depth int)
	park = func(depth int) {
		if depth > 0 {
			park(depth - 1)
			return
		}
		ready.Done()
		<-release
	}
	for range n {
		ready.Add(1)
		parked.Add(1)
		go func() {
			defer parked.Done()
			park(100)
		}()
	}
	ready.Wait()
}

// stallSmoothProcess freezes every goroutine, and therefore the timers, as it
// happens to a suspended or CPU starved process. It returns how long that took.
// Dumping all the stacks stops the world until they are walked, which takes about
// 50us for each goroutine parked by parkSmoothGoroutines.
func stallSmoothProcess() time.Duration {
	start := time.Now()
	runtime.Stack(make([]byte, 1), true)
	return time.Since(start)
}

func TestSmoothLimiterCancelAndStop(t *testing.T) {
	const (
		rate     = 2 // slow enough to tell giving up from waiting for a token
		interval = 500 * time.Millisecond
		settle   = 50 * time.Millisecond // lets a call reach the point where it blocks
	)

	t.Run("a queued call gives up while another one sleeps", func(t *testing.T) {
		limiter := newSmoothLimiter(context.Background(), rate)
		defer limiter.Stop()
		start := time.Now()
		require.NoError(t, limiter.TakeContext(context.Background()))

		sleeper := takeSmoothAsync(context.Background(), limiter)
		time.Sleep(settle)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		queued := takeSmoothAsync(ctx, limiter)
		time.Sleep(settle)

		cancelledAt := time.Now()
		cancel()
		outcome := waitSmoothOutcome(t, queued)
		require.Error(t, outcome.err)
		require.Less(t, outcome.at.Sub(cancelledAt), smoothPrompt,
			"the queued call waited for the one before it")

		// the call that did not give up is not affected
		outcome = waitSmoothOutcome(t, sleeper)
		require.NoError(t, outcome.err)
		require.GreaterOrEqual(t, outcome.at.Sub(start), interval)
	})

	t.Run("a cancelled sleeper does not use up its token", func(t *testing.T) {
		limiter := newSmoothLimiter(context.Background(), rate)
		defer limiter.Stop()
		start := time.Now()
		require.NoError(t, limiter.TakeContext(context.Background()))

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		sleeper := takeSmoothAsync(ctx, limiter)
		time.Sleep(settle)
		queued := takeSmoothAsync(context.Background(), limiter)
		time.Sleep(settle)

		cancelledAt := time.Now()
		cancel()
		outcome := waitSmoothOutcome(t, sleeper)
		require.Error(t, outcome.err)
		require.Less(t, outcome.at.Sub(cancelledAt), smoothPrompt)

		// the queued call takes over the token due after one interval
		outcome = waitSmoothOutcome(t, queued)
		require.NoError(t, outcome.err)
		require.GreaterOrEqual(t, outcome.at.Sub(start), interval)
		require.Less(t, outcome.at.Sub(start), 2*interval-settle, "the token of the cancelled call was lost")
	})

	t.Run("a call cancelled upfront never gets a token", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		// a select picks randomly among the cases that are ready
		for range 100 {
			limiter := newSmoothLimiter(context.Background(), rate)
			require.Error(t, limiter.TakeContext(ctx), "a token is available, but the call is cancelled")
			// that token is still there
			calledAt := time.Now()
			require.NoError(t, limiter.TakeContext(context.Background()))
			require.Less(t, time.Since(calledAt), interval/2)
			limiter.Stop()
		}
	})

	for name, end := range map[string]func(limiter *smoothLimiter, cancel context.CancelFunc){
		"Stop releases every waiter": func(limiter *smoothLimiter, _ context.CancelFunc) { limiter.Stop() },
		"the context of the limiter releases every waiter": func(_ *smoothLimiter, cancel context.CancelFunc) {
			cancel()
		},
	} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			limiter := newSmoothLimiter(ctx, rate)
			limiter.Take()

			// one of them sleeps until the next token, the others queue behind it
			var waiting []<-chan smoothOutcome
			for range 5 {
				waiting = append(waiting, takeSmoothAsync(context.Background(), limiter))
			}
			taking := make(chan smoothOutcome, 1)
			go func() {
				limiter.Take()
				taking <- smoothOutcome{at: time.Now()}
			}()
			time.Sleep(settle)

			endedAt := time.Now()
			end(limiter, cancel)
			for _, done := range waiting {
				outcome := waitSmoothOutcome(t, done)
				require.Error(t, outcome.err, "the limiter ended before granting a token")
				require.Less(t, outcome.at.Sub(endedAt), smoothPrompt)
			}
			require.Less(t, waitSmoothOutcome(t, taking).at.Sub(endedAt), smoothPrompt)

			// it stays closed, even once the next token would be due
			for range 100 {
				require.Error(t, limiter.TakeContext(context.Background()))
			}
			time.Sleep(time.Until(endedAt.Add(interval)))
			require.Error(t, limiter.TakeContext(context.Background()))
			require.NotPanics(t, func() {
				limiter.Stop()
				limiter.Stop()
			})
		})
	}

	t.Run("a stopped limiter never grants an available token", func(t *testing.T) {
		for range 100 {
			limiter := newSmoothLimiter(context.Background(), rate)
			limiter.Stop()
			require.Error(t, limiter.TakeContext(context.Background()))
		}
	})

	t.Run("a stall of the process is not followed by a burst", func(t *testing.T) {
		const (
			waiters       = 16
			stallRate     = 50
			stallInterval = 20 * time.Millisecond
			atLeastFor    = 3 * stallInterval
			maxGoroutines = 7000 // the race detector supports up to 8128
		)

		var granted []time.Duration
		var stalledFor time.Duration
		parkSmoothGoroutines(t, 2000)
		// a stall that turns out to be too short does not tell anything
		for parked := 3000; parked <= maxGoroutines && stalledFor < atLeastFor; parked += 1000 {
			parkSmoothGoroutines(t, 1000)

			limiter := newSmoothLimiter(context.Background(), stallRate)
			var grants atomic.Int64
			stalled := make(chan time.Duration, 1)
			granted = takeSmoothConcurrently(t, limiter, waiters, waiters, func() {
				if grants.Add(1) == 2 {
					go func() {
						time.Sleep(stallInterval / 2) // the others are waiting for their turn
						stalled <- stallSmoothProcess()
					}()
				}
			})
			stalledFor = <-stalled
			limiter.Stop()
		}
		require.GreaterOrEqual(t, stalledFor, atLeastFor, "the process was not stalled for long enough")

		// The tokens due during the stall are lost, so it delays all the following
		// ones. A burst would make up for it instead. Half of the stall is slack.
		atLeast := (waiters-1)*stallInterval + stalledFor/2
		require.GreaterOrEqual(t, granted[waiters-1], atLeast,
			"tokens due during a stall of %s were released in a burst: %v", stalledFor, granted)
	})
}

// smoothArrival is a connection accepted by smoothListeners.
type smoothArrival struct {
	port int
	at   time.Time
}

// smoothListeners accepts connections on loopback ports and records all of them.
type smoothListeners struct {
	ports []int

	mu       sync.Mutex
	arrivals []smoothArrival
}

func newSmoothListeners(t *testing.T, n int) *smoothListeners {
	t.Helper()

	l := &smoothListeners{}
	for range n {
		listener, err := net.Listen("tcp4", "127.0.0.1:0")
		require.NoError(t, err)
		listenerPort := listener.Addr().(*net.TCPAddr).Port
		l.ports = append(l.ports, listenerPort)

		stopped := make(chan struct{})
		go func() {
			defer close(stopped)
			for {
				conn, err := listener.Accept()
				if err != nil {
					return
				}
				now := time.Now()
				_ = conn.Close()
				l.mu.Lock()
				l.arrivals = append(l.arrivals, smoothArrival{port: listenerPort, at: now})
				l.mu.Unlock()
			}
		}()
		t.Cleanup(func() {
			_ = listener.Close()
			<-stopped
		})
	}
	return l
}

func (l *smoothListeners) count() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.arrivals)
}

// portList returns the ports as expected by Options.Ports.
func (l *smoothListeners) portList() string {
	list := make([]string, 0, len(l.ports))
	for _, p := range l.ports {
		list = append(list, strconv.Itoa(p))
	}
	return strings.Join(list, ",")
}

// waitForEach waits until every port received exactly one connection and returns
// when they arrived, in ascending order.
func (l *smoothListeners) waitForEach(t *testing.T) []time.Time {
	t.Helper()

	// connections may be accepted slightly after the dial returned
	require.Eventually(t, func() bool { return l.count() >= len(l.ports) }, 2*time.Second, time.Millisecond,
		"every port must receive a connection")

	l.mu.Lock()
	defer l.mu.Unlock()
	var reached []int
	var at []time.Time
	for _, arrival := range l.arrivals {
		reached = append(reached, arrival.port)
		at = append(at, arrival.at)
	}
	require.ElementsMatch(t, l.ports, reached, "every port must receive exactly one connection")
	slices.SortFunc(at, time.Time.Compare)
	return at
}

// requireSmoothConns checks that connections opened since start took at least the
// given time, and that no 4 consecutive ones, which take 3 intervals when paced,
// arrived within a single one.
//
// The time is not measured from the first connection: recording that one late
// would shorten it, and fail the test on a busy machine. The second check covers
// a burst that follows a slow start.
func requireSmoothConns(t *testing.T, start time.Time, at []time.Time, atLeast, interval time.Duration) {
	t.Helper()

	offsets := make([]time.Duration, 0, len(at))
	for _, a := range at {
		offsets = append(offsets, a.Sub(start))
	}
	assert.GreaterOrEqual(t, offsets[len(offsets)-1], atLeast, "connections arrived in a burst: %v", offsets)
	for i := 3; i < len(offsets); i++ {
		require.GreaterOrEqual(t, offsets[i]-offsets[i-3], interval,
			"connections %d to %d arrived in a burst: %v", i-3, i, offsets)
	}
}

const smoothWarmUp = time.Second

func smoothScanOptions(ports string, rate int) *Options {
	return &Options{
		Host:              []string{"127.0.0.1"},
		Ports:             ports,
		ScanType:          ConnectScan,
		IPVersion:         []string{scan.IPv4},
		Rate:              rate,
		Retries:           1,
		WarmUpTime:        int(smoothWarmUp / time.Second), // 0 would be two seconds
		SkipHostDiscovery: true,
		Timeout:           2 * time.Second,
		DisableStdout:     true,
		OnReceive:         func(*result.HostResult) {},
	}
}

// TestSmoothConnectScanPacing runs a whole connect scan and checks, from the
// point of view of the scanned services, that it does not connect in bursts.
func TestSmoothConnectScanPacing(t *testing.T) {
	const rate = 25 // one connection every 40ms

	listeners := newSmoothListeners(t, 8)
	options := smoothScanOptions(listeners.portList(), rate)
	var mu sync.Mutex
	var discovered []int
	options.OnReceive = func(hostResult *result.HostResult) {
		mu.Lock()
		defer mu.Unlock()
		for _, p := range hostResult.Ports {
			discovered = append(discovered, p.Port)
		}
	}
	runner, err := NewRunner(options)
	require.NoError(t, err)
	defer func() { require.NoError(t, runner.Close()) }()

	ctx, cancel := context.WithTimeout(context.Background(), smoothHang)
	defer cancel()
	start := time.Now()
	require.NoError(t, runner.RunEnumeration(ctx))

	mu.Lock()
	require.ElementsMatch(t, listeners.ports, discovered, "every open port must be reported once")
	mu.Unlock()

	// theoretical: 7 * 40ms = 280ms
	requireSmoothConns(t, start, listeners.waitForEach(t), 250*time.Millisecond, 40*time.Millisecond)
}

// cancelSmoothScan starts a connect scan, waits for the first connections, cancels
// it after a further delay and closes the runner. It returns the connections
// received before and after the cancellation, and how long the scan took to end.
func cancelSmoothScan(t *testing.T, runner *Runner, listeners *smoothListeners, conns int, delay time.Duration) (before, after int, took time.Duration) {
	t.Helper()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- runner.RunEnumeration(ctx) }()

	require.Eventually(t, func() bool { return listeners.count() >= conns }, smoothHang, time.Millisecond,
		"the scan must make progress before being cancelled")
	time.Sleep(delay)

	before = listeners.count()
	cancelledAt := time.Now()
	cancel()
	select {
	case err := <-done:
		took = time.Since(cancelledAt)
		// both a clean stop and reporting the cancellation are fine
		if err != nil {
			require.ErrorIs(t, err, context.Canceled)
		}
	case <-time.After(3 * smoothHang):
		require.FailNow(t, "the scan did not return after being cancelled")
	}

	// connections opened right before returning might not be recorded yet
	time.Sleep(100 * time.Millisecond)
	after = listeners.count() - before
	require.NoError(t, runner.Close())
	return before, after, took
}

// TestSmoothConnectScanCancelStopsProbes checks that the probes waiting for a
// token when the scan is cancelled give up instead of connecting anyway.
func TestSmoothConnectScanCancelStopsProbes(t *testing.T) {
	// the warm up still runs after a cancellation
	const returnsWithin = smoothWarmUp + time.Second

	t.Run("probes waiting for a token", func(t *testing.T) {
		const rate = 10 // one connection every 100ms, up to 10 probes waiting

		listeners := newSmoothListeners(t, 20)
		runner, err := NewRunner(smoothScanOptions(listeners.portList(), rate))
		require.NoError(t, err)

		before, after, took := cancelSmoothScan(t, runner, listeners, 2, 30*time.Millisecond)

		assert.LessOrEqual(t, before, 5, "the scan started with a burst")
		// at most the probe that got its token during the cancellation
		assert.LessOrEqual(t, after, 2, "the scan kept connecting after being cancelled")
		assert.Less(t, took, returnsWithin, "the scan did not stop promptly")
	})

	// A rate that is not positive must neither be unlimited nor lift the limit on
	// the goroutines, as sizedwaitgroup.New(0) does.
	for _, tt := range []struct {
		name  string
		rate  int
		proxy bool
	}{
		{name: "rate=0", rate: 0},
		{name: "rate=-5", rate: -5},
		{name: "rate=1 halved to 0 by the proxy", rate: 1, proxy: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var listeners *smoothListeners
			var options *Options
			if tt.proxy {
				// each probe connects to the proxy, which hangs up on it
				listeners = newSmoothListeners(t, 1)
				options = smoothScanOptions("1-15", tt.rate)
				options.Proxy = net.JoinHostPort("127.0.0.1", listeners.portList())
			} else {
				listeners = newSmoothListeners(t, 15)
				options = smoothScanOptions(listeners.portList(), tt.rate)
			}
			runner, err := NewRunner(options)
			require.NoError(t, err)

			before, after, took := cancelSmoothScan(t, runner, listeners, 1, 150*time.Millisecond)

			// one connection per second
			assert.LessOrEqual(t, before, 2, "the scan was not paced")
			assert.LessOrEqual(t, after, 2, "the scan kept connecting after being cancelled")
			assert.Less(t, took, returnsWithin, "the scan did not stop promptly")
			assert.Equal(t, 1, runner.options.Rate, "the rate must be clamped")
			assert.Equal(t, 1, runner.wgscan.Size, "the number of concurrent probes must be limited")
		})
	}

	// The probes below wait for a token that is due in one hour.
	newBlockedRunner := func(t *testing.T) *Runner {
		t.Helper()
		runner, err := NewRunner(smoothScanOptions("80", 1))
		require.NoError(t, err)
		t.Cleanup(func() { require.NoError(t, runner.Close()) })
		runner.limiter = ratelimit.New(context.Background(), 1, time.Hour)
		runner.limiter.Take()
		runner.wgscan = sizedwaitgroup.New(1)
		return runner
	}
	requireGivesUp := func(t *testing.T, probe func(ctx context.Context)) {
		t.Helper()
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		done := make(chan struct{})
		go func() {
			defer close(done)
			probe(ctx)
		}()
		select {
		case <-done:
			require.FailNow(t, "the probe did not wait for a token")
		case <-time.After(50 * time.Millisecond):
		}
		cancel()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			require.FailNow(t, "the probe ignores the cancellation while waiting for a token")
		}
	}

	t.Run("handleHostPort", func(t *testing.T) {
		runner := newBlockedRunner(t)
		listeners := newSmoothListeners(t, 1)
		target := &port.Port{Port: listeners.ports[0], Protocol: protocol.TCP}

		requireGivesUp(t, func(ctx context.Context) {
			runner.wgscan.Add()
			runner.handleHostPort(ctx, "127.0.0.1", "", target)
		})
		time.Sleep(50 * time.Millisecond)
		require.Zero(t, listeners.count(), "the probe connected without a token")
		require.False(t, runner.scanner.ScanResults.IPHasPort("127.0.0.1", target))
	})

	// raw packets without the fast SYN sender, e.g. UDP
	t.Run("smart scan", func(t *testing.T) {
		runner := newBlockedRunner(t)
		_, network, err := net.ParseCIDR("192.0.2.0/29")
		require.NoError(t, err)
		targets := []*net.IPNet{network}

		requireGivesUp(t, func(ctx context.Context) {
			runner.scanSinglePortOnTargets(ctx, targets, buildTargetIndex(targets),
				&port.Port{Port: 53, Protocol: protocol.UDP}, 8, true, nil, nil, 1)
		})
	})
}

// TestSmoothConnectVerificationSingleHostMultiPortPacing checks that the
// verification paces each connection and not each host, without changing which
// results it keeps.
func TestSmoothConnectVerificationSingleHostMultiPortPacing(t *testing.T) {
	const (
		host = "127.0.0.1"
		rate = 25 // one connection every 40ms
	)

	listeners := newSmoothListeners(t, 6)
	runner, err := NewRunner(smoothScanOptions("80", rate))
	require.NoError(t, err)
	defer func() { require.NoError(t, runner.Close()) }()

	for _, p := range listeners.ports {
		runner.scanner.ScanResults.AddPort(host, &port.Port{Port: p, Protocol: protocol.TCP})
	}
	// the scan of this host was truncated and one of its ports was closed
	runner.scanner.ScanResults.AddSkipped(host)
	runner.scanner.ScanResults.AddClosedPort(host, &port.Port{Port: 1, Protocol: protocol.TCP})

	start := time.Now()
	runner.ConnectVerification()

	var verified []int
	hosts := 0
	for hostResult := range runner.scanner.ScanResults.GetIPsPorts() {
		hosts++
		assert.Equal(t, host, hostResult.IP)
		assert.Equal(t, confidence.Low, hostResult.Confidence, "the host must still be marked as truncated")
		for _, p := range hostResult.Ports {
			verified = append(verified, p.Port)
		}
	}
	require.Equal(t, 1, hosts)
	require.ElementsMatch(t, listeners.ports, verified, "every open port must survive the verification")
	require.Len(t, runner.scanner.ScanResults.GetClosedPorts()[host], 1, "closed ports must be kept")

	// theoretical: 5 * 40ms = 200ms
	requireSmoothConns(t, start, listeners.waitForEach(t), 180*time.Millisecond, 40*time.Millisecond)
}

// TestNmapServiceCPEsPreserved checks that the CPEs reported by nmap reach the
// scan results, both for ports already found by naabu and for new ones.
func TestNmapServiceCPEsPreserved(t *testing.T) {
	const host = "192.0.2.10" // not private, so that GetIPsPorts skips the ARP lookup

	open := nmap.State{State: "open"}
	known := nmap.Port{ID: 443, Protocol: "tcp", State: open, Service: nmap.Service{
		Name:    "http",
		Product: "nginx",
		Version: "1.18.0",
		CPEs:    []nmap.CPE{"cpe:/a:igor_sysoev:nginx:1.18.0", "cpe:/o:linux:linux_kernel"},
	}}
	added := nmap.Port{ID: 53, Protocol: "udp", State: open, Service: nmap.Service{
		Name: "domain",
		CPEs: []nmap.CPE{"cpe:/a:isc:bind:9.18.1"},
	}}
	want := map[int][]string{
		443: {"cpe:/a:igor_sysoev:nginx:1.18.0", "cpe:/o:linux:linux_kernel"},
		53:  {"cpe:/a:isc:bind:9.18.1"},
	}

	r := &Runner{options: &Options{}, scanner: &scan.Scanner{ScanResults: result.NewResult()}}
	for _, nmapPort := range []nmap.Port{known, added} {
		converted := r.convertNmapPortToNaabuPort(nmapPort)
		require.NotNil(t, converted.Service)
		require.Equal(t, want[converted.Port], converted.Service.CPEs)
	}

	r.scanner.ScanResults.AddPort(host, &port.Port{Port: 443, Protocol: protocol.TCP})
	r.integrateNmapResults(&nmap.Run{Hosts: []nmap.Host{{
		Addresses: []nmap.Address{{Addr: host}},
		Ports:     []nmap.Port{known, added},
	}}})

	got := make(map[int][]string)
	for hostResult := range r.scanner.ScanResults.GetIPsPorts() {
		require.Equal(t, host, hostResult.IP)
		for _, p := range hostResult.Ports {
			require.NotNil(t, p.Service, "port %d has no service", p.Port)
			got[p.Port] = p.Service.CPEs

			// consumers of the JSON output rely on the name of the field
			encoded, err := json.Marshal(p.Service)
			require.NoError(t, err)
			var decoded struct {
				CPEs []string `json:"cpes"`
			}
			require.NoError(t, json.Unmarshal(encoded, &decoded))
			require.Equal(t, want[p.Port], decoded.CPEs)
		}
	}
	require.Equal(t, want, got)
}
