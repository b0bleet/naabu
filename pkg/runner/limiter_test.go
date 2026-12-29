package runner

import (
	"context"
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

	"github.com/projectdiscovery/naabu/v2/pkg/port"
	"github.com/projectdiscovery/naabu/v2/pkg/protocol"
	"github.com/projectdiscovery/naabu/v2/pkg/result"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The pacing assertions below are lower bounds on elapsed time: a slow or
// stalled machine delays tokens, it never makes the limiter grant them early.
// Upper bounds only exist to turn a hang into a failure and are very generous.

// takeTokens takes n tokens sequentially and returns when each one was granted,
// relative to the moment right before the first Take. It fails the test if the
// limiter does not hand out all the tokens within maxWait.
func takeTokens(t *testing.T, limiter rateLimiter, n int, maxWait time.Duration) []time.Duration {
	t.Helper()

	done := make(chan []time.Duration, 1)
	go func() {
		granted := make([]time.Duration, 0, n)
		start := time.Now()
		for i := 0; i < n; i++ {
			limiter.Take()
			granted = append(granted, time.Since(start))
		}
		done <- granted
	}()

	select {
	case granted := <-done:
		return granted
	case <-time.After(maxWait):
		require.FailNowf(t, "limiter blocked", "%d tokens were not granted within %s", n, maxWait)
		return nil
	}
}

// grantedBefore counts the tokens granted strictly before the given offset
func grantedBefore(granted []time.Duration, offset time.Duration) int {
	count := 0
	for _, at := range granted {
		if at < offset {
			count++
		}
	}
	return count
}

// TestNewRateLimiterSmoothPacing checks that tokens are spread evenly instead of
// being released all at once at the beginning of each one second window.
func TestNewRateLimiterSmoothPacing(t *testing.T) {
	const (
		rate     = 25
		tokens   = 10
		interval = 40 * time.Millisecond // time.Second / rate
	)

	limiter := newRateLimiter(context.Background(), rate)
	require.NotNil(t, limiter)
	defer limiter.Stop()

	granted := takeTokens(t, limiter, tokens, 5*time.Second)

	// theoretical: 9 * 40ms = 360ms
	assert.GreaterOrEqual(t, granted[tokens-1], 300*time.Millisecond,
		"%d tokens at %d/s were granted in a burst: %v", tokens, rate, granted)
	assert.LessOrEqual(t, grantedBefore(granted, interval), 2,
		"more than 2 tokens were granted within the first %s: %v", interval, granted)
}

// TestNewRateLimiterDoesNotAccumulateBurst checks that an idle limiter does not
// save up tokens: after a pause the next takes must still be paced (burst = 1).
func TestNewRateLimiterDoesNotAccumulateBurst(t *testing.T) {
	limiter := newRateLimiter(context.Background(), 25)
	require.NotNil(t, limiter)
	defer limiter.Stop()

	takeTokens(t, limiter, 1, 5*time.Second)
	time.Sleep(200 * time.Millisecond) // worth 5 tokens at 25/s

	granted := takeTokens(t, limiter, 5, 5*time.Second)

	// theoretical: 4 * 40ms = 160ms
	assert.GreaterOrEqual(t, granted[4], 130*time.Millisecond,
		"tokens accumulated while idle were released in a burst: %v", granted)
}

// TestNewRateLimiterEdgeCases checks that unusual rates neither panic (e.g. on a
// division by zero), nor block forever, and that the limiter can be stopped.
func TestNewRateLimiterEdgeCases(t *testing.T) {
	for _, rate := range []int{0, -5, 1, 1500, 2_000_000_000} {
		t.Run(fmt.Sprintf("rate=%d", rate), func(t *testing.T) {
			var limiter rateLimiter
			require.NotPanics(t, func() {
				limiter = newRateLimiter(context.Background(), rate)
			})
			require.NotNil(t, limiter)

			// a scan with this rate must be able to make progress
			takeTokens(t, limiter, 1, 5*time.Second)

			require.NotPanics(t, limiter.Stop)
		})
	}
}

// TestNewRateLimiterNeverExceedsRate checks that the interval between tokens is
// never rounded in a way that allows more than rate tokens per second.
func TestNewRateLimiterNeverExceedsRate(t *testing.T) {
	tests := []struct {
		rate   int
		tokens int
	}{
		{rate: 3, tokens: 4},      // 333.3ms per token, 1s in total
		{rate: 7, tokens: 4},      // 142.8ms per token, ~428ms in total
		{rate: 1500, tokens: 301}, // 666.6us per token, 200ms in total
	}

	for _, tt := range tests {
		t.Run(fmt.Sprintf("rate=%d", tt.rate), func(t *testing.T) {
			limiter := newRateLimiter(context.Background(), tt.rate)
			require.NotNil(t, limiter)
			defer limiter.Stop()

			granted := takeTokens(t, limiter, tt.tokens, 10*time.Second)

			// The first token is immediate, each of the others costs 1/rate seconds.
			// Allow 1% for the floating point math inside the limiter.
			atLeast := time.Duration(tt.tokens-1) * time.Second / time.Duration(tt.rate) * 99 / 100
			assert.GreaterOrEqual(t, granted[tt.tokens-1], atLeast,
				"%d tokens were granted faster than %d/s", tt.tokens, tt.rate)

			if tt.rate == 3 {
				// tokens are due at 0ms, 334ms and 667ms
				assert.LessOrEqual(t, grantedBefore(granted, 600*time.Millisecond), 2,
					"too many tokens granted within 600ms: %v", granted)
			}
		})
	}
}

// connRecorder accepts TCP connections on a set of loopback listeners and
// records when the first connection to each one of them arrived.
type connRecorder struct {
	mu        sync.Mutex
	firstSeen map[string]time.Time
}

func newConnRecorder() *connRecorder {
	return &connRecorder{firstSeen: make(map[string]time.Time)}
}

// listen binds an ephemeral port on ip until the end of the test
func (c *connRecorder) listen(t *testing.T, ip string) *net.TCPAddr {
	t.Helper()

	listener, err := net.Listen("tcp4", net.JoinHostPort(ip, "0"))
	require.NoError(t, err)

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

			c.mu.Lock()
			if _, ok := c.firstSeen[listener.Addr().String()]; !ok {
				c.firstSeen[listener.Addr().String()] = now
			}
			c.mu.Unlock()
		}
	}()

	t.Cleanup(func() {
		_ = listener.Close()
		<-stopped
	})

	return listener.Addr().(*net.TCPAddr)
}

// count returns how many listeners were reached so far
func (c *connRecorder) count() int {
	c.mu.Lock()
	defer c.mu.Unlock()

	return len(c.firstSeen)
}

// span returns the time elapsed between the first and the last listener reached
func (c *connRecorder) span() time.Duration {
	c.mu.Lock()
	defer c.mu.Unlock()

	var first, last time.Time
	for _, at := range c.firstSeen {
		if first.IsZero() || at.Before(first) {
			first = at
		}
		if at.After(last) {
			last = at
		}
	}
	return last.Sub(first)
}

// TestConnectScanPacing runs a full connect scan and checks, from the point of
// view of the scanned services, that connections are not opened in a burst.
func TestConnectScanPacing(t *testing.T) {
	const listeners = 8

	recorder := newConnRecorder()
	var openPorts []int
	var portList []string
	for i := 0; i < listeners; i++ {
		addr := recorder.listen(t, "127.0.0.1")
		openPorts = append(openPorts, addr.Port)
		portList = append(portList, strconv.Itoa(addr.Port))
	}

	var mu sync.Mutex
	var discovered []int

	options := &Options{
		Host:              []string{"127.0.0.1"},
		Ports:             strings.Join(portList, ","),
		ScanType:          ConnectScan,
		Rate:              20, // one connection every 50ms
		Retries:           1,
		WarmUpTime:        0,
		SkipHostDiscovery: true,
		Timeout:           2 * time.Second,
		Silent:            true,
		OnReceive: func(hostResult *result.HostResult) {
			mu.Lock()
			defer mu.Unlock()
			for _, p := range hostResult.Ports {
				discovered = append(discovered, p.Port)
			}
		},
	}

	runner, err := NewRunner(options)
	require.NoError(t, err)
	defer func() {
		require.NoError(t, runner.Close())
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	require.NoError(t, runner.RunEnumeration(ctx))

	mu.Lock()
	assert.ElementsMatch(t, openPorts, discovered, "all the open ports must be discovered")
	mu.Unlock()

	require.Eventually(t, func() bool { return recorder.count() == listeners },
		2*time.Second, 5*time.Millisecond, "every listener must receive a connection")

	// theoretical: 7 * 50ms = 350ms. Measured on the listeners because
	// RunEnumeration also includes a fixed warm up sleep.
	assert.GreaterOrEqual(t, recorder.span(), 250*time.Millisecond,
		"%d connections at %d/s were opened in a burst", listeners, options.Rate)
}

// TestConnectVerificationPacing checks that the verification phase, which has its
// own limiter, spreads the hosts to verify and preserves the verified ports.
func TestConnectVerificationPacing(t *testing.T) {
	if runtime.GOOS != "linux" && runtime.GOOS != "windows" {
		t.Skip("requires the whole 127.0.0.0/8 range to be bound to the loopback interface")
	}

	const hosts = 6

	options := &Options{
		Host:              []string{"127.0.0.1"},
		Ports:             "80",
		ScanType:          ConnectScan,
		Rate:              20, // one host every 50ms
		Retries:           1,
		SkipHostDiscovery: true,
		Timeout:           2 * time.Second,
		Silent:            true,
		Verify:            true,
	}

	runner, err := NewRunner(options)
	require.NoError(t, err)
	defer func() {
		require.NoError(t, runner.Close())
	}()

	recorder := newConnRecorder()
	var expected []string
	for i := 1; i <= hosts; i++ {
		addr := recorder.listen(t, fmt.Sprintf("127.0.0.%d", i))
		expected = append(expected, addr.String())
		runner.scanner.ScanResults.AddPort(addr.IP.String(), &port.Port{Port: addr.Port, Protocol: protocol.TCP})
	}

	runner.ConnectVerification()

	var verified []string
	for hostResult := range runner.scanner.ScanResults.GetIPsPorts() {
		for _, p := range hostResult.Ports {
			verified = append(verified, net.JoinHostPort(hostResult.IP, strconv.Itoa(p.Port)))
		}
	}
	assert.ElementsMatch(t, expected, verified, "all the verified ports must be preserved")

	require.Eventually(t, func() bool { return recorder.count() == hosts },
		2*time.Second, 5*time.Millisecond, "every listener must receive a connection")

	// theoretical: 5 * 50ms = 250ms
	assert.GreaterOrEqual(t, recorder.span(), 180*time.Millisecond,
		"%d hosts at %d/s were verified in a burst", hosts, options.Rate)
}

// TestRateIntervalExact checks the interval between tokens to the nanosecond.
// The timing based tests above need some slack, which is enough to hide an
// interval truncated by one nanosecond, i.e. slightly faster than the rate.
func TestRateIntervalExact(t *testing.T) {
	tests := []struct {
		rate int
		want time.Duration
	}{
		// not positive: clamped to one per second
		{rate: math.MinInt, want: time.Second},
		{rate: -5, want: time.Second},
		{rate: 0, want: time.Second},
		{rate: 1, want: time.Second},
		// not a divisor of one second: rounded up
		{rate: 3, want: 333_333_334 * time.Nanosecond},
		{rate: 7, want: 142_857_143 * time.Nanosecond},
		{rate: 1500, want: 666_667 * time.Nanosecond},
		// divisor of one second: exact, rounding up must not add anything
		{rate: 20, want: 50 * time.Millisecond},
		{rate: 50, want: 20 * time.Millisecond},
		// one nanosecond is the shortest interval, it must never become zero
		{rate: 1_000_000_000, want: time.Nanosecond},
		{rate: 2_000_000_000, want: time.Nanosecond},
		{rate: math.MaxInt, want: time.Nanosecond},
	}

	for _, tt := range tests {
		t.Run(fmt.Sprintf("rate=%d", tt.rate), func(t *testing.T) {
			// compare integers, a time.Duration is rounded when printed
			assert.Equal(t, tt.want.Nanoseconds(), rateInterval(tt.rate).Nanoseconds())
		})
	}

	for _, rate := range []int{math.MinInt, math.MaxInt} {
		t.Run(fmt.Sprintf("limiter with rate=%d", rate), func(t *testing.T) {
			var limiter rateLimiter
			require.NotPanics(t, func() {
				limiter = newRateLimiter(context.Background(), rate)
			})
			require.NotNil(t, limiter)
			defer limiter.Stop()

			takeTokens(t, limiter, 1, 5*time.Second)
		})
	}
}

// TestConnectVerificationSingleHostMultiPortPacing checks that the verification
// phase paces each connection, not each host: the ports of a single host must
// not be dialed in a burst.
func TestConnectVerificationSingleHostMultiPortPacing(t *testing.T) {
	const (
		host  = "127.0.0.1"
		ports = 6
	)

	options := &Options{
		Host:              []string{host},
		Ports:             "80",
		ScanType:          ConnectScan,
		Rate:              20, // one port every 50ms
		Retries:           1,
		SkipHostDiscovery: true,
		Timeout:           2 * time.Second,
		Silent:            true,
		Verify:            true,
	}

	runner, err := NewRunner(options)
	require.NoError(t, err)
	defer func() {
		require.NoError(t, runner.Close())
	}()

	recorder := newConnRecorder()
	var expected []string
	for i := 0; i < ports; i++ {
		addr := recorder.listen(t, host)
		expected = append(expected, addr.String())
		runner.scanner.ScanResults.AddPort(host, &port.Port{Port: addr.Port, Protocol: protocol.TCP})
	}

	runner.ConnectVerification()

	var verified []string
	for hostResult := range runner.scanner.ScanResults.GetIPsPorts() {
		for _, p := range hostResult.Ports {
			verified = append(verified, net.JoinHostPort(hostResult.IP, strconv.Itoa(p.Port)))
		}
	}
	assert.ElementsMatch(t, expected, verified, "all the verified ports must be preserved")

	require.Eventually(t, func() bool { return recorder.count() == ports },
		2*time.Second, 5*time.Millisecond, "every listener must receive a connection")

	// theoretical: 5 * 50ms = 250ms
	assert.GreaterOrEqual(t, recorder.span(), 180*time.Millisecond,
		"%d ports of the same host at %d/s were verified in a burst", ports, options.Rate)
}

// cancelledScan describes how a connect scan reacted to its cancellation
type cancelledScan struct {
	connsAtCancel int           // connections received when the scan was cancelled
	connsTotal    int           // connections received overall
	returnedAfter time.Duration // from the cancellation to the end of the scan
}

// runCancelledScan runs a connect scan of the given number of open ports and
// cancels it once it opened cancelAfter connections and a further delay elapsed.
//
// It waits for the scan to return way longer than what the callers tolerate, so
// that a slow cancellation is reported with the actual figures and the runner is
// not closed while still in use. Each port is probed at most once, therefore the
// listeners reached are also the connections opened.
func runCancelledScan(t *testing.T, rate, listeners, cancelAfter int, delay time.Duration) cancelledScan {
	t.Helper()

	recorder := newConnRecorder()
	var portList []string
	for i := 0; i < listeners; i++ {
		portList = append(portList, strconv.Itoa(recorder.listen(t, "127.0.0.1").Port))
	}

	runner, err := NewRunner(&Options{
		Host:              []string{"127.0.0.1"},
		Ports:             strings.Join(portList, ","),
		ScanType:          ConnectScan,
		Rate:              rate,
		Retries:           1,
		WarmUpTime:        0,
		SkipHostDiscovery: true,
		Timeout:           2 * time.Second,
		Silent:            true,
		OnReceive:         func(*result.HostResult) {},
	})
	require.NoError(t, err)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	done := make(chan error, 1)
	go func() {
		done <- runner.RunEnumeration(ctx)
	}()

	require.Eventually(t, func() bool { return recorder.count() >= cancelAfter },
		10*time.Second, time.Millisecond, "the scan must make progress before being cancelled")
	time.Sleep(delay)

	var scan cancelledScan
	scan.connsAtCancel = recorder.count()
	cancelledAt := time.Now()
	cancel()

	select {
	case err := <-done:
		scan.returnedAfter = time.Since(cancelledAt)
		// both a clean stop and reporting the cancellation are fine
		if err != nil {
			require.ErrorIs(t, err, context.Canceled)
		}
	case <-time.After(60 * time.Second):
		require.FailNow(t, "the scan did not return within 60s from its cancellation")
	}

	// give connections opened right before returning the time to be recorded
	time.Sleep(200 * time.Millisecond)
	scan.connsTotal = recorder.count()

	require.NoError(t, runner.Close())
	return scan
}

// TestConnectScanCancelStopsNewProbes checks that the probes already waiting for
// a token when the scan is cancelled give up instead of connecting anyway.
func TestConnectScanCancelStopsNewProbes(t *testing.T) {
	const (
		listeners = 20
		rate      = 10 // one connection every 100ms, up to 10 waiting probes
	)

	scan := runCancelledScan(t, rate, listeners, 2, 0)

	assert.LessOrEqual(t, scan.connsTotal, 5,
		"the scan kept opening connections after being cancelled: %+v", scan)
	// at most the probe being dialed during the cancellation, plus one of slack
	assert.LessOrEqual(t, scan.connsTotal-scan.connsAtCancel, 2,
		"the scan kept opening connections after being cancelled: %+v", scan)
	// theoretical: 1s to release the waiting probes and 2s of default warm up
	assert.LessOrEqual(t, scan.returnedAfter, 5*time.Second,
		"the scan did not stop promptly: %+v", scan)
}

// TestConnectScanNonPositiveRateCancellable checks that a rate which is not
// positive, paced as one per second, does not queue all the probes upfront: the
// scan would only end, cancelled or not, once each one of them got its token.
func TestConnectScanNonPositiveRateCancellable(t *testing.T) {
	const listeners = 15

	for _, rate := range []int{0, -5} {
		t.Run(fmt.Sprintf("rate=%d", rate), func(t *testing.T) {
			scan := runCancelledScan(t, rate, listeners, 1, 150*time.Millisecond)

			assert.LessOrEqual(t, scan.connsTotal, 3,
				"the scan kept opening connections after being cancelled: %+v", scan)
			// theoretical: 1s to release the waiting probe and 2s of default warm up
			assert.LessOrEqual(t, scan.returnedAfter, 5*time.Second,
				"the scan did not stop promptly: %+v", scan)
		})
	}
}

// takeConcurrently takes n tokens overall from the given number of goroutines,
// all released at the same instant, and returns when each token was granted, in
// ascending order and relative to that instant.
func takeConcurrently(t *testing.T, limiter rateLimiter, goroutines, n int, maxWait time.Duration) []time.Duration {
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

	for i := 0; i < goroutines; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-begin
			for taken.Add(1) <= int64(n) {
				limiter.Take()
				at := time.Since(start)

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
	case <-time.After(maxWait):
		require.FailNowf(t, "limiter blocked", "%d tokens were not granted within %s", n, maxWait)
		return nil
	}
}

// maxInWindow returns the highest number of tokens granted within any window of
// the given length. The tokens must be in ascending order.
func maxInWindow(granted []time.Duration, window time.Duration) int {
	highest := 0
	for first := range granted {
		highest = max(highest, grantedBefore(granted[first:], granted[first]+window))
	}
	return highest
}

// newStaller returns a function that freezes all the goroutines of the process,
// and therefore the timers, for at least the given duration, as it happens when
// the process is suspended or starved of CPU. It returns how long that took.
//
// Dumping the stack of all the goroutines stops the world, for as long as it
// takes to walk them: goroutines are parked on deep stacks until it's enough.
func newStaller(t *testing.T, atLeast time.Duration) func() time.Duration {
	t.Helper()

	const (
		batch = 500
		limit = 6000 // the race detector supports up to 8128 goroutines
		depth = 100  // frames printed at most for each goroutine
	)

	var parked sync.WaitGroup
	release := make(chan struct{})
	t.Cleanup(func() {
		close(release)
		parked.Wait()
	})

	var park func(depth int, ready *sync.WaitGroup)
	park = func(depth int, ready *sync.WaitGroup) {
		if depth > 0 {
			park(depth-1, ready)
			return
		}
		ready.Done()
		<-release
	}

	stall := func() time.Duration {
		start := time.Now()
		runtime.Stack(make([]byte, 1), true)
		return time.Since(start)
	}

	for total := 0; total < limit; total += batch {
		var ready sync.WaitGroup
		for i := 0; i < batch; i++ {
			ready.Add(1)
			parked.Add(1)
			go func() {
				defer parked.Done()
				park(depth, &ready)
			}()
		}
		ready.Wait()

		// leave some margin, the duration is not constant
		if stall() >= atLeast*3/2 {
			return stall
		}
	}

	require.FailNowf(t, "cannot stall", "%d goroutines don't stall the process for %s", limit, atLeast)
	return nil
}

// TestNewRateLimiterConcurrentNeverExceedsRate checks that the rate also holds
// when many goroutines take tokens at the same time, as the probes of a scan do.
func TestNewRateLimiterConcurrentNeverExceedsRate(t *testing.T) {
	const goroutines = 200

	tests := []struct {
		rate   int
		tokens int
	}{
		{rate: 2000, tokens: 400},    // 500us per token, 199.5ms in total
		{rate: 5000, tokens: 500},    // 200us per token, 99.8ms in total
		{rate: 10_000, tokens: 2000}, // 100us per token, 199.9ms in total
	}

	for _, tt := range tests {
		t.Run(fmt.Sprintf("rate=%d", tt.rate), func(t *testing.T) {
			limiter := newRateLimiter(context.Background(), tt.rate)
			require.NotNil(t, limiter)
			defer limiter.Stop()

			granted := takeConcurrently(t, limiter, goroutines, tt.tokens, 20*time.Second)
			require.Len(t, granted, tt.tokens)

			// The first token is immediate, each of the others costs 1/rate seconds.
			// Allow 2% for the resolution of the clock.
			elapsed := granted[tt.tokens-1]
			atLeast := time.Duration(tt.tokens-1) * time.Second / time.Duration(tt.rate) * 98 / 100
			assert.GreaterOrEqual(t, elapsed, atLeast,
				"%d goroutines were granted %d tokens at %.0f/s instead of %d/s",
				goroutines, tt.tokens, float64(tt.tokens-1)/elapsed.Seconds(), tt.rate)
		})
	}
}

// TestNewRateLimiterNoBurstAfterStall checks that goroutines waiting together
// are released one at a time, no matter if tokens became due in the meanwhile
// because nobody took them or because the process was stalled, and that none of
// them has to wait for its turn in order to give up.
func TestNewRateLimiterNoBurstAfterStall(t *testing.T) {
	const (
		rate     = 20
		interval = 50 * time.Millisecond // time.Second / rate
	)

	t.Run("concurrent waiters", func(t *testing.T) {
		const waiters = 10

		limiter := newRateLimiter(context.Background(), rate)
		require.NotNil(t, limiter)
		defer limiter.Stop()

		granted := takeConcurrently(t, limiter, waiters, waiters, 10*time.Second)
		require.Len(t, granted, waiters)

		for i := 1; i < waiters; i++ {
			assert.GreaterOrEqual(t, granted[i]-granted[i-1], 40*time.Millisecond,
				"tokens %d and %d were granted together: %v", i-1, i, granted)
		}
		assert.LessOrEqual(t, maxInWindow(granted, 70*time.Millisecond), 2,
			"3 consecutive tokens were granted within 70ms: %v", granted)
	})

	t.Run("waiters after an idle period", func(t *testing.T) {
		const waiters = 8

		limiter := newRateLimiter(context.Background(), rate)
		require.NotNil(t, limiter)
		defer limiter.Stop()

		limiter.Take()
		time.Sleep(300 * time.Millisecond) // worth 6 tokens

		granted := takeConcurrently(t, limiter, waiters, waiters, 10*time.Second)
		require.Len(t, granted, waiters)

		// theoretical: 7 * 50ms = 350ms
		assert.GreaterOrEqual(t, granted[waiters-1]-granted[0], 280*time.Millisecond,
			"tokens accumulated while idle were released in a burst: %v", granted)
		assert.LessOrEqual(t, grantedBefore(granted, interval), 2,
			"more than 2 tokens were granted within the first %s: %v", interval, granted)
		assert.LessOrEqual(t, maxInWindow(granted, 40*time.Millisecond), 2,
			"more than 2 tokens were granted within 40ms: %v", granted)
	})

	t.Run("waiters during a stall of the process", func(t *testing.T) {
		const (
			waiters       = 12
			stallRate     = 50
			stallInterval = 20 * time.Millisecond // time.Second / stallRate
			stallFor      = 5 * stallInterval
		)

		stall := newStaller(t, stallFor)

		limiter := newRateLimiter(context.Background(), stallRate)
		require.NotNil(t, limiter)
		defer limiter.Stop()

		stalled := make(chan time.Duration, 1)
		go func() {
			time.Sleep(stallInterval * 3 / 2) // 2 tokens granted, 10 waiters
			stalled <- stall()
		}()

		granted := takeConcurrently(t, limiter, waiters, waiters, 10*time.Second)
		require.Len(t, granted, waiters)
		stalledFor := <-stalled
		require.GreaterOrEqual(t, stalledFor, stallFor, "the process was not stalled for long enough")

		// The token granted right before the stall might be recorded after it, along
		// with the one that became due meanwhile. The others must still be paced: 3
		// tokens take 2 intervals, half of that is left as slack.
		assert.LessOrEqual(t, maxInWindow(granted, stallInterval), 2,
			"tokens due during a stall of %s were released in a burst: %v", stalledFor, granted)
	})

	t.Run("cancellation releases all the waiters", func(t *testing.T) {
		const waiters = 20 // the last one is due after 950ms

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		limiter := newRateLimiter(ctx, rate)
		require.NotNil(t, limiter)
		defer limiter.Stop()

		start := time.Now()
		returned := make(chan time.Duration, waiters)
		for i := 0; i < waiters; i++ {
			go func() {
				limiter.Take()
				returned <- time.Since(start)
			}()
		}

		time.Sleep(220 * time.Millisecond)
		cancelledAt := time.Since(start)
		cancel()

		var granted, released []time.Duration
		timeout := time.After(10 * time.Second)
		for i := 0; i < waiters; i++ {
			select {
			case at := <-returned:
				if at < cancelledAt {
					granted = append(granted, at)
				} else {
					released = append(released, at-cancelledAt)
				}
			case <-timeout:
				require.FailNowf(t, "limiter blocked", "%d goroutines are still waiting", waiters-i)
			}
		}
		slices.Sort(granted)
		slices.Sort(released)

		assert.LessOrEqual(t, maxInWindow(granted, 45*time.Millisecond), 2,
			"more than 2 tokens were granted within 45ms: %v", granted)
		require.NotEmpty(t, released, "all the tokens were granted before the cancellation: %v", granted)
		assert.Less(t, released[len(released)-1], 50*time.Millisecond,
			"goroutines kept waiting after the cancellation: %v", released)
	})

	t.Run("cancelled calls do not wait for their turn", func(t *testing.T) {
		// slow enough to tell giving up apart from waiting for the previous one
		limiter := newRateLimiter(context.Background(), 2)
		require.NotNil(t, limiter)
		defer limiter.Stop()

		start := time.Now()
		require.True(t, limiter.TakeContext(context.Background()), "the first token must be granted")

		type outcome struct {
			granted bool
			at      time.Duration
		}
		take := func(ctx context.Context) <-chan outcome {
			done := make(chan outcome, 1)
			go func() {
				granted := limiter.TakeContext(ctx)
				done <- outcome{granted: granted, at: time.Since(start)}
			}()
			return done
		}

		waiting := take(context.Background()) // due after 500ms
		time.Sleep(50 * time.Millisecond)

		cancelledCtx, cancel := context.WithCancel(context.Background())
		cancel()
		calledAt := time.Since(start)
		already := <-take(cancelledCtx)
		assert.False(t, already.granted, "a token was granted to a call cancelled upfront")
		assert.Less(t, already.at-calledAt, 50*time.Millisecond,
			"a call cancelled upfront waited for its turn")

		queuedCtx, cancelQueued := context.WithCancel(context.Background())
		defer cancelQueued()
		queued := take(queuedCtx)
		time.Sleep(50 * time.Millisecond)
		cancelledAt := time.Since(start)
		cancelQueued()
		behind := <-queued
		assert.False(t, behind.granted, "a token was granted to a call cancelled while waiting")
		assert.Less(t, behind.at-cancelledAt, 50*time.Millisecond,
			"a call cancelled while waiting kept waiting for its turn")

		// the calls that gave up must not affect the one that didn't
		select {
		case first := <-waiting:
			assert.True(t, first.granted, "the call which was not cancelled must get its token")
			assert.GreaterOrEqual(t, first.at, 450*time.Millisecond, "the token was granted too early")
		case <-time.After(5 * time.Second):
			require.FailNow(t, "the call which was not cancelled never got its token")
		}
	})
}

// connCounter accepts TCP connections on a set of loopback listeners and counts
// all of them, unlike connRecorder which only considers the first of each one.
type connCounter struct {
	mu    sync.Mutex
	conns map[int]int // connections by port
}

// newConnCounter binds the given number of ephemeral ports on 127.0.0.1 until
// the end of the test and returns them as a list of ports to scan.
func newConnCounter(t *testing.T, listeners int) (*connCounter, string) {
	t.Helper()

	counter := &connCounter{conns: make(map[int]int)}
	var portList []string
	for i := 0; i < listeners; i++ {
		listener, err := net.Listen("tcp4", "127.0.0.1:0")
		require.NoError(t, err)

		listenerPort := listener.Addr().(*net.TCPAddr).Port
		portList = append(portList, strconv.Itoa(listenerPort))

		stopped := make(chan struct{})
		go func() {
			defer close(stopped)
			for {
				conn, err := listener.Accept()
				if err != nil {
					return
				}
				counter.mu.Lock()
				counter.conns[listenerPort]++
				counter.mu.Unlock()
				_ = conn.Close()
			}
		}()

		t.Cleanup(func() {
			_ = listener.Close()
			<-stopped
		})
	}

	return counter, strings.Join(portList, ",")
}

// total returns how many connections were accepted so far
func (c *connCounter) total() int {
	c.mu.Lock()
	defer c.mu.Unlock()

	total := 0
	for _, conns := range c.conns {
		total += conns
	}
	return total
}

// byPort returns how many connections each one of the ports reached received
func (c *connCounter) byPort() map[int]int {
	c.mu.Lock()
	defer c.mu.Unlock()

	conns := make(map[int]int, len(c.conns))
	for p, count := range c.conns {
		conns[p] = count
	}
	return conns
}

// cancelEnumeration runs the enumeration, cancels it once it opened cancelAfter
// connections and closes the runner. It returns the connections received when it
// was cancelled and how long the enumeration took to return since then.
func cancelEnumeration(t *testing.T, options *Options, counter *connCounter, cancelAfter int) (int, time.Duration) {
	t.Helper()

	runner, err := NewRunner(options)
	require.NoError(t, err)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	done := make(chan error, 1)
	go func() {
		done <- runner.RunEnumeration(ctx)
	}()

	require.Eventually(t, func() bool { return counter.total() >= cancelAfter },
		10*time.Second, time.Millisecond, "the scan must make progress before being cancelled")

	connsAtCancel := counter.total()
	cancelledAt := time.Now()
	cancel()

	var returnedAfter time.Duration
	select {
	case err := <-done:
		returnedAfter = time.Since(cancelledAt)
		// both a clean stop and reporting the cancellation are fine
		if err != nil {
			require.ErrorIs(t, err, context.Canceled)
		}
	case <-time.After(60 * time.Second):
		require.FailNow(t, "the scan did not return within 60s from its cancellation")
	}

	// give connections opened right before returning the time to be recorded
	time.Sleep(200 * time.Millisecond)

	require.NoError(t, runner.Close())
	return connsAtCancel, returnedAfter
}

// TestConnectScanCancelSkipsVerification checks that a cancelled scan neither
// waits for late responses nor connects again to the ports it already found.
func TestConnectScanCancelSkipsVerification(t *testing.T) {
	const listeners = 10

	counter, portList := newConnCounter(t, listeners)

	_, returnedAfter := cancelEnumeration(t, &Options{
		Host:              []string{"127.0.0.1"},
		Ports:             portList,
		ScanType:          ConnectScan,
		Rate:              10, // one connection every 100ms
		Retries:           1,
		WarmUpTime:        0,
		SkipHostDiscovery: true,
		Timeout:           2 * time.Second,
		Silent:            true,
		Verify:            true,
		OnReceive:         func(*result.HostResult) {},
	}, counter, 2)

	assert.Less(t, returnedAfter, 1500*time.Millisecond,
		"the scan went through the warm up or the verification after being cancelled")
	assert.LessOrEqual(t, counter.total(), 4,
		"connections were opened after the cancellation: %v", counter.byPort())
	// there is a single retry, only the verification connects to a port again
	for p, conns := range counter.byPort() {
		assert.Equal(t, 1, conns, "port %d was verified after the cancellation", p)
	}
}

// TestConnectScanCancelResumeCoversAllPorts checks that the progress saved by a
// cancelled scan does not include targets that were never probed, otherwise they
// would be skipped when resuming it.
func TestConnectScanCancelResumeCoversAllPorts(t *testing.T) {
	const listeners = 20

	counter, portList := newConnCounter(t, listeners)
	resumeCfg := NewResumeCfg()
	newOptions := func() *Options {
		return &Options{
			Host:              []string{"127.0.0.1"},
			Ports:             portList,
			ScanType:          ConnectScan,
			Rate:              10, // one connection every 100ms
			Retries:           1,
			WarmUpTime:        0,
			SkipHostDiscovery: true,
			Timeout:           2 * time.Second,
			Silent:            true,
			ResumeCfg:         resumeCfg,
			OnReceive:         func(*result.HostResult) {},
		}
	}

	cancelEnumeration(t, newOptions(), counter, 3)

	reached := len(counter.byPort())
	require.Less(t, reached, listeners, "the scan completed despite the cancellation")
	resumeCfg.RLock()
	seed, index := resumeCfg.Seed, resumeCfg.Index
	resumeCfg.RUnlock()
	require.NotZero(t, seed, "the scan can't be resumed without its seed")

	runner, err := NewRunner(newOptions())
	require.NoError(t, err)
	defer func() {
		require.NoError(t, runner.Close())
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	require.NoError(t, runner.RunEnumeration(ctx))
	time.Sleep(200 * time.Millisecond)

	assert.Len(t, counter.byPort(), listeners,
		"ports were skipped: %d were reached before the cancellation, resumed from index %d", reached, index)
	// only the probes in flight during the cancellation have to be repeated
	assert.LessOrEqual(t, counter.total(), listeners+2,
		"the scan started over instead of being resumed: %v", counter.byPort())
}

// TestScanConcurrencyCapped checks that the number of concurrent probes follows
// the rate only within sensible limits.
func TestScanConcurrencyCapped(t *testing.T) {
	tests := []struct {
		rate int
		want int
	}{
		// not positive: sizedwaitgroup would not limit the goroutines at all
		{rate: math.MinInt, want: 1},
		{rate: 0, want: 1},
		// common rates: unchanged
		{rate: 1, want: 1},
		{rate: 50, want: 50},
		{rate: 1500, want: 1500},
		{rate: 4096, want: 4096},
		// capped
		{rate: 100_000, want: 4096},
		{rate: math.MaxInt, want: 4096},
	}

	for _, tt := range tests {
		t.Run(fmt.Sprintf("rate=%d", tt.rate), func(t *testing.T) {
			assert.Equal(t, tt.want, scanConcurrency(tt.rate))
		})
	}
}

// TestActiveStreamCancelStopsPromptly checks that the active stream mode can be
// cancelled while it's going through a large range.
func TestActiveStreamCancelStopsPromptly(t *testing.T) {
	if runtime.GOOS != "linux" && runtime.GOOS != "windows" {
		t.Skip("requires the whole 127.0.0.0/8 range to be bound to the loopback interface")
	}

	counter, portList := newConnCounter(t, 10)

	// 2560 targets, the ones of 127.0.0.1 are open and right after 127.0.0.0
	connsAtCancel, returnedAfter := cancelEnumeration(t, &Options{
		Host:              []string{"127.0.0.0/24"}, // sent through streamChannel
		Ports:             portList,
		ScanType:          ConnectScan,
		Stream:            true,
		Passive:           false,
		Rate:              10, // one connection every 100ms
		Retries:           1,
		SkipHostDiscovery: true,
		Timeout:           2 * time.Second,
		Silent:            true,
		OnReceive:         func(*result.HostResult) {},
	}, counter, 1)

	// waiting for the probes that already have a slot takes up to one second
	assert.Less(t, returnedAfter, 500*time.Millisecond, "the scan did not stop promptly")
	assert.LessOrEqual(t, counter.total()-connsAtCancel, 1,
		"the scan kept opening connections after being cancelled: %v", counter.byPort())
}
