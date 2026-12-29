package runner

import (
	"bufio"
	"context"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"math"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/gologger/levels"
	"github.com/projectdiscovery/gologger/writer"
	"github.com/projectdiscovery/naabu/v2/pkg/port"
	"github.com/projectdiscovery/naabu/v2/pkg/protocol"
	"github.com/projectdiscovery/naabu/v2/pkg/result"
	readerutil "github.com/projectdiscovery/utils/reader"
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

// scanReport tracks everything that is only reported once a scan is over
type scanReport struct {
	output     string // file specified with -o
	nmapMarker string // written by the fake nmap, empty if it's not installed
	results    atomic.Int64
}

// trackReport configures the options to write an output file and to count the
// calls to OnResult.
func trackReport(t *testing.T, options *Options) *scanReport {
	t.Helper()

	report := &scanReport{output: filepath.Join(t.TempDir(), "output.txt")}
	options.Output = report.output
	options.OnResult = func(*result.HostResult) { report.results.Add(1) }
	return report
}

// nmapMarkerEnv is the variable that tells the fake nmap which file to write to
const nmapMarkerEnv = "NAABU_TEST_NMAP_MARKER"

// installFakeNmap configures the options to run nmap and puts a shell script with
// that name before the real one in PATH. Each time it's executed it appends its
// PID to the marker file, then it runs the commands in body, if any.
func (r *scanReport) installFakeNmap(t *testing.T, options *Options, body ...string) {
	t.Helper()

	if runtime.GOOS == "windows" {
		t.Skip("requires a shell script to be used in place of nmap")
	}

	dir := t.TempDir()
	r.nmapMarker = filepath.Join(dir, "executed")
	executable := filepath.Join(dir, "nmap")
	script := append([]string{"#!/bin/sh", `echo "$$" >> "$` + nmapMarkerEnv + `"`}, body...)
	require.NoError(t, os.WriteFile(executable, []byte(strings.Join(script, "\n")+"\n"), 0o755))
	t.Setenv(nmapMarkerEnv, r.nmapMarker)
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))

	found, err := exec.LookPath("nmap")
	require.NoError(t, err)
	require.Equal(t, executable, found, "the real nmap would be executed")

	options.NmapCLI = "nmap -sV"
}

// nmapRuns returns the PID of each execution of the fake nmap so far
func (r *scanReport) nmapRuns() []string {
	content, err := os.ReadFile(r.nmapMarker)
	if err != nil {
		return nil // never executed
	}
	return strings.Fields(string(content))
}

// assertNothing checks that no results were reported at all
func (r *scanReport) assertNothing(t *testing.T) {
	t.Helper()

	r.assertNotReported(t)
	if r.nmapMarker != "" {
		assert.NoFileExists(t, r.nmapMarker, "nmap was executed after the cancellation")
	}
}

// assertNotReported is like assertNothing, but nmap might have been executed
func (r *scanReport) assertNotReported(t *testing.T) {
	t.Helper()

	assert.NoFileExists(t, r.output, "the output file was written after the cancellation")
	assert.Zero(t, r.results.Load(), "OnResult was called after the cancellation")
}

// assertReportedOnce checks that the given ports, as ip:port, of a single host
// were reported exactly once.
func (r *scanReport) assertReportedOnce(t *testing.T, expected []string) {
	t.Helper()

	output, err := os.ReadFile(r.output)
	if assert.NoError(t, err, "the output file must be written") {
		assert.ElementsMatch(t, expected, strings.Fields(string(output)),
			"the output file must contain each port exactly once")
	}
	assert.EqualValues(t, 1, r.results.Load(), "OnResult must be called once for each host")
}

// runningEnumeration is an enumeration in progress on another goroutine
type runningEnumeration struct {
	cancel context.CancelFunc
	done   chan error
}

func startEnumeration(t *testing.T, ctx context.Context, runner *Runner) *runningEnumeration {
	t.Helper()

	ctx, cancel := context.WithCancel(ctx)
	t.Cleanup(cancel)

	enumeration := &runningEnumeration{cancel: cancel, done: make(chan error, 1)}
	go func() {
		enumeration.done <- runner.RunEnumeration(ctx)
	}()
	return enumeration
}

// wait blocks until the enumeration returns, way longer than what is tolerated
// after a cancellation, and requires it to succeed.
func (e *runningEnumeration) wait(t *testing.T) {
	t.Helper()

	e.waitAtMost(t, 30*time.Second)
}

// waitAtMost is like wait, with a custom limit
func (e *runningEnumeration) waitAtMost(t *testing.T, limit time.Duration) {
	t.Helper()

	select {
	case err := <-e.done:
		require.NoError(t, err, "the enumeration must return nil, even if cancelled")
	case <-time.After(limit):
		require.FailNowf(t, "enumeration blocked", "the enumeration did not return within %s", limit)
	}
}

// cancelAndWait returns how long the enumeration took to return once cancelled
func (e *runningEnumeration) cancelAndWait(t *testing.T) time.Duration {
	t.Helper()

	cancelledAt := time.Now()
	e.cancel()
	e.wait(t)
	return time.Since(cancelledAt)
}

// showResultsOnExit reports the results of a cancelled enumeration, that must have
// returned already, as the CLI does once it's interrupted.
func showResultsOnExit(t *testing.T, runner *Runner) {
	t.Helper()

	done := make(chan struct{})
	go func() {
		defer close(done)
		runner.ShowScanResultOnExit()
	}()

	select {
	case <-done:
	case <-time.After(5 * time.Second):
		require.FailNow(t, "the results were not shown within 5s")
	}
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

// targetsFiles returns the files with the merged targets existing in dir
func targetsFiles(t *testing.T, dir string) []string {
	t.Helper()

	files, err := filepath.Glob(filepath.Join(dir, "stdin-input-*"))
	require.NoError(t, err)
	return files
}

// addOpenPorts adds the ports, separated by commas, to the results of the scan of
// 127.0.0.1. It returns them as ip:port.
func addOpenPorts(t *testing.T, runner *Runner, portList string) []string {
	t.Helper()

	var added []string
	for _, p := range strings.Split(portList, ",") {
		portNumber, err := strconv.Atoi(p)
		require.NoError(t, err)
		runner.scanner.ScanResults.AddPort("127.0.0.1", &port.Port{Port: portNumber, Protocol: protocol.TCP})
		added = append(added, net.JoinHostPort("127.0.0.1", p))
	}
	return added
}

// closedPorts returns a list of ports of 127.0.0.1 nobody is listening on
func closedPorts(t *testing.T, n int) string {
	t.Helper()

	var portList []string
	for i := 0; i < n; i++ {
		listener, err := net.Listen("tcp4", "127.0.0.1:0")
		require.NoError(t, err)
		// only once all of them are known, to not get the same one twice
		defer func() { _ = listener.Close() }()
		portList = append(portList, strconv.Itoa(listener.Addr().(*net.TCPAddr).Port))
	}
	return strings.Join(portList, ",")
}

// scannedPorts returns the ports in the results of the scan as ip:port
func scannedPorts(runner *Runner) []string {
	var ports []string
	for hostResult := range runner.scanner.ScanResults.GetIPsPorts() {
		for _, p := range hostResult.Ports {
			ports = append(ports, net.JoinHostPort(hostResult.IP, strconv.Itoa(p.Port)))
		}
	}
	return ports
}

// consoleRecorder is a gologger writer that records what would be printed
type consoleRecorder struct {
	mu       sync.Mutex
	messages map[levels.Level][]string
}

func (c *consoleRecorder) Write(data []byte, level levels.Level) {
	c.mu.Lock()
	defer c.mu.Unlock()

	c.messages[level] = append(c.messages[level], string(data))
}

// results returns what was printed on the standard output
func (c *consoleRecorder) results() string {
	c.mu.Lock()
	defer c.mu.Unlock()

	return strings.Join(c.messages[levels.LevelSilent], "\n")
}

// logs returns what was printed on the standard error
func (c *consoleRecorder) logs() string {
	c.mu.Lock()
	defer c.mu.Unlock()

	var logs []string
	for level, messages := range c.messages {
		if level != levels.LevelSilent {
			logs = append(logs, messages...)
		}
	}
	return strings.Join(logs, "\n")
}

// recordConsole records what is printed with the default verbosity until the end of
// the test. NewRunner might change the verbosity, it has to be called earlier.
func recordConsole(t *testing.T) *consoleRecorder {
	t.Helper()

	recorder := &consoleRecorder{messages: make(map[levels.Level][]string)}
	gologger.DefaultLogger.SetWriter(recorder)
	gologger.DefaultLogger.SetMaxLevel(levels.LevelInfo)
	t.Cleanup(func() {
		gologger.DefaultLogger.SetWriter(writer.NewCLI())
		gologger.DefaultLogger.SetMaxLevel(levels.LevelInfo)
	})
	return recorder
}

// newFIFO creates a named pipe. Whoever is still waiting for the other side of it at
// the end of the test is released.
func newFIFO(t *testing.T) string {
	t.Helper()

	if runtime.GOOS == "windows" {
		t.Skip("requires named pipes to be files")
	}

	// syscall.Mkfifo is not defined on windows, where this file is compiled too
	fifo := filepath.Join(t.TempDir(), "test.fifo")
	output, err := exec.Command("mkfifo", fifo).CombinedOutput()
	require.NoError(t, err, "%s", output)
	releaseFIFO(t, fifo)
	return fifo
}

// releaseFIFO releases whoever is waiting for the other side of a named pipe at the
// end of the test.
func releaseFIFO(t *testing.T, fifo string) {
	t.Cleanup(func() {
		_ = os.Chmod(fifo, 0o600)
		if f, err := os.OpenFile(fifo, os.O_RDWR|syscall.O_NONBLOCK, 0); err == nil {
			_ = f.Close()
		}
	})
}

// TestRunEnumerationCancelSkipsOutputAndNmap checks that a cancelled enumeration
// returns without reporting its partial results, no matter the scan mode: that's
// up to ShowScanResultOnExit, which would otherwise run at the same time.
func TestRunEnumerationCancelSkipsOutputAndNmap(t *testing.T) {
	const listeners = 10

	t.Run("default", func(t *testing.T) {
		counter, portList := newConnCounter(t, listeners)
		options := &Options{
			Host:              []string{"127.0.0.1"},
			Ports:             portList,
			ScanType:          ConnectScan,
			Rate:              10, // one connection every 100ms
			Retries:           1,
			SkipHostDiscovery: true,
			Timeout:           2 * time.Second,
			Silent:            true,
			OnReceive:         func(*result.HostResult) {},
		}
		report := trackReport(t, options)
		report.installFakeNmap(t, options)

		runner, err := NewRunner(options)
		require.NoError(t, err)

		enumeration := startEnumeration(t, context.Background(), runner)
		require.Eventually(t, func() bool { return counter.total() >= 1 },
			10*time.Second, time.Millisecond, "the scan must make progress before being cancelled")
		enumeration.cancelAndWait(t)

		// otherwise there would be nothing to report in the first place
		assert.NotEmpty(t, scannedPorts(runner), "the ports found so far must be preserved")
		report.assertNothing(t)
		require.NoError(t, runner.Close())
	})

	t.Run("active_stream", func(t *testing.T) {
		counter, portList := newConnCounter(t, listeners)
		options := &Options{
			Host:              []string{"127.0.0.1"},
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
		}
		report := trackReport(t, options)

		runner, err := NewRunner(options)
		require.NoError(t, err)

		enumeration := startEnumeration(t, context.Background(), runner)
		require.Eventually(t, func() bool { return counter.total() >= 1 },
			10*time.Second, time.Millisecond, "the scan must make progress before being cancelled")
		enumeration.cancelAndWait(t)

		assert.NotEmpty(t, scannedPorts(runner), "the ports found so far must be preserved")
		report.assertNothing(t)
		require.NoError(t, runner.Close())
	})

	// newPassiveOptions returns the options of a passive scan that doesn't query
	// any external service: only ranges are looked up, not single ports.
	newPassiveOptions := func() *Options {
		return &Options{
			Host:              []string{"127.0.0.1:80"},
			ScanType:          ConnectScan,
			Stream:            true,
			Passive:           true,
			Rate:              10,
			Retries:           1,
			SkipHostDiscovery: true,
			Timeout:           2 * time.Second,
			Silent:            true,
			OnReceive:         func(*result.HostResult) {},
		}
	}

	t.Run("passive_stream", func(t *testing.T) {
		tmpDir := isolateTempDir(t)
		options := newPassiveOptions()
		report := trackReport(t, options)
		report.installFakeNmap(t, options)

		runner, err := NewRunner(options)
		require.NoError(t, err)
		expected := addOpenPorts(t, runner, "80")

		// The only target can't be resolved while the ranger is locked, hence the
		// scan waits for it until it's cancelled, instead of completing earlier.
		runner.scanner.IPRanger.Lock()
		enumeration := startEnumeration(t, context.Background(), runner)
		started := assert.Eventually(t, func() bool { return len(targetsFiles(t, tmpDir)) == 1 },
			10*time.Second, time.Millisecond, "the targets were not loaded")
		time.Sleep(50 * time.Millisecond) // give it the time to enter the stream loop
		enumeration.cancel()
		runner.scanner.IPRanger.Unlock()
		require.True(t, started)
		enumeration.wait(t)

		assert.ElementsMatch(t, expected, scannedPorts(runner), "the ports found so far must be preserved")
		report.assertNothing(t)
		require.NoError(t, runner.Close())
	})

	t.Run("passive_stream_verification", func(t *testing.T) {
		counter, portList := newConnCounter(t, listeners)
		options := newPassiveOptions()
		options.Verify = true
		report := trackReport(t, options)
		report.installFakeNmap(t, options)

		runner, err := NewRunner(options)
		require.NoError(t, err)
		expected := addOpenPorts(t, runner, portList)

		// only the verification connects to the ports
		enumeration := startEnumeration(t, context.Background(), runner)
		require.Eventually(t, func() bool { return counter.total() >= 1 },
			10*time.Second, time.Millisecond, "the verification must make progress before being cancelled")
		enumeration.cancelAndWait(t)

		assert.Less(t, len(counter.byPort()), listeners, "all the ports were verified despite the cancellation")
		assert.ElementsMatch(t, expected, scannedPorts(runner), "the ports not verified yet were lost")
		report.assertNothing(t)
		require.NoError(t, runner.Close())
	})

	for name, onlyHostDiscovery := range map[string]bool{
		"host_discovery":                  true,
		"host_discovery_before_port_scan": false,
	} {
		t.Run(name, func(t *testing.T) {
			counter, portList := newConnCounter(t, 3) // it's disabled with less ports
			options := &Options{
				Host:              []string{"127.0.0.1"},
				Ports:             portList,
				ScanType:          SynScan,
				OnlyHostDiscovery: onlyHostDiscovery,
				WithHostDiscovery: !onlyHostDiscovery,
				WarmUpTime:        2,
				Rate:              1,
				Retries:           1,
				Timeout:           2 * time.Second,
				Silent:            true,
				OnReceive:         func(*result.HostResult) {},
			}
			if !options.shouldDiscoverHosts() || !options.shouldUseRawPackets() {
				t.Skip("requires the privileges to send raw packets")
			}
			report := trackReport(t, options)

			runner, err := NewRunner(options)
			require.NoError(t, err)
			runner.scanner.HostDiscoveryResults.AddIp("127.0.0.1")

			enumeration := startEnumeration(t, context.Background(), runner)
			time.Sleep(100 * time.Millisecond) // the warm up takes 2s
			returnedAfter := enumeration.cancelAndWait(t)

			assert.Less(t, returnedAfter, 1500*time.Millisecond, "the scan did not stop promptly")
			assert.True(t, runner.scanner.HostDiscoveryResults.HasIP("127.0.0.1"),
				"the hosts found so far must be preserved")
			assert.Zero(t, counter.total(), "the ports were scanned after the cancellation")
			report.assertNothing(t)

			// the workers that receive raw packets must not be using the scanner anymore
			require.NoError(t, runner.Close())
		})
	}
}

// TestRunEnumerationCancelNotRequestedStillReports is the counterpart of the test
// above: the results must still be reported by the scans that run to completion,
// including in stream mode, where the targets are loaded in background.
func TestRunEnumerationCancelNotRequestedStillReports(t *testing.T) {
	tests := []struct {
		name            string
		stream, passive bool
		nmap            bool
	}{
		{name: "default", nmap: true},
		{name: "active_stream", stream: true},
		{name: "passive_stream", stream: true, passive: true, nmap: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, portList := newConnCounter(t, 3)
			options := &Options{
				Host:              []string{"127.0.0.1"},
				Ports:             portList,
				ScanType:          ConnectScan,
				Stream:            tt.stream,
				Passive:           tt.passive,
				Rate:              100,
				Retries:           1,
				WarmUpTime:        1,
				SkipHostDiscovery: true,
				Timeout:           2 * time.Second,
				Silent:            true,
				OnReceive:         func(*result.HostResult) {},
			}
			if tt.passive {
				// not looked up on external services, unlike ranges
				options.Host, options.Ports = []string{"127.0.0.1:80"}, ""
			}
			report := trackReport(t, options)
			if tt.nmap {
				report.installFakeNmap(t, options)
			}

			runner, err := NewRunner(options)
			require.NoError(t, err)
			if tt.passive {
				addOpenPorts(t, runner, portList)
			}
			startEnumeration(t, context.Background(), runner).wait(t)

			var expected []string
			for _, p := range strings.Split(portList, ",") {
				expected = append(expected, net.JoinHostPort("127.0.0.1", p))
			}
			output, err := os.ReadFile(report.output)
			require.NoError(t, err, "the output file must be written")
			assert.ElementsMatch(t, expected, strings.Fields(string(output)))
			assert.EqualValues(t, 1, report.results.Load(), "OnResult must be called once for each host")
			if tt.nmap {
				assert.FileExists(t, report.nmapMarker, "nmap must be executed")
			}
			require.NoError(t, runner.Close())
		})
	}
}

// TestRunEnumerationCancelPreCancelledSkipsTempFile checks that nothing is left
// behind, nor reported, by an enumeration cancelled before it even started.
func TestRunEnumerationCancelPreCancelledSkipsTempFile(t *testing.T) {
	tmpDir := isolateTempDir(t)
	counter, portList := newConnCounter(t, 3)
	options := &Options{
		Host:              []string{"127.0.0.1"},
		Ports:             portList,
		ScanType:          ConnectScan,
		Rate:              10,
		Retries:           1,
		SkipHostDiscovery: true,
		Timeout:           2 * time.Second,
		Silent:            true,
		OnReceive:         func(*result.HostResult) {},
	}
	report := trackReport(t, options)
	report.installFakeNmap(t, options)

	runner, err := NewRunner(options)
	require.NoError(t, err)
	addOpenPorts(t, runner, portList)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	startEnumeration(t, ctx, runner).wait(t)

	assert.Empty(t, runner.targetsFile, "the targets were loaded despite the cancellation")
	assert.Empty(t, targetsFiles(t, tmpDir), "a temporary file was created despite the cancellation")
	assert.Zero(t, counter.total(), "the ports were scanned despite the cancellation")
	report.assertNothing(t)

	require.NoError(t, runner.Close())
	assert.Empty(t, targetsFiles(t, tmpDir), "a temporary file was left behind")
}

// TestRunEnumerationCancelWhileLoadingTargets checks that a cancellation received
// while the targets are being loaded is not mistaken for a lack of targets.
func TestRunEnumerationCancelWhileLoadingTargets(t *testing.T) {
	tmpDir := isolateTempDir(t)
	counter, portList := newConnCounter(t, 3)
	options := &Options{
		Host:              []string{"127.0.0.1"},
		Ports:             portList,
		ScanType:          ConnectScan,
		Rate:              10,
		Retries:           1,
		SkipHostDiscovery: true,
		Timeout:           2 * time.Second,
		Silent:            true,
		OnReceive:         func(*result.HostResult) {},
	}
	report := trackReport(t, options)

	runner, err := NewRunner(options)
	require.NoError(t, err)

	// no target can be added while the ranger is locked
	runner.scanner.IPRanger.Lock()
	enumeration := startEnumeration(t, context.Background(), runner)
	loading := assert.Eventually(t, func() bool { return len(targetsFiles(t, tmpDir)) == 1 },
		10*time.Second, time.Millisecond, "the targets were not loaded")
	enumeration.cancel()
	runner.scanner.IPRanger.Unlock()
	require.True(t, loading)
	enumeration.wait(t)

	assert.Zero(t, counter.total(), "the ports were scanned despite the cancellation")
	report.assertNothing(t)
	require.NoError(t, runner.Close())
	assert.Empty(t, targetsFiles(t, tmpDir), "a temporary file was left behind")
}

// TestRunEnumerationCancelDuringNmapStopsNmapAndDoesNotRelaunch checks that nmap,
// which might run for hours, is killed along with the scan. The ports found must
// still be reported on exit, but without executing nmap all over again.
func TestRunEnumerationCancelDuringNmapStopsNmapAndDoesNotRelaunch(t *testing.T) {
	tests := []struct {
		name            string
		passive, verify bool
	}{
		{name: "default"},
		// nmap follows a verification that was completed: its results are reliable
		{name: "default_verified", verify: true},
		{name: "passive_stream", passive: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, openPort := newConnCounter(t, 1)
			options := &Options{
				Host:              []string{"127.0.0.1"},
				Ports:             openPort,
				ScanType:          ConnectScan,
				Rate:              100,
				Retries:           1,
				WarmUpTime:        1,
				SkipHostDiscovery: true,
				Timeout:           2 * time.Second,
				Silent:            true,
				Verify:            tt.verify,
				OnReceive:         func(*result.HostResult) {},
			}
			if tt.passive {
				// not looked up on external services, unlike ranges
				options.Host, options.Ports = []string{"127.0.0.1:80"}, ""
				options.Stream, options.Passive = true, true
			}
			report := trackReport(t, options)
			// exec keeps the PID: there are no children left if it's killed
			report.installFakeNmap(t, options, "exec sleep 30")

			runner, err := NewRunner(options)
			require.NoError(t, err)
			if tt.passive {
				addOpenPorts(t, runner, openPort)
			}
			if tt.verify {
				addOpenPorts(t, runner, closedPorts(t, 2)) // dropped by the verification
			}

			enumeration := startEnumeration(t, context.Background(), runner)
			require.Eventually(t, func() bool { return len(report.nmapRuns()) == 1 },
				20*time.Second, time.Millisecond, "nmap must be running before cancelling the scan")

			cancelledAt := time.Now()
			enumeration.cancel()
			enumeration.waitAtMost(t, 10*time.Second)
			assert.Less(t, time.Since(cancelledAt), 2*time.Second, "the scan did not stop promptly")

			pid, err := strconv.Atoi(report.nmapRuns()[0])
			require.NoError(t, err)
			process, err := os.FindProcess(pid)
			require.NoError(t, err)
			assert.Error(t, process.Signal(syscall.Signal(0)), "nmap is still running")
			report.assertNotReported(t)

			showResultsOnExit(t, runner)

			assert.Len(t, report.nmapRuns(), 1, "nmap was executed again on exit")
			report.assertReportedOnce(t, []string{net.JoinHostPort("127.0.0.1", openPort)})
			require.NoError(t, runner.Close())
		})
	}
}

// TestRunEnumerationCancelDuringOutputDoesNotDuplicate checks that a cancellation
// received while the results are being reported doesn't report them twice.
func TestRunEnumerationCancelDuringOutputDoesNotDuplicate(t *testing.T) {
	tests := []struct {
		name            string
		stream, passive bool
	}{
		{name: "default"},
		{name: "active_stream", stream: true},
		{name: "passive_stream", stream: true, passive: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, portList := newConnCounter(t, 3)
			options := &Options{
				Host:              []string{"127.0.0.1"},
				Ports:             portList,
				ScanType:          ConnectScan,
				Stream:            tt.stream,
				Passive:           tt.passive,
				Rate:              100,
				Retries:           1,
				WarmUpTime:        1,
				SkipHostDiscovery: true,
				Timeout:           2 * time.Second,
				Silent:            true,
				OnReceive:         func(*result.HostResult) {},
			}
			if tt.passive {
				// not looked up on external services, unlike ranges
				options.Host, options.Ports = []string{"127.0.0.1:80"}, ""
			}
			report := trackReport(t, options)

			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			onResult := options.OnResult
			options.OnResult = func(hostResult *result.HostResult) {
				onResult(hostResult)
				cancel()
			}

			runner, err := NewRunner(options)
			require.NoError(t, err)
			if tt.passive {
				addOpenPorts(t, runner, portList)
			}
			startEnumeration(t, ctx, runner).wait(t)
			require.Error(t, ctx.Err(), "the scan was not cancelled while reporting its results")

			var expected []string
			for _, p := range strings.Split(portList, ",") {
				expected = append(expected, net.JoinHostPort("127.0.0.1", p))
			}
			report.assertReportedOnce(t, expected)

			// the same results would be written, tell the files apart by their time
			writtenAt := time.Now().Add(-time.Hour).Truncate(time.Second)
			require.NoError(t, os.Chtimes(report.output, writtenAt, writtenAt))

			showResultsOnExit(t, runner)

			report.assertReportedOnce(t, expected)
			info, err := os.Stat(report.output)
			require.NoError(t, err)
			assert.True(t, info.ModTime().Equal(writtenAt), "the output file was written again on exit")
			require.NoError(t, runner.Close())
		})
	}
}

// TestRunEnumerationCancelVerifyInterruptDoesNotReportUnverified checks that the
// ports whose verification was interrupted, some of which might be closed, are
// not reported on exit either.
func TestRunEnumerationCancelVerifyInterruptDoesNotReportUnverified(t *testing.T) {
	const listeners = 10

	for name, passive := range map[string]bool{"default": false, "passive_stream": true} {
		t.Run(name, func(t *testing.T) {
			var received atomic.Int64
			counter, openPorts := newConnCounter(t, listeners)
			options := &Options{
				Host:              []string{"127.0.0.1"},
				Ports:             openPorts,
				ScanType:          ConnectScan,
				Rate:              10, // one connection every 100ms
				Retries:           1,
				WarmUpTime:        1,
				SkipHostDiscovery: true,
				Timeout:           2 * time.Second,
				Silent:            true,
				Verify:            true,
				OnReceive:         func(*result.HostResult) { received.Add(1) },
			}
			if passive {
				// not looked up on external services, unlike ranges
				options.Host, options.Ports = []string{"127.0.0.1:80"}, ""
				options.Stream, options.Passive = true, true
			}
			report := trackReport(t, options)
			report.installFakeNmap(t, options)

			runner, err := NewRunner(options)
			require.NoError(t, err)
			expected := addOpenPorts(t, runner, openPorts+","+closedPorts(t, 3))

			// ports already found are not scanned, only the verification connects to them
			enumeration := startEnumeration(t, context.Background(), runner)
			require.Eventually(t, func() bool { return counter.total() >= 1 },
				20*time.Second, time.Millisecond, "the verification must start before being cancelled")
			enumeration.cancelAndWait(t)
			require.Less(t, len(counter.byPort()), listeners, "all the ports were verified despite the cancellation")
			report.assertNothing(t)

			showResultsOnExit(t, runner)

			report.assertNothing(t)
			assert.Zero(t, received.Load(), "ports not verified were sent to OnReceive")
			assert.ElementsMatch(t, expected, scannedPorts(runner),
				"the results were replaced by the ones of a partial verification")
			require.NoError(t, runner.Close())
		})
	}
}

// TestRunEnumerationCancelResultsReported checks that it's possible to know whether
// the results were shown on exit, and that the user is told if they were not.
func TestRunEnumerationCancelResultsReported(t *testing.T) {
	for name, verify := range map[string]bool{"shown": false, "withheld": true} {
		t.Run(name, func(t *testing.T) {
			// nothing was verified yet, the enumeration didn't even start
			runner, _ := newVerificationRunner(t, 10, "80")
			runner.options.Verify = verify
			console := recordConsole(t)

			// checked at runtime for the other tests to not depend on it
			reporter, ok := any(runner).(interface{ ResultsReported() bool })
			if assert.True(t, ok, "ResultsReported is not implemented") {
				assert.False(t, reporter.ResultsReported(), "nothing was reported yet")
			}

			showResultsOnExit(t, runner)

			if ok {
				assert.Equal(t, !verify, reporter.ResultsReported())
			}
			if verify {
				assert.Contains(t, strings.ToLower(console.logs()), "verif",
					"the lack of results is not explained with the default verbosity")
			}
		})
	}
}

// TestRunEnumerationCancelOutputAtomicOnBlockedOnResult checks that the output file
// is only replaced once it's complete: the process might be forced to exit while the
// results are being reported, as OnResult can take an arbitrary amount of time.
func TestRunEnumerationCancelOutputAtomicOnBlockedOnResult(t *testing.T) {
	const sentinel = "sentinel\n"

	// newOutputRunner returns a runner which already found a port of each host
	newOutputRunner := func(t *testing.T, options *Options, hosts []string) (runner *Runner, expected []string) {
		t.Helper()

		options.Host = hosts
		options.Ports = "80" // never probed, it's already known to be open
		options.ScanType = ConnectScan
		options.Rate = 100
		options.Retries = 1
		options.WarmUpTime = 1
		options.SkipHostDiscovery = true
		options.Timeout = 2 * time.Second
		options.Silent = true
		options.OnReceive = func(*result.HostResult) {}

		runner, err := NewRunner(options)
		require.NoError(t, err)
		for _, host := range hosts {
			runner.scanner.ScanResults.AddPort(host, &port.Port{Port: 80, Protocol: protocol.TCP})
			expected = append(expected, net.JoinHostPort(host, "80"))
		}
		return runner, expected
	}

	tests := []struct {
		name     string
		hosts    []string
		existing bool // whether there is already an output file
		cancel   bool // whether the scan is cancelled while it's blocked
	}{
		{name: "single_host", hosts: []string{"127.0.0.1"}, existing: true},
		{name: "single_host_new_file", hosts: []string{"127.0.0.1"}},
		{name: "multi_host", hosts: []string{"127.0.0.1", "127.0.0.2", "127.0.0.3"}, existing: true},
		{name: "multi_host_cancelled", hosts: []string{"127.0.0.1", "127.0.0.2", "127.0.0.3"}, existing: true, cancel: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			options := &Options{}
			report := trackReport(t, options)
			if tt.existing {
				require.NoError(t, os.WriteFile(report.output, []byte(sentinel), 0o600))
			}
			entered, release := make(chan string, len(tt.hosts)), make(chan struct{})
			defer close(release)
			options.OnResult = func(hostResult *result.HostResult) {
				entered <- hostResult.IP
				<-release
			}
			runner, expected := newOutputRunner(t, options, tt.hosts)

			enumeration := startEnumeration(t, context.Background(), runner)
			var reported []string
			for range tt.hosts {
				select {
				case ip := <-entered:
					reported = append(reported, ip)
				case <-time.After(20 * time.Second):
					require.FailNowf(t, "OnResult not called", "only %v were reported", reported)
				}
				if tt.cancel {
					enumeration.cancel()
				}

				if tt.existing {
					output, err := os.ReadFile(report.output)
					require.NoError(t, err, "the existing output file was removed")
					assert.Equal(t, sentinel, string(output),
						"the output file was changed while reporting host %d of %d", len(reported), len(tt.hosts))
				} else {
					assert.NoFileExists(t, report.output, "the output file was created before being complete")
				}
				release <- struct{}{}
			}
			enumeration.wait(t)

			assert.ElementsMatch(t, tt.hosts, reported, "OnResult must be called once for each host")
			output, err := os.ReadFile(report.output)
			require.NoError(t, err, "the output file must be written")
			assert.ElementsMatch(t, expected, strings.Fields(string(output)))

			files, err := os.ReadDir(filepath.Dir(report.output))
			require.NoError(t, err)
			assert.Len(t, files, 1, "a temporary file was left next to the output file: %v", files)
			require.NoError(t, runner.Close())
		})
	}

	// e.g. /dev/stdout or the process substitution of some shells
	t.Run("not_a_regular_file", func(t *testing.T) {
		fifo := newFIFO(t)
		read := make(chan string, 1)
		go func() {
			content, err := os.ReadFile(fifo)
			if err != nil {
				content = []byte(err.Error())
			}
			read <- string(content)
		}()

		runner, expected := newOutputRunner(t, &Options{Output: fifo}, []string{"127.0.0.1"})
		startEnumeration(t, context.Background(), runner).wait(t)

		select {
		case content := <-read:
			assert.ElementsMatch(t, expected, strings.Fields(content))
		case <-time.After(5 * time.Second):
			assert.Fail(t, "nothing was written to the named pipe")
		}
		info, err := os.Lstat(fifo)
		require.NoError(t, err)
		assert.NotZero(t, info.Mode()&os.ModeNamedPipe, "the named pipe was replaced by a file")
		require.NoError(t, runner.Close())
	})
}

// TestRunEnumerationCancelHostDiscoveryShowResultOnExit checks that the hosts found
// by an interrupted host discovery, which has no ports, are reported on exit in any
// of the formats, both on the console and in the output file.
func TestRunEnumerationCancelHostDiscoveryShowResultOnExit(t *testing.T) {
	hosts := []string{"127.0.0.1", "127.0.0.2"}

	tests := []struct {
		name      string
		json, csv bool
		// parse returns the hosts found, given what was reported
		parse func(t *testing.T, reported string) []string
	}{
		{
			name: "text",
			parse: func(_ *testing.T, reported string) []string {
				return strings.Fields(reported)
			},
		},
		{
			name: "json",
			json: true,
			parse: func(t *testing.T, reported string) (found []string) {
				for _, line := range strings.Split(strings.TrimSpace(reported), "\n") {
					var record struct {
						IP string `json:"ip"`
					}
					if assert.NoError(t, json.Unmarshal([]byte(line), &record), "invalid line: %q", line) {
						found = append(found, record.IP)
					}
				}
				return found
			},
		},
		{
			name: "csv",
			csv:  true,
			parse: func(t *testing.T, reported string) (found []string) {
				reader := csv.NewReader(strings.NewReader(reported))
				reader.FieldsPerRecord = -1 // the header doesn't include all of the fields
				records, err := reader.ReadAll()
				if !assert.NoError(t, err) || !assert.NotEmpty(t, records, "there is no header") {
					return nil
				}

				column := slices.Index(records[0], "ip")
				if !assert.GreaterOrEqual(t, column, 0, "not a header: %v", records[0]) {
					return nil
				}
				for _, record := range records[1:] {
					if assert.Greater(t, len(record), column, "missing ip: %v", record) {
						found = append(found, record[column])
					}
				}
				return found
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, portList := newConnCounter(t, 3) // it's disabled with less ports
			options := &Options{
				Host:              []string{"127.0.0.1"},
				Ports:             portList,
				ScanType:          SynScan,
				OnlyHostDiscovery: true,
				WarmUpTime:        2,
				Rate:              1,
				Retries:           1,
				Timeout:           2 * time.Second,
				Silent:            true,
				JSON:              tt.json,
				CSV:               tt.csv,
				OnReceive:         func(*result.HostResult) {},
			}
			if !options.shouldDiscoverHosts() || !options.shouldUseRawPackets() {
				t.Skip("requires the privileges to send raw packets")
			}
			report := trackReport(t, options)

			runner, err := NewRunner(options)
			require.NoError(t, err)
			for _, host := range hosts {
				runner.scanner.HostDiscoveryResults.AddIp(host)
			}

			enumeration := startEnumeration(t, context.Background(), runner)
			time.Sleep(100 * time.Millisecond) // the warm up takes 2s
			returnedAfter := enumeration.cancelAndWait(t)
			assert.Less(t, returnedAfter, 1500*time.Millisecond, "the scan did not stop promptly")
			report.assertNothing(t)

			console := recordConsole(t)
			showResultsOnExit(t, runner)

			assert.EqualValues(t, len(hosts), report.results.Load(), "OnResult must be called once for each host")
			assert.ElementsMatch(t, hosts, tt.parse(t, console.results()), "the console must show each host found once")
			output, err := os.ReadFile(report.output)
			if assert.NoError(t, err, "the output file must be written") {
				assert.ElementsMatch(t, hosts, tt.parse(t, string(output)), "the output file must contain each host found once")
			}
			require.NoError(t, runner.Close())
		})
	}
}

// TestRunEnumerationCancelNmapServiceInfoDoesNotLockResults checks that the results
// are neither left locked, nor iterated in background, once the ones of nmap, which
// are about a single port at a time, are integrated.
func TestRunEnumerationCancelNmapServiceInfoDoesNotLockResults(t *testing.T) {
	const (
		hosts = 10
		calls = 50
	)
	// not private, their mac address would be looked up otherwise
	hostIP := func(i int) string { return fmt.Sprintf("198.51.100.%d", i%hosts) }

	runner := newTargetsRunner(t, false, "80")
	for i := 0; i < hosts; i++ {
		runner.scanner.ScanResults.AddPort(hostIP(i), &port.Port{Port: 80, Protocol: protocol.TCP})
	}

	before := runtime.NumGoroutine()
	select {
	case <-async(func() error {
		for i := 0; i < calls; i++ {
			runner.updatePortWithServiceInfo(hostIP(i), &port.Port{
				Port:     80,
				Protocol: protocol.TCP,
				Service:  &port.Service{Name: "http"},
			})
		}
		runner.scanner.ScanResults.AddPort(hostIP(0), &port.Port{Port: 443, Protocol: protocol.TCP})
		return nil
	}):
	case <-time.After(5 * time.Second):
		require.FailNow(t, "deadlock: the results are still locked")
	}

	// some slack for the goroutines of the runtime and of the dependencies
	assert.Eventually(t, func() bool { return runtime.NumGoroutine() < before+calls/2 },
		5*time.Second, 10*time.Millisecond, "the iterations are left running in background")
	for hostResult := range runner.scanner.ScanResults.GetIPsPorts() {
		for _, p := range hostResult.Ports {
			if p.Port == 80 && assert.NotNil(t, p.Service, "%s was not updated", hostResult.IP) {
				assert.Equal(t, "http", p.Service.Name)
			}
		}
	}
}

// newVerificationRunner returns a runner which already found all the given ports
// of 127.0.0.1, along with them as ip:port.
func newVerificationRunner(t *testing.T, rate int, portList string) (*Runner, []string) {
	t.Helper()

	runner, err := NewRunner(&Options{
		Host:              []string{"127.0.0.1"},
		Ports:             portList,
		ScanType:          ConnectScan,
		Rate:              rate,
		Retries:           1,
		SkipHostDiscovery: true,
		Timeout:           2 * time.Second,
		Silent:            true,
		Verify:            true,
		OnReceive:         func(*result.HostResult) {},
	})
	require.NoError(t, err)
	t.Cleanup(func() {
		require.NoError(t, runner.Close())
	})

	return runner, addOpenPorts(t, runner, portList)
}

// TestConnectVerificationCancelStopsPromptlyAndPreservesResults checks that the
// verification can be interrupted, and that the ports it didn't get to are not
// mistaken for closed ones.
func TestConnectVerificationCancelStopsPromptlyAndPreservesResults(t *testing.T) {
	const listeners = 10

	counter, portList := newConnCounter(t, listeners)
	runner, expected := newVerificationRunner(t, 5, portList) // one port every 200ms

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	done := make(chan struct{})
	go func() {
		defer close(done)
		runner.connectVerification(ctx)
	}()

	require.Eventually(t, func() bool { return counter.total() >= 1 },
		10*time.Second, time.Millisecond, "the verification must make progress before being cancelled")
	connsAtCancel := counter.total()
	cancelledAt := time.Now()
	cancel()

	select {
	case <-done:
	case <-time.After(30 * time.Second):
		require.FailNow(t, "the verification did not return within 30s from its cancellation")
	}
	// theoretical: 1.8s to verify the ports left
	assert.Less(t, time.Since(cancelledAt), time.Second, "the verification did not stop promptly")

	// give connections opened right before returning the time to be recorded
	time.Sleep(200 * time.Millisecond)
	assert.LessOrEqual(t, counter.total()-connsAtCancel, 2,
		"the verification kept opening connections after being cancelled: %v", counter.byPort())
	assert.Less(t, counter.total(), listeners,
		"all the ports were verified despite the cancellation: %v", counter.byPort())

	assert.ElementsMatch(t, expected, scannedPorts(runner),
		"the results were replaced by the ones of a partial verification")
}

// TestConnectVerificationPreCancelled checks that a verification cancelled before
// it started doesn't do anything.
func TestConnectVerificationPreCancelled(t *testing.T) {
	counter, portList := newConnCounter(t, 5)
	runner, expected := newVerificationRunner(t, 5, portList) // one port every 200ms

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	done := make(chan struct{})
	startedAt := time.Now()
	go func() {
		defer close(done)
		runner.connectVerification(ctx)
	}()

	select {
	case <-done:
	case <-time.After(30 * time.Second):
		require.FailNow(t, "the verification did not return within 30s")
	}
	// theoretical: 800ms to verify all the ports
	assert.Less(t, time.Since(startedAt), 500*time.Millisecond, "the verification did not stop promptly")

	time.Sleep(200 * time.Millisecond)
	assert.Zero(t, counter.total(), "connections were opened despite the cancellation: %v", counter.byPort())
	assert.ElementsMatch(t, expected, scannedPorts(runner), "the results were lost")
}

// TestConnectVerificationRunEnumerationCancelDuringVerification checks that a
// scan cancelled during its last phase still stops without reporting anything.
func TestConnectVerificationRunEnumerationCancelDuringVerification(t *testing.T) {
	const listeners = 10

	counter, portList := newConnCounter(t, listeners)
	// the first connection to each port comes from the scan, there is one retry
	verified := func() int {
		count := 0
		for _, conns := range counter.byPort() {
			if conns >= 2 {
				count++
			}
		}
		return count
	}

	var received atomic.Int64
	options := &Options{
		Host:              []string{"127.0.0.1"},
		Ports:             portList,
		ScanType:          ConnectScan,
		Rate:              10, // one connection every 100ms
		Retries:           1,
		WarmUpTime:        1,
		SkipHostDiscovery: true,
		Timeout:           2 * time.Second,
		Silent:            true,
		Verify:            true,
		OnReceive:         func(*result.HostResult) { received.Add(1) },
	}
	report := trackReport(t, options)
	report.installFakeNmap(t, options)

	runner, err := NewRunner(options)
	require.NoError(t, err)

	enumeration := startEnumeration(t, context.Background(), runner)
	require.Eventually(t, func() bool { return verified() >= 1 },
		20*time.Second, time.Millisecond, "the verification must start before being cancelled")
	verifiedAtCancel := verified()
	returnedAfter := enumeration.cancelAndWait(t)

	// theoretical: 900ms to verify the ports left
	assert.Less(t, returnedAfter, 500*time.Millisecond, "the verification did not stop promptly")
	time.Sleep(200 * time.Millisecond)
	assert.LessOrEqual(t, verified()-verifiedAtCancel, 2,
		"the verification went on after being cancelled: %v", counter.byPort())
	assert.Less(t, verified(), listeners, "all the ports were verified despite the cancellation")

	var expected []string
	for _, p := range strings.Split(portList, ",") {
		expected = append(expected, net.JoinHostPort("127.0.0.1", p))
	}
	assert.ElementsMatch(t, expected, scannedPorts(runner),
		"the results were replaced by the ones of a partial verification")
	assert.Zero(t, received.Load(), "ports not verified yet were sent to OnReceive")
	report.assertNothing(t)
	require.NoError(t, runner.Close())
}

// newTargetsRunner returns a runner whose targets are loaded by the test
func newTargetsRunner(t *testing.T, stream bool, ports string) *Runner {
	t.Helper()

	runner, err := NewRunner(&Options{
		Host:              []string{"127.0.0.1"},
		Ports:             ports,
		ScanType:          ConnectScan,
		Stream:            stream,
		Rate:              10,
		Retries:           1,
		SkipHostDiscovery: true,
		Timeout:           2 * time.Second,
		Silent:            true,
		OnReceive:         func(*result.HostResult) {},
	})
	require.NoError(t, err)
	t.Cleanup(func() {
		require.NoError(t, runner.Close())
	})
	return runner
}

// async runs f on another goroutine and returns the channel with its result
func async(f func() error) <-chan error {
	done := make(chan error, 1)
	go func() { done <- f() }()
	return done
}

// requireCancelled requires a call, already cancelled, to promptly return the
// reason why it gave up.
func requireCancelled(t *testing.T, done <-chan error) {
	t.Helper()

	select {
	case err := <-done:
		require.ErrorIs(t, err, context.Canceled)
	case <-time.After(5 * time.Second):
		require.FailNow(t, "still blocked 5s after the cancellation")
	}
}

// requireStreamClosed requires that there are neither targets left nor to come
func requireStreamClosed(t *testing.T, runner *Runner) {
	t.Helper()

	select {
	case target, ok := <-runner.streamChannel:
		require.False(t, ok, "%v was sent after the cancellation", target)
	case <-time.After(5 * time.Second):
		require.FailNow(t, "the stream of targets was not closed")
	}
}

// TestStreamCancelTargetsContextAware checks that loading the targets can be
// cancelled, in particular when nobody is receiving them anymore.
func TestStreamCancelTargetsContextAware(t *testing.T) {
	for _, stream := range []bool{false, true} {
		t.Run(fmt.Sprintf("loadContext already cancelled with stream=%t", stream), func(t *testing.T) {
			tmpDir := isolateTempDir(t)
			runner := newTargetsRunner(t, stream, "80")

			ctx, cancel := context.WithCancel(context.Background())
			cancel()
			requireCancelled(t, async(func() error { return runner.loadContext(ctx) }))

			assert.Empty(t, runner.targetsFile)
			assert.Empty(t, targetsFiles(t, tmpDir), "a temporary file was created despite the cancellation")
			if stream {
				requireStreamClosed(t, runner)
			}
		})
	}

	addTargetTests := []struct {
		name     string
		target   string
		ports    string
		known    bool     // whether the target was already added
		received []Target // received before the cancellation
	}{
		{name: "ip", target: "127.0.0.1"},
		{name: "ip already known", target: "127.0.0.1", known: true},
		{name: "cidr", target: "127.0.0.0/24"},
		{name: "host and port", target: "127.0.0.1:80"},
		{
			// it's sent twice, with its own port and with the ones to scan
			name:     "host and port with other ports",
			target:   "127.0.0.1:80",
			ports:    "443",
			received: []Target{{Ip: "127.0.0.1", Port: "80"}},
		},
	}
	for _, tt := range addTargetTests {
		t.Run("addTarget blocked on "+tt.name, func(t *testing.T) {
			runner := newTargetsRunner(t, true, tt.ports)
			if tt.known {
				require.NoError(t, runner.scanner.IPRanger.Add(tt.target))
			}

			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			done := async(func() error { return runner.addTarget(ctx, tt.target) })

			for _, expected := range tt.received {
				select {
				case target := <-runner.streamChannel:
					require.Equal(t, expected, target)
				case <-time.After(5 * time.Second):
					require.FailNow(t, "the target was not sent")
				}
			}
			select {
			case err := <-done:
				require.FailNowf(t, "not blocked", "returned %v without anybody receiving the target", err)
			case <-time.After(50 * time.Millisecond):
			}

			cancel()
			requireCancelled(t, done)
		})
	}

	t.Run("addTarget already cancelled", func(t *testing.T) {
		runner := newTargetsRunner(t, false, "80")

		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		requireCancelled(t, async(func() error { return runner.addTarget(ctx, "127.0.0.1") }))

		assert.False(t, runner.scanner.IPRanger.Contains("127.0.0.1"),
			"the target was added despite the cancellation")
	})

	// newTargetsFile sets the file of the runner to one with many targets
	newTargetsFile := func(t *testing.T, runner *Runner) {
		t.Helper()

		var targets strings.Builder
		for i := 0; i < 1000; i++ {
			_, _ = fmt.Fprintf(&targets, "127.0.%d.%d\n", i/250, i%250+1)
		}
		runner.targetsFile = filepath.Join(t.TempDir(), "targets.txt")
		require.NoError(t, os.WriteFile(runner.targetsFile, []byte(targets.String()), 0o600))
	}

	for _, received := range []int{0, 1} {
		t.Run(fmt.Sprintf("preProcessTargets cancelled after %d targets", received), func(t *testing.T) {
			runner := newTargetsRunner(t, true, "80")
			newTargetsFile(t, runner)

			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			done := async(func() error { return runner.preProcessTargets(ctx) })

			for i := 0; i < received; i++ {
				select {
				case target, ok := <-runner.streamChannel:
					require.True(t, ok, "the stream was closed too early")
					require.NotEmpty(t, target.Cidr)
				case <-time.After(5 * time.Second):
					require.FailNow(t, "the target was not sent")
				}
			}
			select {
			case err := <-done:
				require.FailNowf(t, "not blocked", "returned %v without anybody receiving the targets", err)
			case <-time.After(50 * time.Millisecond):
			}

			cancel()
			requireCancelled(t, done)
			// sending on a closed channel panics: nothing must be running anymore
			requireStreamClosed(t, runner)
		})
	}

	t.Run("preProcessTargets already cancelled", func(t *testing.T) {
		runner := newTargetsRunner(t, false, "80")
		newTargetsFile(t, runner)

		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		requireCancelled(t, async(func() error { return runner.preProcessTargets(ctx) }))

		assert.False(t, runner.scanner.IPRanger.Contains("127.0.0.1"),
			"the targets were added despite the cancellation")
	})
}

// TestStreamCancelNoTargetsFileRaceOrLeak checks that the targets, loaded in
// background in stream mode, are not being used anymore once the enumeration
// returns: closing the runner right away must neither race nor miss the file.
func TestStreamCancelNoTargetsFileRaceOrLeak(t *testing.T) {
	if runtime.GOOS != "linux" && runtime.GOOS != "windows" {
		t.Skip("requires the whole 127.0.0.0/8 range to be bound to the loopback interface")
	}

	const iterations = 12

	tmpDir := isolateTempDir(t)
	counter, portList := newConnCounter(t, 3)

	// 127.0.0.1 is the only one with open ports
	hosts := []string{"127.0.0.1"}
	for i := 1; i <= 10; i++ {
		hosts = append(hosts,
			fmt.Sprintf("127.0.1.%d", i),
			fmt.Sprintf("127.0.2.%d:80", i),
			fmt.Sprintf("127.0.%d.0/28", i+2),
		)
	}

	for i := 0; i < iterations; i++ {
		options := &Options{
			Host:     hosts,
			Ports:    portList,
			ScanType: ConnectScan,
			Stream:   true,
			// slow enough for the targets to be still loading when cancelled
			Rate:              5,
			Retries:           1,
			SkipHostDiscovery: true,
			Timeout:           2 * time.Second,
			Silent:            true,
			OnReceive:         func(*result.HostResult) {},
		}
		if i%3 == 2 {
			options.Threads = 1 // targets in order, the open ports are the first ones
		}
		runner, err := NewRunner(options)
		require.NoError(t, err)

		ctx, cancel := context.WithCancel(context.Background())
		var enumeration *runningEnumeration
		switch i % 3 {
		case 0: // before starting
			cancel()
			enumeration = startEnumeration(t, ctx, runner)
		case 1: // at an arbitrary moment, most likely while loading
			enumeration = startEnumeration(t, ctx, runner)
			time.Sleep(time.Duration(i) * 200 * time.Microsecond)
		case 2: // while scanning
			connsBefore := counter.total()
			enumeration = startEnumeration(t, ctx, runner)
			require.Eventually(t, func() bool { return counter.total() > connsBefore },
				10*time.Second, time.Millisecond, "the scan must make progress before being cancelled")
		}
		cancel()
		enumeration.wait(t)

		require.NoError(t, runner.Close(), "iteration %d", i)
		require.Empty(t, targetsFiles(t, tmpDir), "iteration %d left a temporary file behind", i)
	}

	// files might also be created after closing the runner
	time.Sleep(200 * time.Millisecond)
	assert.Empty(t, targetsFiles(t, tmpDir), "temporary files were left behind")
}

// newInputPipe makes the runner read its targets from a pipe instead of os.Stdin.
// Both ends are open until the end of the test.
func newInputPipe(t *testing.T, runner *Runner, timeout time.Duration) (reader, writer *os.File) {
	t.Helper()

	reader, writer, err := os.Pipe()
	require.NoError(t, err)
	t.Cleanup(func() {
		_ = writer.Close()
		_ = reader.Close()
	})

	runner.stdin = reader
	runner.options.Stdin = true
	runner.options.InputReadTimeout = timeout
	return reader, writer
}

// newOversizedHostsFile returns a file with the given targets followed by a line which
// is too long to be processed.
func newOversizedHostsFile(t *testing.T, targets ...string) string {
	t.Helper()

	lines := append(targets, strings.Repeat("a", bufio.MaxScanTokenSize+4*1024))
	path := filepath.Join(t.TempDir(), "hosts.txt")
	require.NoError(t, os.WriteFile(path, []byte(strings.Join(lines, "\n")+"\n"), 0o600))
	return path
}

// TestStreamCancelLoadErrorReturnedWithoutTruncatingOutput checks that targets that
// can't be loaded in background are not mistaken for a scan without results, which
// would replace the output of the previous one.
func TestStreamCancelLoadErrorReturnedWithoutTruncatingOutput(t *testing.T) {
	const sentinel = "sentinel\n"

	inputs := []struct {
		name  string
		setup func(t *testing.T, runner *Runner)
		want  error // any if nil
	}{
		{
			// it's loaded, but it can't be processed
			name: "oversized line",
			setup: func(t *testing.T, runner *Runner) {
				runner.options.HostsFile = newOversizedHostsFile(t)
			},
			want: bufio.ErrTooLong,
		},
		{
			name: "missing hosts file",
			setup: func(t *testing.T, runner *Runner) {
				runner.options.HostsFile = filepath.Join(t.TempDir(), "missing.txt")
			},
			want: fs.ErrNotExist,
		},
		{
			// it can be opened but not read, even by root
			name: "unreadable hosts file",
			setup: func(t *testing.T, runner *Runner) {
				runner.options.HostsFile = t.TempDir()
			},
		},
		{
			name: "stalled stdin",
			setup: func(t *testing.T, runner *Runner) {
				_, writer := newInputPipe(t, runner, 100*time.Millisecond)
				_, err := writer.WriteString("127.0.0.1\n")
				require.NoError(t, err)
			},
			want: readerutil.ErrTimeout,
		},
	}

	for _, passive := range []bool{false, true} {
		for _, input := range inputs {
			t.Run(fmt.Sprintf("%s with passive=%t", input.name, passive), func(t *testing.T) {
				tmpDir := isolateTempDir(t)
				counter, portList := newConnCounter(t, 1)
				options := &Options{
					Ports:             portList,
					ScanType:          ConnectScan,
					Stream:            true,
					Passive:           passive,
					Rate:              10,
					Retries:           1,
					SkipHostDiscovery: true,
					Timeout:           2 * time.Second,
					Silent:            true,
					Verify:            true,
					OnReceive:         func(*result.HostResult) {},
				}
				report := trackReport(t, options)
				report.installFakeNmap(t, options)
				require.NoError(t, os.WriteFile(report.output, []byte(sentinel), 0o600))

				runner, err := NewRunner(options)
				require.NoError(t, err)
				// otherwise there would be nothing to verify and to report anyway
				addOpenPorts(t, runner, portList)
				input.setup(t, runner)

				select {
				case err := <-async(func() error { return runner.RunEnumeration(context.Background()) }):
					assert.Error(t, err, "the targets were not loaded, but no error was returned")
					if input.want != nil {
						assert.ErrorIs(t, err, input.want)
					}
				case <-time.After(10 * time.Second):
					require.FailNow(t, "the enumeration did not return within 10s")
				}

				output, err := os.ReadFile(report.output)
				require.NoError(t, err)
				assert.Equal(t, sentinel, string(output), "the existing output file was overwritten")
				assert.Zero(t, report.results.Load(), "OnResult was called despite the error")
				assert.Empty(t, report.nmapRuns(), "nmap was executed despite the error")
				assert.Zero(t, counter.total(), "the ports were verified despite the error")
				assert.Empty(t, targetsFiles(t, tmpDir), "a temporary file was left behind")
				require.NoError(t, runner.Close())
			})
		}
	}
}

// TestStreamCancelOversizedLineErrorReturned checks that the targets following a line
// that can't be processed are not silently ignored, no matter the scan mode.
func TestStreamCancelOversizedLineErrorReturned(t *testing.T) {
	for _, stream := range []bool{false, true} {
		t.Run(fmt.Sprintf("stream=%t", stream), func(t *testing.T) {
			tmpDir := isolateTempDir(t)
			runner := newTargetsRunner(t, stream, "80")
			runner.options.Host = nil
			if stream {
				// nobody is receiving the targets
				runner.options.HostsFile = newOversizedHostsFile(t)
			} else {
				runner.options.HostsFile = newOversizedHostsFile(t, "127.0.0.1")
			}

			select {
			case err := <-async(runner.Load):
				assert.ErrorIs(t, err, bufio.ErrTooLong)
			case <-time.After(5 * time.Second):
				require.FailNow(t, "the targets were not loaded within 5s")
			}
			assert.Empty(t, targetsFiles(t, tmpDir), "a temporary file was left behind")
			if stream {
				requireStreamClosed(t, runner)
			}
		})
	}
}

// TestStreamCancelCleanupTargetsFileWhileLoading checks that the temporary file can be
// removed while the targets are still being loaded: it's the only chance to do so if
// they don't stop in time after a signal.
func TestStreamCancelCleanupTargetsFileWhileLoading(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("requires to be able to remove files that are open")
	}

	tmpDir := isolateTempDir(t)
	runner := newTargetsRunner(t, true, "80")
	runner.options.Host = []string{"127.0.0.1", "127.0.0.2"}
	// checked at runtime for the other tests to not depend on it
	cleaner, ok := any(runner).(interface{ CleanupTargetsFile() error })
	require.True(t, ok, "CleanupTargetsFile is not implemented")
	require.NoError(t, cleaner.CleanupTargetsFile(), "there is nothing to remove yet")

	receiveTarget := func() {
		t.Helper()

		select {
		case target, ok := <-runner.streamChannel:
			require.True(t, ok, "the stream was closed too early")
			require.NotEmpty(t, target.Cidr)
		case <-time.After(5 * time.Second):
			require.FailNow(t, "the target was not sent")
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	loaded := async(func() error { return runner.loadContext(ctx) })
	// the file is being read, and it will be until somebody receives the other target
	receiveTarget()
	require.Len(t, targetsFiles(t, tmpDir), 1)

	select {
	case err := <-async(cleaner.CleanupTargetsFile):
		require.NoError(t, err)
	case <-time.After(5 * time.Second):
		require.FailNow(t, "blocked until the targets are loaded")
	}
	assert.Empty(t, targetsFiles(t, tmpDir), "the temporary file was not removed")

	receiveTarget()
	select {
	case err := <-loaded:
		assert.NoError(t, err, "the targets left must not be affected")
	case <-time.After(5 * time.Second):
		require.FailNow(t, "the targets were not loaded within 5s")
	}
	require.NoError(t, cleaner.CleanupTargetsFile(), "it was already removed")
}

// TestStreamCancelLoadRetryNoPanic checks that the targets can be loaded again after
// a failure, which already closed the stream, without crashing the process.
func TestStreamCancelLoadRetryNoPanic(t *testing.T) {
	tests := []struct {
		name string
		fix  func(t *testing.T, options *Options)
	}{
		{name: "hosts file still missing", fix: func(*testing.T, *Options) {}},
		{
			name: "valid hosts file",
			fix: func(t *testing.T, options *Options) {
				options.HostsFile = filepath.Join(t.TempDir(), "hosts.txt")
				require.NoError(t, os.WriteFile(options.HostsFile, []byte("127.0.0.1\n"), 0o600))
			},
		},
		{
			name: "host instead of hosts file",
			fix: func(_ *testing.T, options *Options) {
				options.HostsFile, options.Host = "", []string{"127.0.0.1"}
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			runner := newTargetsRunner(t, true, "80")
			runner.options.Host = nil
			runner.options.HostsFile = filepath.Join(t.TempDir(), "missing.txt")
			require.ErrorIs(t, runner.Load(), fs.ErrNotExist)

			tt.fix(t, runner.options)

			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			done := async(func() error {
				assert.NotPanics(t, func() { _ = runner.loadContext(ctx) })
				return nil
			})

			// nobody is receiving the targets, if they are sent it has to be cancelled
			select {
			case <-done:
				return
			case <-time.After(200 * time.Millisecond):
				cancel()
			}
			select {
			case <-done:
			case <-time.After(5 * time.Second):
				require.FailNow(t, "still blocked 5s after the cancellation")
			}
		})
	}
}

// newHostsFIFO makes the runner read its targets from a named pipe, which can't be
// opened until there is also a writer.
func newHostsFIFO(t *testing.T, runner *Runner) string {
	t.Helper()

	runner.options.HostsFile = newFIFO(t)
	return runner.options.HostsFile
}

// assertNoFIFOReader checks that nobody is reading, or waiting to read, a named pipe
func assertNoFIFOReader(t *testing.T, fifo string) {
	t.Helper()

	require.NoError(t, os.Chmod(fifo, 0o600))
	// a writer can only be opened without blocking if there is a reader
	writer, err := os.OpenFile(fifo, os.O_WRONLY|syscall.O_NONBLOCK, 0)
	if err == nil {
		_ = writer.Close()
	}
	assert.ErrorIs(t, err, syscall.ENXIO, "the named pipe is still being opened for reading")
}

// startLoading loads the targets, which must block, until the returned function is
// called: it returns how long the call took to give up.
func startLoading(t *testing.T, runner *Runner) (cancelAndWait func() time.Duration) {
	t.Helper()

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	done := async(func() error { return runner.loadContext(ctx) })

	select {
	case err := <-done:
		require.FailNowf(t, "not blocked", "returned %v without any input", err)
	case <-time.After(50 * time.Millisecond):
	}

	return func() time.Duration {
		t.Helper()

		cancelledAt := time.Now()
		cancel()
		requireCancelled(t, done)
		return time.Since(cancelledAt)
	}
}

const (
	// stdinHelperEnv is set to 1 to run TestStreamCancelInheritedBlockingStdinHelper
	stdinHelperEnv = "NAABU_TEST_STDIN_HELPER"
	// stdinHelperData is what the helper expects to read after a cancellation
	stdinHelperData = "after-cancel-inherited\n"

	// lines written by the helper to its standard output
	stdinHelperCancelled = "helper: cancelled"
	stdinHelperEcho      = "helper: read "
	stdinHelperTimedOut  = "helper: timed out"
)

// TestStreamCancelInheritedBlockingStdinHelper is not a test on its own, but the process
// executed by inherited_blocking_stdin_cancel_no_stolen_bytes: only the standard input
// inherited from another process is in blocking mode, thus it doesn't support deadlines.
func TestStreamCancelInheritedBlockingStdinHelper(t *testing.T) {
	if os.Getenv(stdinHelperEnv) != "1" {
		t.Skip("executed by inherited_blocking_stdin_cancel_no_stolen_bytes")
	}
	require.ErrorIs(t, os.Stdin.SetReadDeadline(time.Time{}), os.ErrNoDeadline,
		"the standard input is not in blocking mode")

	tmpDir := isolateTempDir(t)
	runner := newTargetsRunner(t, false, "80")
	runner.options.Host = nil
	runner.options.Stdin = true

	assert.Less(t, startLoading(t, runner)(), time.Second, "it did not give up promptly")
	assert.Empty(t, targetsFiles(t, tmpDir), "a temporary file was left behind")
	fmt.Println(stdinHelperCancelled)

	// exactly what is expected, to not read what follows
	got := make([]byte, len(stdinHelperData))
	select {
	case err := <-async(func() error {
		_, err := io.ReadFull(os.Stdin, got)
		return err
	}):
		require.NoError(t, err, "part of the data was read after the cancellation")
	case <-time.After(5 * time.Second):
		require.FailNow(t, "the data was read after the cancellation")
	}
	fmt.Printf("%s%q\n", stdinHelperEcho, got)

	// the other ways in which it can stop must keep working
	runner.options.InputReadTimeout = 100 * time.Millisecond
	select {
	case err := <-async(runner.Load):
		require.ErrorIs(t, err, readerutil.ErrTimeout)
	case <-time.After(5 * time.Second):
		require.FailNow(t, "the timeout was ignored")
	}
	fmt.Println(stdinHelperTimedOut)

	runner.options.InputReadTimeout = 0
	select {
	case err := <-async(runner.Load):
		require.NoError(t, err)
	case <-time.After(5 * time.Second):
		require.FailNow(t, "the end of the input was ignored")
	}
	assert.True(t, runner.scanner.IPRanger.Contains("127.0.0.1"), "the target was not added")
	assert.Empty(t, targetsFiles(t, tmpDir), "a temporary file was left behind")
}

// TestStreamCancelBlockingInputNoTempFileOrStolenBytes checks that waiting for the
// targets can be interrupted without leaving anything behind: neither files nor
// goroutines that keep reading data meant for somebody else.
func TestStreamCancelBlockingInputNoTempFileOrStolenBytes(t *testing.T) {
	t.Run("fifo_open_cancel", func(t *testing.T) {
		tmpDir := isolateTempDir(t)
		runner := newTargetsRunner(t, false, "80")
		fifo := newHostsFIFO(t, runner)

		cancelAndWait := startLoading(t, runner)
		assert.Empty(t, targetsFiles(t, tmpDir), "a temporary file was created before opening the input")

		assert.Less(t, cancelAndWait(), time.Second, "it did not give up promptly")
		assert.Empty(t, runner.targetsFile)
		assert.Empty(t, targetsFiles(t, tmpDir), "a temporary file was left behind")

		// a reader that was abandoned would take the data of the next writer
		time.Sleep(100 * time.Millisecond)
		assertNoFIFOReader(t, fifo)
	})

	// Giving up must only affect the caller: acting as a writer, in order to unblock
	// it, is noticed by all the readers and requires more permissions than reading.
	t.Run("fifo_readonly_cancel_and_other_reader", func(t *testing.T) {
		const data = "after-cancel\n"

		// startReader reads a line in background, which blocks until there is a writer
		startReader := func(fifo string) <-chan string {
			lines := make(chan string, 1)
			go func() {
				file, err := os.Open(fifo)
				if err != nil {
					lines <- err.Error()
					return
				}
				defer func() { _ = file.Close() }()

				line, err := bufio.NewReader(file).ReadString('\n')
				if err != nil {
					line = fmt.Sprintf("%q and then %v", line, err)
				}
				lines <- line
			}()
			return lines
		}
		// assertStillReading checks that a reader only gets the data of an actual writer
		assertStillReading := func(t *testing.T, fifo string, lines <-chan string) {
			t.Helper()

			select {
			case line := <-lines:
				assert.Failf(t, "another reader was woken up", "it got %s without any writer", line)
				return
			case <-time.After(200 * time.Millisecond):
			}

			require.NoError(t, os.Chmod(fifo, 0o600))
			written := async(func() error { return os.WriteFile(fifo, []byte(data), 0) })
			select {
			case line := <-lines:
				assert.Equal(t, data, line, "part of the data was read by somebody else")
				assert.NoError(t, <-written)
			case <-time.After(5 * time.Second):
				assert.Fail(t, "the data was read by somebody else")
			}
		}

		// only root is allowed to write to it
		t.Run("read_only", func(t *testing.T) {
			tmpDir := isolateTempDir(t)
			runner := newTargetsRunner(t, false, "80")
			fifo := newHostsFIFO(t, runner)
			require.NoError(t, os.Chmod(fifo, 0o444))

			assert.Less(t, startLoading(t, runner)(), time.Second, "it did not give up promptly")
			assert.Empty(t, targetsFiles(t, tmpDir), "a temporary file was left behind")
			assertNoFIFOReader(t, fifo)
		})

		t.Run("other_reader", func(t *testing.T) {
			tmpDir := isolateTempDir(t)
			runner := newTargetsRunner(t, false, "80")
			fifo := newHostsFIFO(t, runner)
			require.NoError(t, os.Chmod(fifo, 0o444))

			lines := startReader(fifo)
			assert.Less(t, startLoading(t, runner)(), time.Second, "it did not give up promptly")
			assert.Empty(t, targetsFiles(t, tmpDir), "a temporary file was left behind")
			assertStillReading(t, fifo, lines)
		})

		// the path refers to another named pipe by the time it's cancelled
		t.Run("swapped_path", func(t *testing.T) {
			tmpDir := isolateTempDir(t)
			runner := newTargetsRunner(t, false, "80")
			path := newHostsFIFO(t, runner)
			other := newFIFO(t)

			lines := startReader(other)
			cancelAndWait := startLoading(t, runner)
			moved := path + ".moved"
			require.NoError(t, os.Rename(path, moved))
			releaseFIFO(t, moved)
			require.NoError(t, os.Symlink(other, path))

			assert.Less(t, cancelAndWait(), time.Second, "it did not give up promptly")
			assert.Empty(t, targetsFiles(t, tmpDir), "a temporary file was left behind")
			assertNoFIFOReader(t, moved)
			assertStillReading(t, other, lines)
		})
	})

	// the way process substitution works in some shells
	t.Run("fifo_late_writer", func(t *testing.T) {
		tmpDir := isolateTempDir(t)
		runner := newTargetsRunner(t, false, "80")
		runner.options.Host = nil
		fifo := newHostsFIFO(t, runner)

		loaded := async(runner.Load)
		time.Sleep(50 * time.Millisecond)
		written := async(func() error { return os.WriteFile(fifo, []byte("127.0.0.1\n"), 0) })

		for name, done := range map[string]<-chan error{"reader": loaded, "writer": written} {
			select {
			case err := <-done:
				require.NoError(t, err, name)
			case <-time.After(5 * time.Second):
				require.FailNowf(t, "named pipe blocked", "the %s did not return within 5s", name)
			}
		}
		assert.True(t, runner.scanner.IPRanger.Contains("127.0.0.1"), "the target was not added")
		assert.Empty(t, targetsFiles(t, tmpDir), "the temporary file is not needed anymore")
	})

	t.Run("stdin_pipe_cancel_does_not_steal_subsequent_bytes", func(t *testing.T) {
		const data = "after-cancel\n"

		tmpDir := isolateTempDir(t)
		runner := newTargetsRunner(t, false, "80")
		reader, writer := newInputPipe(t, runner, 0) // without a timeout

		assert.Less(t, startLoading(t, runner)(), time.Second, "it did not give up promptly")
		assert.Empty(t, runner.targetsFile)
		assert.Empty(t, targetsFiles(t, tmpDir), "a temporary file was left behind")

		_, err := writer.WriteString(data)
		require.NoError(t, err)
		var got string
		read := async(func() (err error) {
			got, err = bufio.NewReader(reader).ReadString('\n')
			return err
		})
		select {
		case err := <-read:
			require.NoError(t, err, "the pipe can't be read anymore")
			assert.Equal(t, data, got, "part of the data was read after the cancellation")
		case <-time.After(5 * time.Second):
			require.FailNow(t, "the data was read after the cancellation")
		}
	})

	t.Run("stdin_pipe_idle_timeout", func(t *testing.T) {
		const timeout = 100 * time.Millisecond

		tmpDir := isolateTempDir(t)
		runner := newTargetsRunner(t, false, "80")
		_, writer := newInputPipe(t, runner, timeout)
		_, err := writer.WriteString("127.0.0.1\n")
		require.NoError(t, err)

		startedAt := time.Now()
		select {
		case err := <-async(func() error { return runner.loadContext(context.Background()) }):
			require.ErrorIs(t, err, readerutil.ErrTimeout)
		case <-time.After(10 * time.Second):
			require.FailNow(t, "the timeout was ignored")
		}
		elapsed := time.Since(startedAt)
		assert.GreaterOrEqual(t, elapsed, timeout, "the input was not given enough time")
		assert.Less(t, elapsed, 2*time.Second, "it did not give up promptly")
		assert.Empty(t, runner.targetsFile)
		assert.Empty(t, targetsFiles(t, tmpDir), "a temporary file was left behind")
	})

	// Unlike the pipes created by the tests, the one inherited as standard input is in
	// blocking mode: it takes another process to have one.
	t.Run("inherited_blocking_stdin_cancel_no_stolen_bytes", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("requires to be able to wait for the data of an anonymous pipe")
		}

		reader, writer, err := os.Pipe()
		require.NoError(t, err)
		defer func() {
			_ = reader.Close()
			_ = writer.Close()
		}()

		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer cancel()
		var stderr strings.Builder
		cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestStreamCancelInheritedBlockingStdinHelper$")
		cmd.Env = append(os.Environ(), stdinHelperEnv+"=1")
		cmd.Stdin = reader
		cmd.Stderr = &stderr
		stdout, err := cmd.StdoutPipe()
		require.NoError(t, err)
		require.NoError(t, cmd.Start())

		// each step of the helper depends on what was, or wasn't, written before it
		var lines []string
		for scanner := bufio.NewScanner(stdout); scanner.Scan(); {
			lines = append(lines, scanner.Text())
			switch scanner.Text() {
			case stdinHelperCancelled:
				_, err := writer.WriteString(stdinHelperData)
				assert.NoError(t, err)
			case stdinHelperTimedOut:
				_, err := writer.WriteString("127.0.0.1\n")
				assert.NoError(t, err)
				assert.NoError(t, writer.Close())
			}
		}

		require.NoError(t, cmd.Wait(), "the helper failed:\n%s\n%s", strings.Join(lines, "\n"), &stderr)
		assert.Contains(t, lines, fmt.Sprintf("%s%q", stdinHelperEcho, stdinHelperData),
			"the data written after the cancellation was not read")
	})
}
