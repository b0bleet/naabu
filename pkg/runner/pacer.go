package runner

import (
	"context"
	"time"
)

// maxScanConcurrency is the highest number of probes in flight, regardless of the rate
const maxScanConcurrency = 4096

// maxTimerOvershoot is how late a token can be taken without delaying the ones
// after it. Timers routinely fire up to about one millisecond late, which would
// otherwise cap the rate at about one thousand tokens per second.
const maxTimerOvershoot = 2 * time.Millisecond

// scanConcurrency returns how many probes can be in flight with the given rate.
// It's always positive, sizedwaitgroup doesn't limit the goroutines otherwise.
func scanConcurrency(rate int) int {
	if rate <= 0 {
		return 1
	}
	if rate > maxScanConcurrency {
		return maxScanConcurrency
	}
	return rate
}

// rateLimiter paces the probes, each one of them has to take a token
type rateLimiter interface {
	Take()
	Stop()
}

// smoothPacer spreads tokens evenly instead of releasing them all at the start of
// each one second window. Tokens that nobody took within maxTimerOvershoot are
// lost: neither an idle period nor a stall of the process is followed by a burst.
type smoothPacer struct {
	ctx      context.Context
	interval time.Duration
	// gate holds a single element, owned by the caller whose turn it is. Unlike
	// with a mutex, the callers waiting for it can give up.
	gate chan struct{}
	// next is when the next token is due, it's guarded by gate
	next time.Time
}

// newRateLimiter returns a limiter releasing at most rate tokens per second, one
// at a time, until ctx is done.
func newRateLimiter(ctx context.Context, rate int) *smoothPacer {
	if ctx == nil {
		ctx = context.Background()
	}
	p := &smoothPacer{
		ctx:      ctx,
		interval: rateInterval(rate),
		gate:     make(chan struct{}, 1),
	}
	p.gate <- struct{}{}
	return p
}

// Take blocks until a token is granted or the context of the pacer is done
func (p *smoothPacer) Take() {
	p.TakeContext(context.Background())
}

// TakeContext blocks until a token is granted. It returns false, without using
// any token, as soon as either callCtx or the context of the pacer is done.
func (p *smoothPacer) TakeContext(callCtx context.Context) bool {
	if callCtx == nil {
		callCtx = context.Background()
	}
	cancelled := func() bool {
		return p.ctx.Err() != nil || callCtx.Err() != nil
	}
	if cancelled() {
		return false
	}

	select {
	case <-p.ctx.Done():
		return false
	case <-callCtx.Done():
		return false
	case <-p.gate:
	}
	defer func() { p.gate <- struct{}{} }()

	// select picks randomly when more than one case is ready
	if cancelled() {
		return false
	}

	now := time.Now()
	if !p.next.IsZero() && now.Before(p.next) {
		timer := time.NewTimer(p.next.Sub(now))
		defer timer.Stop()

		select {
		case <-p.ctx.Done():
			return false
		case <-callCtx.Done():
			return false
		case <-timer.C:
		}
		if cancelled() {
			return false
		}
		now = time.Now()
	}

	if !p.next.IsZero() && now.Sub(p.next) <= maxTimerOvershoot {
		// stay on schedule, the timer might have fired late
		p.next = p.next.Add(p.interval)
	} else {
		// first token, idle period or stall: there is nothing to catch up with
		p.next = now.Add(p.interval)
	}
	return true
}

// Stop is a no-op, there is nothing running in background
func (p *smoothPacer) Stop() {}

// takeToken blocks until the limiter grants a token. It returns false if ctx is
// done, the probe must not be sent in that case.
func (r *Runner) takeToken(ctx context.Context) bool {
	if p, ok := r.limiter.(*smoothPacer); ok {
		return p.TakeContext(ctx)
	}
	r.limiter.Take()
	return ctx.Err() == nil
}

// sleepContext pauses for the given duration, it returns false if ctx is done earlier
func sleepContext(ctx context.Context, d time.Duration) bool {
	timer := time.NewTimer(d)
	defer timer.Stop()

	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}
