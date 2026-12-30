package runner

import (
	"context"
	"sync/atomic"
	"time"

	"github.com/projectdiscovery/ratelimit"
)

// maxTimerOvershoot is how late a token may be granted while the schedule still
// advances from the time it was due. Timers fire up to about a millisecond late;
// without recovering that delay, no rate above about 1000/s could be reached.
// Anything later than this counts as idle time and is not made up for.
const maxTimerOvershoot = 2 * time.Millisecond

// rateLimiter paces the probes that do not go through the fast SYN pacer.
type rateLimiter interface {
	// Take blocks until a token is granted or the limiter stops.
	Take()
	// TakeContext is like Take, but also gives up when ctx ends. It returns nil
	// only if a token was granted.
	TakeContext(ctx context.Context) error
	// Stop releases every waiter. No token is granted afterwards.
	Stop()
}

// rateInterval returns the time between two tokens at rate tokens per second.
// It is rounded up, so that the rate is never exceeded. A rate that is not
// positive is one token per second.
func rateInterval(rate int) time.Duration {
	if rate <= 0 {
		return time.Second
	}
	perSecond := time.Duration(rate)
	if perSecond >= time.Second {
		return time.Nanosecond
	}
	return (time.Second + perSecond - 1) / perSecond
}

// smoothLimiter grants tokens one interval apart. ratelimit.Limiter releases the
// whole budget at the start of each second instead, which hits the targets, and
// the devices in front of them, with a burst.
//
// It is safe for concurrent use.
type smoothLimiter struct {
	ctx      context.Context
	cancel   context.CancelFunc
	stopped  atomic.Bool
	interval time.Duration

	// gate holds one token, owned by the call that is next in line. It is a
	// channel and not a mutex so that the calls queued behind it can give up.
	gate chan struct{}
	// next is when the next token is due, zero before the first one. It is
	// guarded by gate.
	next time.Time
}

// newSmoothLimiter returns a limiter of rate tokens per second, which stops when
// ctx ends. The first token is available immediately.
func newSmoothLimiter(ctx context.Context, rate int) *smoothLimiter {
	if ctx == nil {
		ctx = context.Background()
	}
	limCtx, cancel := context.WithCancel(ctx)
	p := &smoothLimiter{
		ctx:      limCtx,
		cancel:   cancel,
		interval: rateInterval(rate),
		gate:     make(chan struct{}, 1),
	}
	p.gate <- struct{}{}
	return p
}

// Take blocks until a token is granted. It also returns once the limiter stops;
// use TakeContext to tell that return from a token.
func (p *smoothLimiter) Take() {
	_ = p.TakeContext(context.Background())
}

// TakeContext blocks until a token is granted, or returns an error once callCtx
// ends or the limiter stops. A call that gives up does not use up a token.
func (p *smoothLimiter) TakeContext(callCtx context.Context) error {
	if callCtx == nil {
		callCtx = context.Background()
	}
	if err := p.endedErr(callCtx); err != nil {
		return err
	}

	select {
	case <-p.ctx.Done():
		return p.endedErr(callCtx)
	case <-callCtx.Done():
		return p.endedErr(callCtx)
	case <-p.gate:
	}
	defer func() { p.gate <- struct{}{} }()

	// select picks randomly among the cases that are ready
	if err := p.endedErr(callCtx); err != nil {
		return err
	}

	now := time.Now()
	if !p.next.IsZero() && now.Before(p.next) {
		timer := time.NewTimer(p.next.Sub(now))
		defer timer.Stop()
		select {
		case <-p.ctx.Done():
		case <-callCtx.Done():
		case <-timer.C:
		}
		if err := p.endedErr(callCtx); err != nil {
			return err
		}
		now = time.Now()
	}

	// Advancing from the due time recovers the delay of a late timer. After an
	// idle period or a stall, the schedule restarts from now instead, so that the
	// tokens due in the meantime are not released in a burst.
	if !p.next.IsZero() && now.Sub(p.next) <= maxTimerOvershoot {
		p.next = p.next.Add(p.interval)
	} else {
		p.next = now.Add(p.interval)
	}
	return nil
}

// Stop releases every waiter. It can be called more than once.
func (p *smoothLimiter) Stop() {
	p.stopped.Store(true)
	p.cancel()
}

// endedErr returns why no token can be granted anymore, or nil if neither the
// limiter nor callCtx ended.
func (p *smoothLimiter) endedErr(callCtx context.Context) error {
	if p.ctx.Err() != nil {
		if p.stopped.Load() {
			return ratelimit.ErrLimiterStopped
		}
		return context.Cause(p.ctx)
	}
	if callCtx.Err() != nil {
		return context.Cause(callCtx)
	}
	return nil
}
