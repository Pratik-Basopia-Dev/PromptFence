// Package inflight bounds how many requests may be buffered in memory at once.
//
// Every in-path/ingest surface reads a whole request body into memory (bounded
// individually by gateway.max_body_bytes) before it can normalize and evaluate
// it. Per-connection caps alone do not bound that: with max_conns=1024 and an
// 8 MiB body cap, 1024 concurrent posts peak at ~8 GiB of live buffers — fatal
// on the low-end laptops S0 targets. A Limiter caps the number of requests that
// may hold a body buffer simultaneously, so worst-case RSS is
// max_inflight × max_body_bytes (plus parse overhead) instead of
// max_conns × max_body_bytes.
//
// Admission waits briefly rather than refusing immediately, so an ordinary burst
// queues (holding only a socket, no buffer) instead of failing. A request that
// cannot be admitted within the wait is refused by the caller — fail-closed,
// like every other S0 error path.
package inflight

import (
	"context"
	"time"
)

// Limiter is a counting semaphore over "requests currently holding a body
// buffer". A nil *Limiter is a no-op (unlimited), so callers can treat
// "unlimited" and "bounded" identically.
type Limiter struct {
	slots chan struct{}
}

// New returns a Limiter admitting at most n concurrent requests. n <= 0 means
// unlimited and returns nil (the no-op limiter).
func New(n int) *Limiter {
	if n <= 0 {
		return nil
	}
	return &Limiter{slots: make(chan struct{}, n)}
}

// SlowWait is the threshold above which a successful admission is worth a log
// record. Admission normally takes the fast path in Acquire and costs nothing, so
// logging every admission is pure noise; a wait past this point is long enough to
// be part of a latency complaint, and is the only signal that distinguishes
// "queued on max_inflight" from "S1 was slow" — they look identical from outside.
const SlowWait = 25 * time.Millisecond

// Cap reports the configured admission limit. A wait duration only means
// something next to the number of slots being contended, so the diagnostic record
// for a slow admission reports both. A nil (unlimited) Limiter reports 0.
func (l *Limiter) Cap() int {
	if l == nil {
		return 0
	}
	return cap(l.slots)
}

// Acquire takes one slot, waiting up to wait for one to free. It returns a
// release function on success and nil if the request must be refused (wait
// elapsed, or ctx was canceled/timed out). The release function is safe to call
// exactly once; callers should `defer` it immediately.
//
// A nil Limiter always admits and returns a no-op release.
func (l *Limiter) Acquire(ctx context.Context, wait time.Duration) func() {
	if l == nil {
		return func() {}
	}
	// Fast path: a free slot, no timer allocation.
	select {
	case l.slots <- struct{}{}:
		return l.releaser()
	default:
	}
	if wait <= 0 {
		return nil
	}
	t := time.NewTimer(wait)
	defer t.Stop()
	select {
	case l.slots <- struct{}{}:
		return l.releaser()
	case <-ctx.Done():
		return nil
	case <-t.C:
		return nil
	}
}

// releaser returns a single-use release function. Releasing twice would hand out
// a slot that was never taken, so the closure drops its own second call. It is
// meant to be called from the goroutine that acquired the slot (the request
// handler), which is why the guard needs no lock.
func (l *Limiter) releaser() func() {
	released := false
	return func() {
		if released {
			return
		}
		released = true
		<-l.slots
	}
}
