package inflight

import (
	"context"
	"sync"
	"testing"
	"time"
)

func TestNilLimiterAlwaysAdmits(t *testing.T) {
	var l *Limiter // New(0) returns nil: unlimited
	if got := New(0); got != nil {
		t.Fatal("New(0) should return the nil (unlimited) limiter")
	}
	if got := New(-1); got != nil {
		t.Fatal("New(-1) should return the nil (unlimited) limiter")
	}
	for i := 0; i < 100; i++ {
		release := l.Acquire(context.Background(), 0)
		if release == nil {
			t.Fatal("nil limiter refused an admission")
		}
		release() // must not panic
	}
}

func TestAcquireBoundsConcurrency(t *testing.T) {
	l := New(2)
	r1 := l.Acquire(context.Background(), 0)
	r2 := l.Acquire(context.Background(), 0)
	if r1 == nil || r2 == nil {
		t.Fatal("the first two admissions should succeed")
	}
	// Third with no wait must be refused immediately: this is the property that
	// bounds buffered bodies to max_inflight, not max_conns.
	if r3 := l.Acquire(context.Background(), 0); r3 != nil {
		t.Fatal("third admission should be refused while both slots are held")
	}
	r1()
	r3 := l.Acquire(context.Background(), 0)
	if r3 == nil {
		t.Fatal("a released slot should be reusable")
	}
	r2()
	r3()
}

func TestAcquireWaitsThenSucceeds(t *testing.T) {
	l := New(1)
	held := l.Acquire(context.Background(), 0)
	if held == nil {
		t.Fatal("first admission failed")
	}
	go func() {
		time.Sleep(20 * time.Millisecond)
		held()
	}()
	start := time.Now()
	release := l.Acquire(context.Background(), 2*time.Second)
	if release == nil {
		t.Fatal("should have been admitted once the slot freed")
	}
	if elapsed := time.Since(start); elapsed < 10*time.Millisecond {
		t.Errorf("returned after %v; expected to have waited for the slot", elapsed)
	}
	release()
}

func TestAcquireTimesOut(t *testing.T) {
	l := New(1)
	held := l.Acquire(context.Background(), 0)
	if held == nil {
		t.Fatal("first admission failed")
	}
	defer held()
	start := time.Now()
	if release := l.Acquire(context.Background(), 30*time.Millisecond); release != nil {
		t.Fatal("should have timed out, not been admitted")
	}
	if elapsed := time.Since(start); elapsed < 25*time.Millisecond {
		t.Errorf("gave up after %v; expected to wait out the full timeout", elapsed)
	}
}

func TestAcquireHonorsContextCancel(t *testing.T) {
	l := New(1)
	held := l.Acquire(context.Background(), 0)
	if held == nil {
		t.Fatal("first admission failed")
	}
	defer held()
	// A client that goes away must not keep the handler parked for the full wait.
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(10 * time.Millisecond)
		cancel()
	}()
	start := time.Now()
	if release := l.Acquire(ctx, 10*time.Second); release != nil {
		t.Fatal("a canceled context must not be admitted")
	}
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Errorf("waited %v; cancellation was not observed", elapsed)
	}
}

func TestReleaseIsIdempotent(t *testing.T) {
	l := New(1)
	release := l.Acquire(context.Background(), 0)
	if release == nil {
		t.Fatal("admission failed")
	}
	// A double release would return a slot that was never taken, permanently
	// inflating capacity past max_inflight.
	release()
	release()
	release()
	if r := l.Acquire(context.Background(), 0); r == nil {
		t.Fatal("the single slot should be available")
	}
	if r := l.Acquire(context.Background(), 0); r != nil {
		t.Fatal("capacity grew past 1: a repeated release freed extra slots")
	}
}

func TestConcurrentAcquireNeverExceedsLimit(t *testing.T) {
	const limit = 4
	l := New(limit)
	var mu sync.Mutex
	live, peak := 0, 0
	var wg sync.WaitGroup
	for i := 0; i < 200; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			release := l.Acquire(context.Background(), time.Second)
			if release == nil {
				return // refused under contention is a valid outcome
			}
			mu.Lock()
			live++
			if live > peak {
				peak = live
			}
			mu.Unlock()

			time.Sleep(time.Millisecond)

			mu.Lock()
			live--
			mu.Unlock()
			release()
		}()
	}
	wg.Wait()
	if peak > limit {
		t.Errorf("peak concurrency %d exceeded the limit %d", peak, limit)
	}
	if peak == 0 {
		t.Error("no goroutine was ever admitted")
	}
}
