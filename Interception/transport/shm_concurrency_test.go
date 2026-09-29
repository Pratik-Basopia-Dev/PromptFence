package transport

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/promptfence/s0/model"
)

// holdFirstEval blocks its first call until released and serves every later call
// immediately, modelling one slow capture (a large PDF in extraction) alongside
// fast ones.
type holdFirstEval struct {
	release chan struct{} // closed by the test to let the first call finish
	entered chan struct{} // closed once the first call is inside Evaluate

	mu sync.Mutex
	n  int
}

func (h *holdFirstEval) Evaluate(ctx context.Context, _ model.InterceptRequest) (model.Verdict, error) {
	h.mu.Lock()
	h.n++
	first := h.n == 1
	h.mu.Unlock()

	if !first {
		return model.Verdict{Action: model.ActionAllow, Reason: "fast"}, nil
	}
	close(h.entered)
	select {
	case <-h.release:
	case <-ctx.Done():
		return model.Verdict{}, ctx.Err()
	}
	return model.Verdict{Action: model.ActionAllow, Reason: "slow"}, nil
}

// TestSHMSlowRequestDoesNotBlockOthers is the head-of-line requirement: a
// capture stuck in evaluation must not hold up unrelated captures. Two browsers
// and an IDE post at the same time; the one waiting on a slow extraction cannot
// be allowed to stall the others behind it.
//
// The fast requests are required to finish while the slow one is still inside
// the evaluator — asserted by only releasing it afterwards, so a serialized
// transport deadlocks here instead of merely being slow.
func TestSHMSlowRequestDoesNotBlockOthers(t *testing.T) {
	cfg := shmTestConfig(t)
	cfg.MaxConcurrency = 4
	cfg.CallTimeoutMS = 5000

	ev := &holdFirstEval{
		release: make(chan struct{}),
		entered: make(chan struct{}),
	}
	srv, err := serveSHM(cfg, ev)
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	cli, err := newSHMClient(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()

	slowDone := make(chan error, 1)
	go func() {
		_, err := cli.Evaluate(context.Background(), model.InterceptRequest{Body: []byte("slow")})
		slowDone <- err
	}()

	// Only start the others once the slow one is demonstrably mid-evaluation.
	select {
	case <-ev.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("first request never reached the evaluator")
	}

	const others = 3
	fastDone := make(chan error, others)
	for i := 0; i < others; i++ {
		go func() {
			_, err := cli.Evaluate(context.Background(), model.InterceptRequest{Body: []byte("fast")})
			fastDone <- err
		}()
	}

	for i := 0; i < others; i++ {
		select {
		case err := <-fastDone:
			if err != nil {
				t.Fatalf("concurrent request %d failed while another was in flight: %v", i, err)
			}
		case <-slowDone:
			t.Fatal("the held request returned early; the test proved nothing")
		case <-time.After(3 * time.Second):
			t.Fatalf("request %d blocked behind the slow request's verdict", i)
		}
	}

	close(ev.release)
	if err := <-slowDone; err != nil {
		t.Fatalf("slow request: %v", err)
	}
}

// peakEval records the highest number of evaluations running at once, holding
// each one long enough that concurrent callers genuinely overlap.
type peakEval struct {
	hold time.Duration

	mu   sync.Mutex
	now  int
	peak int
}

func (p *peakEval) Evaluate(_ context.Context, _ model.InterceptRequest) (model.Verdict, error) {
	p.mu.Lock()
	p.now++
	if p.now > p.peak {
		p.peak = p.now
	}
	p.mu.Unlock()

	time.Sleep(p.hold)

	p.mu.Lock()
	p.now--
	p.mu.Unlock()
	return model.Verdict{Action: model.ActionAllow}, nil
}

func (p *peakEval) Peak() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.peak
}

// TestSHMConcurrencyMatchesConfig pins max_concurrency as the real parallelism
// of the S0 -> S1 edge, in both directions: the configured number of captures
// must actually run at once (or the transport is a hidden queue behind admission
// control), and no more than that (or the bound is not a bound).
func TestSHMConcurrencyMatchesConfig(t *testing.T) {
	for _, want := range []int{1, 2, 6} {
		t.Run("", func(t *testing.T) {
			cfg := shmTestConfig(t)
			cfg.MaxConcurrency = want
			cfg.CallTimeoutMS = 10_000 // callers queue behind the bound; don't time them out

			ev := &peakEval{hold: 60 * time.Millisecond}
			srv, err := serveSHM(cfg, ev)
			if err != nil {
				t.Fatal(err)
			}
			defer srv.Close()

			cli, err := newSHMClient(cfg)
			if err != nil {
				t.Fatal(err)
			}
			defer cli.Close()

			// More callers than the bound, so the bound is what limits overlap.
			callers := want * 3
			errs := make(chan error, callers)
			var wg sync.WaitGroup
			for i := 0; i < callers; i++ {
				wg.Add(1)
				go func() {
					defer wg.Done()
					_, err := cli.Evaluate(context.Background(), model.InterceptRequest{
						Body: []byte("x"),
					})
					errs <- err
				}()
			}
			wg.Wait()
			close(errs)
			for err := range errs {
				if err != nil {
					t.Fatalf("Evaluate: %v", err)
				}
			}

			if got := ev.Peak(); got != want {
				t.Fatalf("peak concurrent evaluations = %d, want %d "+
					"(max_concurrency=%d, callers=%d)", got, want, want, callers)
			}
		})
	}
}

// TestSHMConcurrencyDefaultsToPoolSize covers a config that predates
// max_concurrency: the client must fall back to the built-in pool size rather
// than building a zero-capacity pool, which would make every Evaluate wait for a
// connection that never arrives.
func TestSHMConcurrencyDefaultsToPoolSize(t *testing.T) {
	cfg := shmTestConfig(t) // MaxConcurrency left at 0
	srv, err := serveSHM(cfg, fakeEval{})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	cli, err := newSHMClient(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()

	if got := cli.(*shmClient).poolSize; got != poolSize {
		t.Fatalf("poolSize = %d, want the %d fallback", got, poolSize)
	}
	if _, err := cli.Evaluate(context.Background(), model.InterceptRequest{Body: []byte("x")}); err != nil {
		t.Fatalf("Evaluate with a defaulted pool: %v", err)
	}
}

// TestSHMServerAcceptsWholeConfiguredPool guards the two halves agreeing: S1's
// connection cap is derived from the same max_concurrency S0 sizes its pool
// from. If S1 capped lower, newSHMClient would fail dialing its own pool and S0
// would not start at all.
func TestSHMServerAcceptsWholeConfiguredPool(t *testing.T) {
	cfg := shmTestConfig(t)
	cfg.MaxConcurrency = 32 // well above the built-in fallback of 8

	srv, err := serveSHM(cfg, fakeEval{})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	cli, err := newSHMClient(cfg)
	if err != nil {
		t.Fatalf("S1 refused part of the pool S0 was configured for: %v", err)
	}
	defer cli.Close()

	if got := cli.(*shmClient).trackedCount(); got != 32 {
		t.Fatalf("established %d connections, want 32", got)
	}
}
