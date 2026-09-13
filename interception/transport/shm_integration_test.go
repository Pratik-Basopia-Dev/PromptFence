package transport

import (
	"context"
	"net"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/promptfence/s0/config"
	"github.com/promptfence/s0/model"
)

// fakeEval returns a canned verdict keyed off the body, with no real detection.
type fakeEval struct{}

func (fakeEval) Evaluate(_ context.Context, ir model.InterceptRequest) (model.Verdict, error) {
	switch {
	case strings.Contains(string(ir.Body), "BLOCK"):
		return model.Verdict{Action: model.ActionBlock, Reason: "blocked"}, nil
	case strings.Contains(string(ir.Body), "secret"):
		return model.Verdict{Action: model.ActionRedact, Reason: "redact",
			Redactions: []model.Redaction{{Span: model.Span{Offset: 0, Len: 6}, Replacement: []byte("X")}}}, nil
	default:
		return model.Verdict{Action: model.ActionAllow}, nil
	}
}

func shmTestConfig(t *testing.T) config.SharedMemoryConfig {
	dir := t.TempDir()
	return config.SharedMemoryConfig{
		ControlSocket: "unix://" + filepath.Join(dir, "ctl.sock"),
		ArenaPath:     filepath.Join(dir, "arena"),
		Slots:         4, SlotBytes: 1 << 20,
		DialTimeoutMS: 1000, CallTimeoutMS: 2000,
	}
}

func TestSHMEndToEnd(t *testing.T) {
	cfg := shmTestConfig(t)
	srv, err := serveSHM(cfg, fakeEval{})
	if err != nil {
		t.Fatalf("serveSHM: %v", err)
	}
	defer srv.Close()

	cli, err := newSHMClient(cfg)
	if err != nil {
		t.Fatalf("newSHMClient: %v", err)
	}
	defer cli.Close()

	allow, err := cli.Evaluate(context.Background(), model.InterceptRequest{Body: []byte("hello")})
	if err != nil || allow.Action != model.ActionAllow {
		t.Fatalf("allow: %+v err=%v", allow, err)
	}
	red, err := cli.Evaluate(context.Background(), model.InterceptRequest{Body: []byte("secret data")})
	if err != nil || red.Action != model.ActionRedact || len(red.Redactions) != 1 {
		t.Fatalf("redact: %+v err=%v", red, err)
	}
	blk, err := cli.Evaluate(context.Background(), model.InterceptRequest{Body: []byte("BLOCK me")})
	if err != nil || blk.Action != model.ActionBlock {
		t.Fatalf("block: %+v err=%v", blk, err)
	}
}

func TestSHMConcurrent(t *testing.T) {
	cfg := shmTestConfig(t)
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

	var wg sync.WaitGroup
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			v, err := cli.Evaluate(context.Background(), model.InterceptRequest{Body: []byte("hello")})
			if err != nil || v.Action != model.ActionAllow {
				t.Errorf("concurrent eval: %+v err=%v", v, err)
			}
		}()
	}
	wg.Wait()
}

// gateEval blocks its FIRST Evaluate call on a gate channel and returns a
// verdict distinct from later calls, letting a test force a call_timeout on the
// first request and then verify a subsequent request is never served a stale
// control frame from the timed-out one.
type gateEval struct {
	gate chan struct{}
	mu   sync.Mutex
	n    int
}

func (g *gateEval) Evaluate(_ context.Context, _ model.InterceptRequest) (model.Verdict, error) {
	g.mu.Lock()
	g.n++
	n := g.n
	g.mu.Unlock()
	if n == 1 {
		<-g.gate // hold the first request until the test releases it
		return model.Verdict{Action: model.ActionBlock, Reason: "first"}, nil
	}
	return model.Verdict{Action: model.ActionRedact, Reason: "second"}, nil
}

// TestSHMDirtyConnNotRecycled is the Critical-1 regression: a conn that hits the
// call timeout must be discarded, not returned to the pool, so the next request
// cannot read the timed-out request's stale sigOK / half-written verdict.
func TestSHMDirtyConnNotRecycled(t *testing.T) {
	cfg := shmTestConfig(t)
	// Slots=1 is deliberate: with a single pooled connection the second request
	// MUST re-borrow whatever the first (timed-out) call left behind. If the
	// dirty conn were recycled (the original fail-open bug), the second call
	// would read the first call's stale sigOK/verdict. With the fix, the dirty
	// conn is discarded and replaced, so the second call gets its own verdict.
	// (With Slots>=2 the second call would trivially use an untouched conn and
	// the test would pass even against the buggy code.)
	cfg.Slots = 1
	cfg.CallTimeoutMS = 200
	cfg.DialTimeoutMS = 5000
	ev := &gateEval{gate: make(chan struct{})}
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

	// (1) First request blocks server-side past call_timeout → client times out.
	done := make(chan error, 1)
	go func() {
		_, err := cli.Evaluate(context.Background(), model.InterceptRequest{Body: []byte("first")})
		done <- err
	}()

	// Let the first call exceed call_timeout, then release the blocked handler so
	// its now-orphaned conn can drain and the replacement dial can complete.
	time.Sleep(500 * time.Millisecond)
	close(ev.gate)

	select {
	case err := <-done:
		if err == nil {
			t.Fatal("expected first Evaluate to time out with an error")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("first Evaluate did not return")
	}

	// (2) Second request must get ITS OWN (redact) verdict, never the first
	// call's stale (block) verdict — proving no cross-talk / frame desync.
	v, err := cli.Evaluate(context.Background(), model.InterceptRequest{Body: []byte("second")})
	if err != nil {
		t.Fatalf("second Evaluate: %v", err)
	}
	if v.Action != model.ActionRedact {
		t.Fatalf("second Evaluate got %v (want Redact); stale-frame cross-talk?", v.Action)
	}
}

// TestSHMHandshakeStallTimesOut is the Important-3 regression: a listener that
// accepts and never replies must not hang newSHMClient forever; the bounded
// handshake deadline turns it into a dial-timeout error.
func TestSHMHandshakeStallTimesOut(t *testing.T) {
	dir := t.TempDir()
	sock := filepath.Join(dir, "stall.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	// Accept connections but never send the ack.
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			defer c.Close()
		}
	}()

	cfg := config.SharedMemoryConfig{
		ControlSocket: "unix://" + sock,
		ArenaPath:     filepath.Join(dir, "arena"),
		Slots:         1, SlotBytes: 1 << 20,
		DialTimeoutMS: 300, CallTimeoutMS: 2000,
	}
	start := time.Now()
	done := make(chan error, 1)
	go func() {
		_, err := newSHMClient(cfg)
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("expected handshake stall to fail")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("newSHMClient hung on a stalled handshake")
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("handshake took %v; deadline not enforced", elapsed)
	}
}

// TestSHMPoolRecoversAfterS1Restart is the P1 regression: every dirty round trip
// drops a conn, and nothing used to put one back except a dirty round trip itself.
// One S1 restart therefore drained the pool permanently and every later request
// parked forever on a channel that would never receive again. The pool must refill
// on demand, and — because serveSHM unlinks and re-creates the arena — the client
// must re-map it, or the recovered conn would round-trip against a dead inode and
// read a plausible verdict out of stale bytes.
func TestSHMPoolRecoversAfterS1Restart(t *testing.T) {
	cfg := shmTestConfig(t)
	cfg.Slots = 2
	cfg.CallTimeoutMS = 1000

	srv, err := serveSHM(cfg, fakeEval{})
	if err != nil {
		t.Fatal(err)
	}
	cli, err := newSHMClient(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()

	if v, err := cli.Evaluate(context.Background(), model.InterceptRequest{Body: []byte("secret data")}); err != nil || v.Action != model.ActionRedact {
		t.Fatalf("before restart: %+v err=%v", v, err)
	}

	// S1 goes away: pooled conns die, the control socket and arena are unlinked.
	if err := srv.Close(); err != nil {
		t.Fatalf("srv.Close: %v", err)
	}
	if _, err := cli.Evaluate(context.Background(), model.InterceptRequest{Body: []byte("secret data")}); err == nil {
		t.Fatal("expected a failure while S1 is down (fail closed)")
	}

	// S1 comes back with a fresh arena file.
	srv2, err := serveSHM(cfg, fakeEval{})
	if err != nil {
		t.Fatalf("restart serveSHM: %v", err)
	}
	defer srv2.Close()

	// Every remaining pooled conn is dead, so the first few attempts consume them;
	// recovery must happen without restarting the process.
	deadline := time.Now().Add(10 * time.Second)
	for {
		v, err := cli.Evaluate(context.Background(), model.InterceptRequest{Body: []byte("secret data")})
		if err == nil {
			// Redact (not Allow) proves the request reached the NEW arena: against
			// the stale mapping the server would have read a zero-length body.
			if v.Action != model.ActionRedact {
				t.Fatalf("recovered with %v (want Redact); stale arena mapping?", v.Action)
			}
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("pool never recovered after S1 restart: %v", err)
		}
	}
}

// TestSHMFailsClosedWhenPoolCannotRefill is the other half of the P1: with no conn
// left and S1 still down, Evaluate must refuse promptly. Every surface passes a
// deadline-free r.Context(), so a request that waits on the pool holds one of the
// process-wide max_inflight slots for as long as the client keeps its socket open —
// max_inflight such requests and every surface refuses everything.
func TestSHMFailsClosedWhenPoolCannotRefill(t *testing.T) {
	cfg := shmTestConfig(t)
	cfg.Slots = 1
	cfg.CallTimeoutMS = 5000
	cfg.DialTimeoutMS = 200

	srv, err := serveSHM(cfg, fakeEval{})
	if err != nil {
		t.Fatal(err)
	}
	cli, err := newSHMClient(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()
	if err := srv.Close(); err != nil {
		t.Fatalf("srv.Close: %v", err)
	}

	// Drains the one pooled (now dead) conn.
	if _, err := cli.Evaluate(context.Background(), model.InterceptRequest{Body: []byte("hi")}); err == nil {
		t.Fatal("expected the first post-shutdown Evaluate to fail")
	}

	// Pool empty, redial impossible: refuse now, not at the call deadline.
	start := time.Now()
	done := make(chan error, 1)
	go func() {
		_, err := cli.Evaluate(context.Background(), model.InterceptRequest{Body: []byte("hi")})
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("expected ErrEvaluate with an empty pool and no S1")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Evaluate hung on an empty pool instead of failing closed")
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("Evaluate took %v to fail closed; it waited out the call timeout", elapsed)
	}
}

func TestSHMClientDialFailure(t *testing.T) {
	cfg := shmTestConfig(t) // no server listening
	if _, err := newSHMClient(cfg); err == nil {
		t.Fatal("expected dial failure when no server is up")
	}
}

func TestSHMServerCloseWithLiveClient(t *testing.T) {
	cfg := shmTestConfig(t)
	srv, err := serveSHM(cfg, fakeEval{})
	if err != nil {
		t.Fatal(err)
	}
	cli, err := newSHMClient(cfg) // persistent conn pool: handlers block in readSignal
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()

	done := make(chan error, 1)
	go func() { done <- srv.Close() }()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("srv.Close() hung with a live client connection")
	}
}
