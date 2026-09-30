package transport

import (
	"context"

	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/promptfence/s0/config"
	"github.com/promptfence/s0/model"
)

// fakeEval returns a canned verdict. In the new transport the evaluator
// receives only metadata (the body is in pf_data for S2), so verdicts are
// not body-dependent.
type fakeEval struct{}

func (fakeEval) Evaluate(_ context.Context, _ model.InterceptRequest) (model.Verdict, error) {
	return model.Verdict{Action: model.ActionAllow}, nil
}

func shmTestConfig(t *testing.T) config.SharedMemoryConfig {
	dir := shortTempDir(t)
	return config.SharedMemoryConfig{
		ControlSocket: testControlSocket(t, dir),
		DataPath:      filepath.Join(dir, "pf-data"),
		DataSize:      8 << 20, // 8 MiB — enough ring capacity (~127) for concurrent tests
		StatusPath:    filepath.Join(dir, "pf-status"),
		DialTimeoutMS: 1000,
		CallTimeoutMS: 2000,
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

	v, err := cli.Evaluate(context.Background(), model.InterceptRequest{Body: []byte("hello")})
	if err != nil || v.Action != model.ActionAllow {
		t.Fatalf("allow: %+v err=%v", v, err)
	}

	// Verify that a second call also succeeds (connection reuse).
	v2, err := cli.Evaluate(context.Background(), model.InterceptRequest{Body: []byte("world")})
	if err != nil || v2.Action != model.ActionAllow {
		t.Fatalf("second call: %+v err=%v", v2, err)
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
// call timeout must be discarded, not returned to the pool.
func TestSHMDirtyConnNotRecycled(t *testing.T) {
	cfg := shmTestConfig(t)
	old := poolSize
	poolSize = 1
	defer func() { poolSize = old }()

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

	// (1) First request blocks server-side past call_timeout.
	done := make(chan error, 1)
	go func() {
		_, err := cli.Evaluate(context.Background(), model.InterceptRequest{Body: []byte("first")})
		done <- err
	}()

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

	// (2) Second request must get ITS OWN (redact) verdict.
	v, err := cli.Evaluate(context.Background(), model.InterceptRequest{Body: []byte("second")})
	if err != nil {
		t.Fatalf("second Evaluate: %v", err)
	}
	if v.Action != model.ActionRedact {
		t.Fatalf("second Evaluate got %v (want Redact); stale-frame cross-talk?", v.Action)
	}
}

// TestSHMHandshakeStallTimesOut proves a listener that accepts and never
// replies does not hang newSHMClient forever.
func TestSHMHandshakeStallTimesOut(t *testing.T) {
	dir := shortTempDir(t)
	addr := testControlSocket(t, dir)
	network, sockPath, err := config.ParseAddress(addr)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := listenControl(network, sockPath)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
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
		ControlSocket: addr,
		DataPath:      filepath.Join(dir, "pf-data"),
		DataSize:      1 << 20,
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

// TestSHMPoolRecoversAfterS1Restart verifies that the pool refills after S1
// goes down and comes back.
func TestSHMPoolRecoversAfterS1Restart(t *testing.T) {
	cfg := shmTestConfig(t)
	old := poolSize
	poolSize = 2
	defer func() { poolSize = old }()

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

	if v, err := cli.Evaluate(context.Background(), model.InterceptRequest{Body: []byte("hello")}); err != nil || v.Action != model.ActionAllow {
		t.Fatalf("before restart: %+v err=%v", v, err)
	}

	if err := srv.Close(); err != nil {
		t.Fatalf("srv.Close: %v", err)
	}
	if _, err := cli.Evaluate(context.Background(), model.InterceptRequest{Body: []byte("hello")}); err == nil {
		t.Fatal("expected a failure while S1 is down (fail closed)")
	}

	srv2, err := serveSHM(cfg, fakeEval{})
	if err != nil {
		t.Fatalf("restart serveSHM: %v", err)
	}
	defer srv2.Close()

	deadline := time.Now().Add(10 * time.Second)
	for {
		v, err := cli.Evaluate(context.Background(), model.InterceptRequest{Body: []byte("hello")})
		if err == nil {
			if v.Action != model.ActionAllow {
				t.Fatalf("recovered with %v (want Allow)", v.Action)
			}
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("pool never recovered after S1 restart: %v", err)
		}
	}
}

// TestSHMFailsClosedWhenPoolCannotRefill: with no conn left and S1 still down,
// Evaluate must refuse promptly.
func TestSHMFailsClosedWhenPoolCannotRefill(t *testing.T) {
	cfg := shmTestConfig(t)
	old := poolSize
	poolSize = 1
	defer func() { poolSize = old }()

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

	if _, err := cli.Evaluate(context.Background(), model.InterceptRequest{Body: []byte("hi")}); err == nil {
		t.Fatal("expected the first post-shutdown Evaluate to fail")
	}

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
	cli, err := newSHMClient(cfg)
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
