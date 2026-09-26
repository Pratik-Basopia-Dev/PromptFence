package transport

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/promptfence/s0/config"
	"github.com/promptfence/s0/model"
)

// blockingEval stalls inside Evaluate until released (or its own ctx ends), so a
// test can hold a client call mid-flight and observe how it reacts to caller
// cancellation.
type blockingEval struct{ release chan struct{} }

func (b blockingEval) Evaluate(ctx context.Context, _ model.InterceptRequest) (model.Verdict, error) {
	select {
	case <-b.release:
	case <-ctx.Done():
	}
	return model.Verdict{Action: model.ActionAllow}, nil
}

// TestSHMClientHonorsContextCancellation proves the P2 fix: once a conn is
// checked out, a canceled caller context aborts the round trip promptly.
func TestSHMClientHonorsContextCancellation(t *testing.T) {
	cfg := shmTestConfig(t) // CallTimeoutMS == 2000
	be := blockingEval{release: make(chan struct{})}
	srv, err := serveSHM(cfg, be)
	if err != nil {
		t.Fatalf("serveSHM: %v", err)
	}
	defer srv.Close()

	cli, err := newSHMClient(cfg)
	if err != nil {
		t.Fatalf("newSHMClient: %v", err)
	}
	defer cli.Close()
	defer close(be.release)

	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(150 * time.Millisecond)
		cancel()
	}()

	start := time.Now()
	if _, err := cli.Evaluate(ctx, model.InterceptRequest{Body: []byte("hello")}); err == nil {
		t.Fatal("expected an error when the context is canceled mid-call")
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("Evaluate took %v: did not honor context cancellation (fell back to call timeout)", elapsed)
	}
}

// TestSHMServerCloseIsIdempotent proves Close() may be called more than once.
func TestSHMServerCloseIsIdempotent(t *testing.T) {
	cfg := shmTestConfig(t)
	srv, err := serveSHM(cfg, fakeEval{})
	if err != nil {
		t.Fatalf("serveSHM: %v", err)
	}
	if err := srv.Close(); err != nil {
		t.Fatalf("first close: %v", err)
	}
	if err := srv.Close(); err != nil {
		t.Fatalf("second close: %v", err)
	}
}

// TestSHMServerHandshakeDeadlineDropsSilentConn proves a peer that connects but
// never sends its hello is dropped once the handshake deadline elapses.
func TestSHMServerHandshakeDeadlineDropsSilentConn(t *testing.T) {
	old := handshakeTimeout
	handshakeTimeout = 150 * time.Millisecond
	defer func() { handshakeTimeout = old }()

	cfg := shmTestConfig(t)
	srv, err := serveSHM(cfg, fakeEval{})
	if err != nil {
		t.Fatalf("serveSHM: %v", err)
	}
	defer srv.Close()

	network, sockPath, err := config.ParseAddress(cfg.ControlSocket)
	if err != nil {
		t.Fatalf("parse address: %v", err)
	}
	conn, err := dialControl(network, sockPath, time.Second)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()

	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 1)
	if _, rerr := conn.Read(buf); rerr == nil {
		t.Fatal("expected server to drop the silent connection after the handshake deadline")
	}
}

// TestSHMServerConnectionCapRejectsFlood proves that once the connection cap is
// reached, further connections are closed immediately.
func TestSHMServerConnectionCapRejectsFlood(t *testing.T) {
	oldSlack := connSlack
	connSlack = 0
	defer func() { connSlack = oldSlack }()
	oldHS := handshakeTimeout
	handshakeTimeout = 5 * time.Second
	defer func() { handshakeTimeout = oldHS }()
	oldPS := poolSize
	poolSize = 4
	defer func() { poolSize = oldPS }()

	cfg := shmTestConfig(t) // maxConns == poolSize (4) + connSlack (0) = 4
	srv, err := serveSHM(cfg, fakeEval{})
	if err != nil {
		t.Fatalf("serveSHM: %v", err)
	}
	defer srv.Close()

	network, sockPath, err := config.ParseAddress(cfg.ControlSocket)
	if err != nil {
		t.Fatalf("parse address: %v", err)
	}

	held := make([]net.Conn, 0, poolSize)
	for i := 0; i < poolSize; i++ {
		c, err := dialControl(network, sockPath, time.Second)
		if err != nil {
			t.Fatalf("dial held %d: %v", i, err)
		}
		defer c.Close()
		held = append(held, c)
	}
	time.Sleep(300 * time.Millisecond)

	extra, err := dialControl(network, sockPath, time.Second)
	if err != nil {
		t.Fatalf("dial extra: %v", err)
	}
	defer extra.Close()
	_ = extra.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 1)
	if _, rerr := extra.Read(buf); rerr == nil {
		t.Fatal("expected the over-cap connection to be closed")
	}
}

// --- resource bounds and lifecycle ------------------------------------------

type hangingEval struct {
	entered chan struct{}
	ctxDone chan error
}

func (h *hangingEval) Evaluate(ctx context.Context, _ model.InterceptRequest) (model.Verdict, error) {
	select {
	case h.entered <- struct{}{}:
	default:
	}
	<-ctx.Done()
	select {
	case h.ctxDone <- ctx.Err():
	default:
	}
	return model.Verdict{}, ctx.Err()
}

// TestSHMServerBoundsEvaluationTime: an evaluator that never returns must not
// wedge the transport; the per-call deadline turns it into a failed request.
func TestSHMServerBoundsEvaluationTime(t *testing.T) {
	cfg := shmTestConfig(t)
	cfg.CallTimeoutMS = 150
	he := &hangingEval{entered: make(chan struct{}, 1), ctxDone: make(chan error, 1)}
	srv, err := serveSHM(cfg, he)
	if err != nil {
		t.Fatalf("serveSHM: %v", err)
	}
	defer srv.Close()

	cli, err := newSHMClient(cfg)
	if err != nil {
		t.Fatalf("newSHMClient: %v", err)
	}
	defer cli.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	v, err := cli.Evaluate(ctx, model.InterceptRequest{ID: "x", Body: []byte("{}")})
	// Either an error or a block verdict (from server's eval timeout) is acceptable.
	if err == nil && v.Action != model.ActionBlock {
		t.Fatal("expected an error or block verdict when the evaluator hangs")
	}

	select {
	case <-he.ctxDone:
	case <-time.After(5 * time.Second):
		t.Fatal("evaluation context was never canceled: a hung evaluator can park a conn forever")
	}
}

// TestSHMClientUntracksDiscardedConns: every failed round trip discards its conn
// and dials a replacement. Without untracking, the discarded conns accumulate.
func TestSHMClientUntracksDiscardedConns(t *testing.T) {
	cfg := shmTestConfig(t)
	old := poolSize
	poolSize = 1
	defer func() { poolSize = old }()

	cfg.CallTimeoutMS = 100
	he := &hangingEval{entered: make(chan struct{}, 1), ctxDone: make(chan error, 1)}
	srv, err := serveSHM(cfg, he)
	if err != nil {
		t.Fatalf("serveSHM: %v", err)
	}
	defer srv.Close()

	c, err := newSHMClient(cfg)
	if err != nil {
		t.Fatalf("newSHMClient: %v", err)
	}
	defer c.Close()
	sc := c.(*shmClient)

	sc.mu.Lock()
	initial := len(sc.all)
	sc.mu.Unlock()

	for i := 0; i < 5; i++ {
		ctx, cancel := context.WithTimeout(context.Background(), 80*time.Millisecond)
		_, _ = c.Evaluate(ctx, model.InterceptRequest{ID: "x", Body: []byte("{}")})
		cancel()
	}

	sc.mu.Lock()
	after := len(sc.all)
	sc.mu.Unlock()
	if after > initial {
		t.Errorf("tracked conns grew from %d to %d across discards: the tracking slice leaks", initial, after)
	}
}
