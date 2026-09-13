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

// TestSHMClientHonorsContextCancellation proves the P2 fix: once a slot is
// checked out, a canceled caller context aborts the round trip promptly instead
// of blocking until the (much longer) call timeout.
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
	defer close(be.release) // let the parked server evaluation return

	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(150 * time.Millisecond)
		cancel()
	}()

	start := time.Now()
	if _, err := cli.Evaluate(ctx, model.InterceptRequest{Body: []byte("hello")}); err == nil {
		t.Fatal("expected an error when the context is canceled mid-call")
	}
	// Cancellation fires at ~150ms and aborts the round trip; discard() then
	// synchronously redials (bounded by the 1s dial timeout, which fails here
	// because every slot is held by a pooled conn), so a ctx-honoring call
	// returns in ~1.15s. Had ctx been ignored, readSignal would instead block
	// until the 2s call timeout before that same redial tail (~3s total). A 2s
	// bound cleanly separates the two.
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("Evaluate took %v: did not honor context cancellation (fell back to call timeout)", elapsed)
	}
}

// TestSHMServerCloseIsIdempotent proves the B4 fix: Close() may be called more
// than once (e.g. a deferred Close plus an explicit shutdown path) without
// panicking on a double close of the closing channel or a double munmap/remove.
func TestSHMServerCloseIsIdempotent(t *testing.T) {
	cfg := shmTestConfig(t)
	srv, err := serveSHM(cfg, fakeEval{})
	if err != nil {
		t.Fatalf("serveSHM: %v", err)
	}
	if err := srv.Close(); err != nil {
		t.Fatalf("first close: %v", err)
	}
	// Second Close must be a no-op — never a panic.
	if err := srv.Close(); err != nil {
		t.Fatalf("second close: %v", err)
	}
}

// TestSHMServerHandshakeDeadlineDropsSilentConn proves the B4 fix: a peer that
// connects but never sends its hello is dropped once the handshake deadline
// elapses, instead of parking a goroutine/fd forever.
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
	conn, err := net.Dial(network, sockPath)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()

	// Send nothing. The server must close us after the handshake deadline, so a
	// blocking read returns an error (EOF) rather than hanging.
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 1)
	if _, rerr := conn.Read(buf); rerr == nil {
		t.Fatal("expected server to drop the silent connection after the handshake deadline")
	}
}

// TestSHMServerConnectionCapRejectsFlood proves the B4 fix: once the connection
// cap (Slots + connSlack) is reached, further connections are closed
// immediately rather than accumulating goroutines/fds.
func TestSHMServerConnectionCapRejectsFlood(t *testing.T) {
	oldSlack := connSlack
	connSlack = 0 // cap == Slots, so the cap is easy to fill deterministically
	defer func() { connSlack = oldSlack }()
	// Keep the held connections alive through the test window: they connect but
	// never handshake, so a short handshake deadline would reap them early.
	oldHS := handshakeTimeout
	handshakeTimeout = 5 * time.Second
	defer func() { handshakeTimeout = oldHS }()

	cfg := shmTestConfig(t) // Slots == 4 => maxConns == 4
	srv, err := serveSHM(cfg, fakeEval{})
	if err != nil {
		t.Fatalf("serveSHM: %v", err)
	}
	defer srv.Close()

	network, sockPath, err := config.ParseAddress(cfg.ControlSocket)
	if err != nil {
		t.Fatalf("parse address: %v", err)
	}

	// Hold maxConns connections open (connected, not yet handshaked) to fill the
	// cap.
	held := make([]net.Conn, 0, cfg.Slots)
	for i := 0; i < cfg.Slots; i++ {
		c, err := net.Dial(network, sockPath)
		if err != nil {
			t.Fatalf("dial held %d: %v", i, err)
		}
		defer c.Close()
		held = append(held, c)
	}
	// Let the accept loop track all held connections.
	time.Sleep(300 * time.Millisecond)

	// The next connection exceeds the cap: track() returns false and the server
	// closes it promptly.
	extra, err := net.Dial(network, sockPath)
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

// hangingEval blocks until its context is canceled (or forever if it is not).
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

// TestSHMServerBoundsEvaluationTime: a connection owns its arena slot for its
// whole lifetime, so an evaluator that never returns parks that slot forever and
// enough hangs wedge the transport for every capture surface. The per-call
// deadline must turn that into a failed request instead.
func TestSHMServerBoundsEvaluationTime(t *testing.T) {
	cfg := shmTestConfig(t)
	cfg.CallTimeoutMS = 150 // server-side evaluation deadline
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

	// Give the client a generous deadline so the SERVER's deadline is what fires.
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if _, err := cli.Evaluate(ctx, model.InterceptRequest{ID: "x", Body: []byte("{}")}); err == nil {
		t.Fatal("expected an error when the evaluator hangs")
	}

	select {
	case <-he.ctxDone:
		// The server canceled the evaluation: the slot is reclaimable.
	case <-time.After(5 * time.Second):
		t.Fatal("evaluation context was never canceled: a hung evaluator can park a slot forever")
	}
}

// TestSHMClientUntracksDiscardedConns: every failed round trip discards its conn
// and dials a replacement. Without untracking, the discarded conns accumulate in
// the tracking slice for the process lifetime — an unbounded leak on a process
// meant to run for weeks against a flaky S1.
func TestSHMClientUntracksDiscardedConns(t *testing.T) {
	cfg := shmTestConfig(t)
	cfg.Slots = 1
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

	// Force several dirty round trips: each times out client-side, discards its
	// conn and dials a replacement.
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
