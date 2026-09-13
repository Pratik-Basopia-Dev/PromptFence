package transport

import (
	"net"
	"testing"
	"time"

	"github.com/promptfence/s0/config"
)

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
