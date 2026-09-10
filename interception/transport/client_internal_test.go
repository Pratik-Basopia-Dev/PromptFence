package transport

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"path/filepath"
	"testing"
	"time"

	"github.com/promptfence/s0/engine"
	"github.com/promptfence/s0/model"
	"github.com/promptfence/s0/wire"
)

// rawServer accepts one connection and runs handler on it, for scripting exact
// wire responses that a real server would not produce.
func rawServer(t *testing.T, handler func(nc net.Conn, br *bufio.Reader, bw *bufio.Writer)) string {
	t.Helper()
	addr := filepath.Join(t.TempDir(), "raw.sock")
	ln, err := net.Listen("unix", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		nc, err := ln.Accept()
		if err != nil {
			return
		}
		defer nc.Close()
		handler(nc, bufio.NewReader(nc), bufio.NewWriter(nc))
	}()
	return addr
}

func readFrameOK(t *testing.T, br *bufio.Reader) (byte, []byte) {
	t.Helper()
	typ, p, err := wire.ReadFrame(br, tMax)
	if err != nil {
		t.Fatalf("raw read: %v", err)
	}
	return typ, p
}

func writeFrameOK(t *testing.T, bw *bufio.Writer, typ byte, payload []byte) {
	t.Helper()
	if err := wire.WriteFrame(bw, typ, payload, tMax); err != nil {
		t.Fatalf("raw write: %v", err)
	}
	if err := bw.Flush(); err != nil {
		t.Fatalf("raw flush: %v", err)
	}
}

func TestHandshakeVersionMismatch(t *testing.T) {
	addr := rawServer(t, func(_ net.Conn, br *bufio.Reader, bw *bufio.Writer) {
		readFrameOK(t, br) // hello
		writeFrameOK(t, bw, wire.MsgHelloAck, wire.EncodeHelloAck(wire.AckVersionMismatch))
	})
	c := newTestClient("unix", addr, nil, "")
	c.maxAttempts = 1
	defer c.Close()
	_, err := c.Evaluate(context.Background(), irWithText("hi"))
	if !errors.Is(err, wire.ErrBadVersion) {
		t.Fatalf("err = %v, want ErrBadVersion", err)
	}
}

func TestHandshakeUnexpectedType(t *testing.T) {
	addr := rawServer(t, func(_ net.Conn, br *bufio.Reader, bw *bufio.Writer) {
		readFrameOK(t, br)
		writeFrameOK(t, bw, wire.MsgResponse, wire.EncodeVerdict(model.Verdict{Action: model.ActionAllow}))
	})
	c := newTestClient("unix", addr, nil, "")
	c.maxAttempts = 1
	defer c.Close()
	if _, err := c.Evaluate(context.Background(), irWithText("hi")); err == nil {
		t.Fatal("expected error on non-ack handshake reply")
	}
}

func TestHandshakeUnknownAckStatus(t *testing.T) {
	addr := rawServer(t, func(_ net.Conn, br *bufio.Reader, bw *bufio.Writer) {
		readFrameOK(t, br)
		writeFrameOK(t, bw, wire.MsgHelloAck, wire.EncodeHelloAck(99))
	})
	c := newTestClient("unix", addr, nil, "")
	c.maxAttempts = 1
	defer c.Close()
	if _, err := c.Evaluate(context.Background(), irWithText("hi")); err == nil {
		t.Fatal("expected error on unknown ack status")
	}
}

func TestAttemptUnexpectedResponseType(t *testing.T) {
	addr := rawServer(t, func(_ net.Conn, br *bufio.Reader, bw *bufio.Writer) {
		readFrameOK(t, br) // hello
		writeFrameOK(t, bw, wire.MsgHelloAck, wire.EncodeHelloAck(wire.AckOK))
		readFrameOK(t, br)                                        // request
		writeFrameOK(t, bw, wire.MsgHello, wire.EncodeHello("x")) // wrong type as response
	})
	c := newTestClient("unix", addr, nil, "")
	c.maxAttempts = 1
	defer c.Close()
	if _, err := c.Evaluate(context.Background(), irWithText("hi")); err == nil {
		t.Fatal("expected error on unexpected response type")
	}
}

func TestClientRefusesOversizeRequest(t *testing.T) {
	addr := unixAddr(t)
	startServer(t, "unix", addr, engine.NewStub(), ServerOptions{MaxFrameBytes: tMax})
	c := newTestClient("unix", addr, nil, "")
	c.maxFrame = 8 // smaller than any real request
	c.maxAttempts = 1
	defer c.Close()
	if _, err := c.Evaluate(context.Background(), irWithText("hello")); err == nil {
		t.Fatal("client should refuse to emit a frame larger than its own limit")
	}
}

func TestEvaluateCancelledContext(t *testing.T) {
	c := newTestClient("unix", filepath.Join(t.TempDir(), "none.sock"), nil, "")
	defer c.Close()
	ctx, cancel := context.WithCancel(context.Background())
	cancel() // cancelled before the call
	if _, err := c.Evaluate(ctx, irWithText("hi")); !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
}

func TestResponseDecodeError(t *testing.T) {
	addr := rawServer(t, func(_ net.Conn, br *bufio.Reader, bw *bufio.Writer) {
		readFrameOK(t, br) // hello
		writeFrameOK(t, bw, wire.MsgHelloAck, wire.EncodeHelloAck(wire.AckOK))
		readFrameOK(t, br)                                        // request
		writeFrameOK(t, bw, wire.MsgResponse, []byte{0xff, 0xff}) // undecodable verdict
	})
	c := newTestClient("unix", addr, nil, "")
	c.maxAttempts = 2 // decode error must NOT be retried
	defer c.Close()
	if _, err := c.Evaluate(context.Background(), irWithText("hi")); err == nil {
		t.Fatal("expected decode error")
	}
}

type errEngine struct{}

func (errEngine) Evaluate(context.Context, model.InterceptRequest) (model.Verdict, error) {
	return model.Verdict{}, errors.New("boom")
}

func TestEngineErrorOverTransport(t *testing.T) {
	addr := unixAddr(t)
	startServer(t, "unix", addr, errEngine{}, ServerOptions{MaxFrameBytes: tMax})
	c := newTestClient("unix", addr, nil, "")
	c.maxAttempts = 1
	defer c.Close()
	_, err := c.Evaluate(context.Background(), irWithText("hi"))
	if err == nil {
		t.Fatal("expected error from engine failure")
	}
}

func TestServerRejectsBadVersion(t *testing.T) {
	addr := unixAddr(t)
	startServer(t, "unix", addr, allowVerdicter{}, ServerOptions{MaxFrameBytes: tMax})
	nc, err := net.Dial("unix", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer nc.Close()
	bw := bufio.NewWriter(nc)
	br := bufio.NewReader(nc)
	// Hello with a bogus version.
	hello := wire.EncodeHello("")
	hello[0] = 99 // overwrite the uvarint version byte
	writeFrameOK(t, bw, wire.MsgHello, hello)
	typ, p := readFrameOK(t, br)
	if typ != wire.MsgHelloAck {
		t.Fatalf("typ = %d", typ)
	}
	status, _ := wire.DecodeHelloAck(p)
	if status != wire.AckVersionMismatch {
		t.Fatalf("status = %d, want AckVersionMismatch", status)
	}
}

func TestServerRejectsNonRequestFrame(t *testing.T) {
	addr := unixAddr(t)
	startServer(t, "unix", addr, engine.NewStub(), ServerOptions{MaxFrameBytes: tMax})
	nc, err := net.Dial("unix", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer nc.Close()
	br, bw := bufio.NewReader(nc), bufio.NewWriter(nc)
	writeFrameOK(t, bw, wire.MsgHello, wire.EncodeHello(""))
	if typ, p := readFrameOK(t, br); typ != wire.MsgHelloAck || p[0] != wire.AckOK {
		t.Fatalf("handshake failed: typ=%d", typ)
	}
	// A response frame where a request is expected must be rejected.
	writeFrameOK(t, bw, wire.MsgResponse, wire.EncodeVerdict(model.Verdict{Action: model.ActionAllow}))
	if typ, _ := readFrameOK(t, br); typ != wire.MsgError {
		t.Fatalf("expected MsgError for non-request frame, got %d", typ)
	}
}

func TestServerClosesOnPostHandshakeGarbage(t *testing.T) {
	addr := unixAddr(t)
	startServer(t, "unix", addr, engine.NewStub(), ServerOptions{MaxFrameBytes: tMax})
	nc, err := net.Dial("unix", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer nc.Close()
	br, bw := bufio.NewReader(nc), bufio.NewWriter(nc)
	writeFrameOK(t, bw, wire.MsgHello, wire.EncodeHello(""))
	readFrameOK(t, br) // ack
	_, _ = nc.Write([]byte("XXXXXXXX not a valid frame"))
	_ = nc.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := br.ReadByte(); err == nil {
		t.Fatal("expected server to close connection on post-handshake garbage")
	}
}

func TestAttachmentSpanValidation(t *testing.T) {
	addr := unixAddr(t)
	startServer(t, "unix", addr, engine.NewStub(), ServerOptions{MaxFrameBytes: tMax})
	c := newTestClient("unix", addr, nil, "")
	defer c.Close()
	ir := model.InterceptRequest{
		ID:   "x",
		Body: []byte("short"),
		Attachments: []model.AttachmentRef{
			{Kind: model.AttachInlineBase64, Span: model.Span{Offset: 100, Len: 10}},
		},
	}
	if _, err := c.Evaluate(context.Background(), ir); err == nil {
		t.Fatal("expected rejection of OOB attachment span")
	}
}

// --- helper unit tests ---

func TestIsRetryable(t *testing.T) {
	cases := []struct {
		err  error
		want bool
	}{
		{nil, false},
		{wire.ErrUnauthorized, false},
		{wire.ErrBadVersion, false},
		{wire.ErrDecode, false},
		{wire.ErrBadMagic, false},
		{wire.ErrFrameTooLarge, false},
		{context.Canceled, false},
		{context.DeadlineExceeded, false},
		{errors.New("transient"), true},
		{io.ErrUnexpectedEOF, true},
	}
	for _, c := range cases {
		if got := isRetryable(c.err); got != c.want {
			t.Errorf("isRetryable(%v) = %v, want %v", c.err, got, c.want)
		}
	}
}

func TestSleepCtx(t *testing.T) {
	if err := sleepCtx(context.Background(), 0); err != nil {
		t.Errorf("zero duration: %v", err)
	}
	if err := sleepCtx(context.Background(), 5*time.Millisecond); err != nil {
		t.Errorf("normal sleep: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := sleepCtx(ctx, time.Hour); !errors.Is(err, context.Canceled) {
		t.Errorf("cancelled sleep: %v", err)
	}
}

func TestDeadlineHonorsContext(t *testing.T) {
	c := newTestClient("unix", "x", nil, "")
	c.callTimeout = time.Hour
	early := time.Now().Add(20 * time.Millisecond)
	ctx, cancel := context.WithDeadline(context.Background(), early)
	defer cancel()
	if got := c.deadline(ctx); !got.Equal(early) {
		t.Errorf("deadline = %v, want ctx deadline %v", got, early)
	}
	// Without a ctx deadline, uses callTimeout window.
	if got := c.deadline(context.Background()); got.Before(time.Now().Add(30 * time.Minute)) {
		t.Errorf("deadline without ctx too early: %v", got)
	}
}

func TestPoolPutGet(t *testing.T) {
	c := newTestClient("unix", "x", nil, "")
	c.pool = make(chan *conn, 1)

	a := pipeConn()
	b := pipeConn()
	c.put(a) // pooled
	c.put(b) // pool full -> closed

	got, err := c.get(context.Background())
	if err != nil || got != a {
		t.Fatalf("get = %v, %v (want a)", got, err)
	}

	// After close: get errors, put closes.
	c.put(a)
	_ = c.Close()
	if _, err := c.get(context.Background()); err == nil {
		t.Error("get after close should error")
	}
	c.put(pipeConn()) // must not panic; closes the conn
}

func TestWatchCtxNoopWithoutDeadline(t *testing.T) {
	nc := pipeConn().nc
	defer nc.Close()
	stop := watchCtx(context.Background(), nc) // Background().Done() == nil
	stop()                                     // must be safe
}

func pipeConn() *conn {
	p, _ := net.Pipe()
	return &conn{nc: p, br: bufio.NewReader(p), bw: bufio.NewWriter(p)}
}
