package transport

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"sync/atomic"
	"time"

	"github.com/promptfence/s0/model"
	"github.com/promptfence/s0/wire"
)

// Client is a Verdicter backed by a separate-process S1 reached over the wire
// protocol. It is safe for concurrent use: each in-flight request borrows a
// connection from a bounded pool and returns it only if it stayed healthy.
type Client struct {
	network string
	address string
	tlsConf *tls.Config // nil => plaintext (local mode)
	token   string

	dialTimeout  time.Duration
	callTimeout  time.Duration
	keepalive    time.Duration
	maxFrame     int64
	maxAttempts  int
	retryBackoff time.Duration

	pool   chan *conn
	closed atomic.Bool
}

// conn is one pooled connection with buffered read/write sides.
type conn struct {
	nc net.Conn
	br *bufio.Reader
	bw *bufio.Writer
}

func (c *conn) close() { _ = c.nc.Close() }

// Evaluate sends the request and returns S1's verdict. On any failure it returns
// an error; the gateway turns that into a fail-closed refusal. The call is
// retried (up to maxAttempts) only for transient, non-deterministic errors.
func (c *Client) Evaluate(ctx context.Context, ir model.InterceptRequest) (model.Verdict, error) {
	if c.closed.Load() {
		return model.Verdict{}, errors.New("transport: client is closed")
	}
	payload := wire.EncodeRequest(ir)

	var lastErr error
	for attempt := 0; attempt < c.maxAttempts; attempt++ {
		if err := ctx.Err(); err != nil {
			return model.Verdict{}, err
		}
		if attempt > 0 {
			if err := sleepCtx(ctx, c.retryBackoff); err != nil {
				return model.Verdict{}, err
			}
		}
		v, retryable, err := c.attempt(ctx, payload)
		if err == nil {
			return v, nil
		}
		lastErr = err
		if !retryable {
			break
		}
	}
	return model.Verdict{}, fmt.Errorf("transport: evaluate failed: %w", lastErr)
}

// attempt performs one request/response round-trip on a borrowed connection.
func (c *Client) attempt(ctx context.Context, payload []byte) (v model.Verdict, retryable bool, err error) {
	cn, err := c.get(ctx)
	if err != nil {
		return model.Verdict{}, isRetryable(err), err
	}
	// Any error past this point invalidates the connection; only the explicit
	// success path returns it to the pool.
	stop := watchCtx(ctx, cn.nc)
	defer stop()

	if err := cn.nc.SetDeadline(c.deadline(ctx)); err != nil {
		cn.close()
		return model.Verdict{}, true, err
	}

	if err := writeFrame(cn, wire.MsgRequest, payload, c.maxFrame); err != nil {
		cn.close()
		return model.Verdict{}, isRetryable(err), err
	}

	typ, resp, err := wire.ReadFrame(cn.br, c.maxFrame)
	if err != nil {
		cn.close()
		return model.Verdict{}, isRetryable(ctxErr(ctx, err)), ctxErr(ctx, err)
	}

	switch typ {
	case wire.MsgResponse:
		verdict, derr := wire.DecodeVerdict(resp)
		if derr != nil {
			cn.close()
			return model.Verdict{}, false, derr // corrupt payload: retrying won't help
		}
		c.put(cn) // healthy: reuse
		return verdict, false, nil
	case wire.MsgError:
		msg, _ := wire.DecodeError(resp)
		cn.close()
		// Server-side rejection is deterministic for this input: do not retry.
		return model.Verdict{}, false, fmt.Errorf("transport: S1 rejected request: %s", msg)
	default:
		cn.close()
		return model.Verdict{}, false, fmt.Errorf("transport: unexpected message type %d", typ)
	}
}

// get borrows a pooled connection or dials a fresh, handshaked one.
func (c *Client) get(ctx context.Context) (*conn, error) {
	if c.closed.Load() {
		return nil, errors.New("transport: client is closed")
	}
	select {
	case cn := <-c.pool:
		return cn, nil
	default:
		return c.dial(ctx)
	}
}

// put returns a healthy connection to the pool, or closes it if the pool is full
// or the client is closing.
func (c *Client) put(cn *conn) {
	if c.closed.Load() {
		cn.close()
		return
	}
	select {
	case c.pool <- cn:
	default:
		cn.close()
	}
}

// dial establishes a new connection, wraps it in TLS if configured, and performs
// the auth handshake.
func (c *Client) dial(ctx context.Context) (*conn, error) {
	d := net.Dialer{Timeout: c.dialTimeout, KeepAlive: c.keepalive}
	nc, err := d.DialContext(ctx, c.network, c.address)
	if err != nil {
		return nil, err
	}
	if c.tlsConf != nil {
		tnc := tls.Client(nc, c.tlsConf)
		_ = tnc.SetDeadline(time.Now().Add(c.dialTimeout))
		if err := tnc.HandshakeContext(ctx); err != nil {
			_ = nc.Close()
			return nil, fmt.Errorf("tls handshake: %w", err)
		}
		_ = tnc.SetDeadline(time.Time{})
		nc = tnc
	}
	cn := &conn{nc: nc, br: bufio.NewReader(nc), bw: bufio.NewWriter(nc)}
	if err := c.handshake(ctx, cn); err != nil {
		cn.close()
		return nil, err
	}
	return cn, nil
}

// handshake sends Hello and checks the ack. Auth/version failures are terminal.
func (c *Client) handshake(ctx context.Context, cn *conn) error {
	stop := watchCtx(ctx, cn.nc)
	defer stop()
	_ = cn.nc.SetDeadline(time.Now().Add(c.dialTimeout))
	defer func() { _ = cn.nc.SetDeadline(time.Time{}) }()

	if err := writeFrame(cn, wire.MsgHello, wire.EncodeHello(c.token), c.maxFrame); err != nil {
		return err
	}
	typ, resp, err := wire.ReadFrame(cn.br, c.maxFrame)
	if err != nil {
		return ctxErr(ctx, err)
	}
	if typ != wire.MsgHelloAck {
		return fmt.Errorf("transport: expected hello-ack, got type %d", typ)
	}
	status, err := wire.DecodeHelloAck(resp)
	if err != nil {
		return err
	}
	switch status {
	case wire.AckOK:
		return nil
	case wire.AckUnauthorized:
		return wire.ErrUnauthorized
	case wire.AckVersionMismatch:
		return wire.ErrBadVersion
	default:
		return fmt.Errorf("transport: unknown hello-ack status %d", status)
	}
}

// Close marks the client closed and releases all pooled connections. Safe to
// call more than once and concurrently with in-flight calls.
func (c *Client) Close() error {
	if c.closed.Swap(true) {
		return nil
	}
	for {
		select {
		case cn := <-c.pool:
			cn.close()
		default:
			return nil
		}
	}
}

// deadline returns the earlier of the per-call timeout and the context deadline.
func (c *Client) deadline(ctx context.Context) time.Time {
	d := time.Now().Add(c.callTimeout)
	if dl, ok := ctx.Deadline(); ok && dl.Before(d) {
		return dl
	}
	return d
}

func writeFrame(cn *conn, typ byte, payload []byte, maxFrame int64) error {
	if err := wire.WriteFrame(cn.bw, typ, payload, maxFrame); err != nil {
		return err
	}
	return cn.bw.Flush()
}

// watchCtx unblocks a blocked network read/write when ctx is cancelled by
// pushing the connection's deadline into the past. The returned stop func must
// be called when the operation completes (to end the watcher goroutine).
func watchCtx(ctx context.Context, nc net.Conn) (stop func()) {
	if ctx.Done() == nil {
		return func() {}
	}
	done := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			_ = nc.SetDeadline(time.Now())
		case <-done:
		}
	}()
	return func() { close(done) }
}

// sleepCtx sleeps for d or until ctx is done, whichever comes first.
func sleepCtx(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// ctxErr prefers a context error over the raw I/O error when the context is done,
// so cancellation/timeout surface as context.Canceled/DeadlineExceeded.
func ctxErr(ctx context.Context, err error) error {
	if cerr := ctx.Err(); cerr != nil {
		return cerr
	}
	return err
}

// isRetryable reports whether an error is worth another attempt. Deterministic
// protocol/auth/context errors are not; transient network errors are.
func isRetryable(err error) bool {
	switch {
	case err == nil:
		return false
	case errors.Is(err, wire.ErrUnauthorized),
		errors.Is(err, wire.ErrBadVersion),
		errors.Is(err, wire.ErrDecode),
		errors.Is(err, wire.ErrBadMagic),
		errors.Is(err, wire.ErrFrameTooLarge),
		errors.Is(err, context.Canceled),
		errors.Is(err, context.DeadlineExceeded):
		return false
	default:
		return true // dial failures, resets, unexpected EOF, timeouts
	}
}
