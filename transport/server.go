package transport

import (
	"bufio"
	"context"
	"crypto/subtle"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"sync"
	"time"

	"github.com/promptfence/s0/model"
	"github.com/promptfence/s0/wire"
)

// ServerOptions configures a transport Server. Zero values get safe defaults.
type ServerOptions struct {
	Token            string        // required token; empty means no auth
	MaxFrameBytes    int64         // hard receive bound
	IdleTimeout      time.Duration // per-connection read idle timeout
	HandshakeTimeout time.Duration // bound on the initial Hello
	CallTimeout      time.Duration // bound on one Evaluate
	WriteTimeout     time.Duration // bound on writing a response
	MaxConns         int           // max concurrent connections
	TLSConfig        *tls.Config   // nil => plaintext
	Logger           *slog.Logger  // structured logs; never receives request content
}

func (o *ServerOptions) applyDefaults() {
	if o.MaxFrameBytes <= 0 {
		o.MaxFrameBytes = 16 << 20
	}
	if o.IdleTimeout <= 0 {
		o.IdleTimeout = 120 * time.Second
	}
	if o.HandshakeTimeout <= 0 {
		o.HandshakeTimeout = 5 * time.Second
	}
	if o.CallTimeout <= 0 {
		o.CallTimeout = 30 * time.Second
	}
	if o.WriteTimeout <= 0 {
		o.WriteTimeout = 15 * time.Second
	}
	if o.MaxConns <= 0 {
		o.MaxConns = 256
	}
	if o.Logger == nil {
		o.Logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
}

// Server hosts a Verdicter (the S1 engine) behind the wire protocol.
type Server struct {
	ln   net.Listener
	v    Verdicter
	opts ServerOptions

	sem     chan struct{}
	done    chan struct{}
	closing chan struct{}
	wg      sync.WaitGroup
	once    sync.Once
}

// Listen builds a Server bound to network/address. For a unix socket it removes
// a stale socket file first and restricts permissions to the owner.
func Listen(network, address string, v Verdicter, opts ServerOptions) (*Server, error) {
	if v == nil {
		return nil, errors.New("transport: nil verdicter")
	}
	opts.applyDefaults()

	if network == "unix" {
		// Best-effort removal of a stale socket; failure surfaces on Listen.
		_ = os.Remove(address)
	}

	var ln net.Listener
	var err error
	if opts.TLSConfig != nil {
		ln, err = tls.Listen(network, address, opts.TLSConfig)
	} else {
		ln, err = net.Listen(network, address)
	}
	if err != nil {
		return nil, fmt.Errorf("transport: listen %s %s: %w", network, address, err)
	}
	if network == "unix" {
		// Owner-only: the local trust boundary for the UDS transport.
		_ = os.Chmod(address, 0o600)
	}

	return &Server{
		ln:      ln,
		v:       v,
		opts:    opts,
		sem:     make(chan struct{}, opts.MaxConns),
		done:    make(chan struct{}),
		closing: make(chan struct{}),
	}, nil
}

// Addr returns the address the server is listening on.
func (s *Server) Addr() net.Addr { return s.ln.Addr() }

// Serve accepts and handles connections until Close is called.
func (s *Server) Serve() error {
	for {
		nc, err := s.ln.Accept()
		if err != nil {
			select {
			case <-s.closing:
				return nil // deliberate shutdown
			default:
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				continue
			}
			return err
		}
		// Bound concurrency; drop the connection if we are at capacity or closing.
		select {
		case s.sem <- struct{}{}:
		case <-s.closing:
			_ = nc.Close()
			return nil
		}
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			defer func() { <-s.sem }()
			s.handleConn(nc)
		}()
	}
}

// Close stops accepting, unblocks handlers, and waits for them to finish.
func (s *Server) Close() error {
	s.once.Do(func() { close(s.closing) })
	err := s.ln.Close()
	close(s.done) // signal handlers to stop after their current request
	s.wg.Wait()
	return err
}

// handleConn runs the handshake then serves request frames until the peer goes
// away, an error occurs, or the server shuts down. A panic in one connection is
// contained here and never brings down the process.
func (s *Server) handleConn(nc net.Conn) {
	defer func() {
		if r := recover(); r != nil {
			s.opts.Logger.Error("transport: recovered panic in connection handler", "panic", r)
		}
		_ = nc.Close()
	}()

	br := bufio.NewReader(nc)
	bw := bufio.NewWriter(nc)

	if !s.handshake(nc, br, bw) {
		return
	}

	for {
		select {
		case <-s.done:
			return
		default:
		}

		_ = nc.SetReadDeadline(time.Now().Add(s.opts.IdleTimeout))
		typ, payload, err := wire.ReadFrame(br, s.opts.MaxFrameBytes)
		if err != nil {
			if !errors.Is(err, io.EOF) && !errors.Is(err, net.ErrClosed) {
				s.opts.Logger.Debug("transport: read frame", "err", err)
			}
			return
		}
		if typ != wire.MsgRequest {
			s.writeError(nc, bw, "expected request frame")
			return
		}
		ir, err := wire.DecodeRequest(payload)
		if err != nil {
			// Do not echo decode details back: keep errors content-free.
			s.writeError(nc, bw, "malformed request")
			return
		}
		if err := validateRequest(ir); err != nil {
			s.writeError(nc, bw, "invalid request")
			return
		}

		ctx, cancel := context.WithTimeout(context.Background(), s.opts.CallTimeout)
		v, evalErr := s.v.Evaluate(ctx, ir)
		cancel()

		_ = nc.SetWriteDeadline(time.Now().Add(s.opts.WriteTimeout))
		if evalErr != nil {
			s.opts.Logger.Warn("transport: engine error", "request_id", ir.ID)
			if !s.write(nc, bw, wire.MsgError, wire.EncodeError("engine error")) {
				return
			}
			continue
		}
		if !s.write(nc, bw, wire.MsgResponse, wire.EncodeVerdict(v)) {
			return
		}
	}
}

// handshake validates the client's Hello and replies with an ack. It returns
// true only when the client is authorized and speaks a compatible version.
func (s *Server) handshake(nc net.Conn, br *bufio.Reader, bw *bufio.Writer) bool {
	_ = nc.SetReadDeadline(time.Now().Add(s.opts.HandshakeTimeout))
	typ, payload, err := wire.ReadFrame(br, s.opts.MaxFrameBytes)
	if err != nil || typ != wire.MsgHello {
		return false
	}
	ver, token, err := wire.DecodeHello(payload)
	if err != nil {
		return false
	}
	if ver != wire.ProtocolVersion {
		_ = nc.SetWriteDeadline(time.Now().Add(s.opts.WriteTimeout))
		_ = s.write(nc, bw, wire.MsgHelloAck, wire.EncodeHelloAck(wire.AckVersionMismatch))
		return false
	}
	if !s.authorized(token) {
		_ = nc.SetWriteDeadline(time.Now().Add(s.opts.WriteTimeout))
		_ = s.write(nc, bw, wire.MsgHelloAck, wire.EncodeHelloAck(wire.AckUnauthorized))
		return false
	}
	_ = nc.SetWriteDeadline(time.Now().Add(s.opts.WriteTimeout))
	return s.write(nc, bw, wire.MsgHelloAck, wire.EncodeHelloAck(wire.AckOK))
}

// authorized compares the presented token to the configured one in constant
// time. An empty configured token disables auth (local trusted socket).
func (s *Server) authorized(token string) bool {
	if s.opts.Token == "" {
		return true
	}
	return subtle.ConstantTimeCompare([]byte(token), []byte(s.opts.Token)) == 1
}

func (s *Server) writeError(nc net.Conn, bw *bufio.Writer, msg string) {
	_ = nc.SetWriteDeadline(time.Now().Add(s.opts.WriteTimeout))
	_ = s.write(nc, bw, wire.MsgError, wire.EncodeError(msg))
}

func (s *Server) write(nc net.Conn, bw *bufio.Writer, typ byte, payload []byte) bool {
	if err := wire.WriteFrame(bw, typ, payload, s.opts.MaxFrameBytes); err != nil {
		return false
	}
	return bw.Flush() == nil
}

// validateRequest bounds-checks spans against the body so the engine can slice
// ir.Body[span] without risk of an out-of-range panic from a hostile peer.
func validateRequest(ir model.InterceptRequest) error {
	blen := len(ir.Body)
	for _, sp := range ir.PromptSpans {
		if !spanInBounds(sp, blen) {
			return fmt.Errorf("prompt span %+v out of bounds (body %d)", sp, blen)
		}
	}
	for _, a := range ir.Attachments {
		if a.Kind == model.AttachInlineBase64 || a.Kind == model.AttachUnknown {
			if !spanInBounds(a.Span, blen) {
				return fmt.Errorf("attachment span %+v out of bounds (body %d)", a.Span, blen)
			}
		}
	}
	return nil
}

func spanInBounds(s model.Span, blen int) bool {
	return s.Offset >= 0 && s.Len >= 0 && s.Offset+s.Len <= blen && s.Offset <= s.Offset+s.Len
}
