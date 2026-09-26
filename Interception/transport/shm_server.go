package transport

import (
	"context"
	"crypto/subtle"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/promptfence/s0/config"
	"github.com/promptfence/s0/model"
)

// handshakeTimeout bounds how long a freshly accepted connection may take to
// send its hello and receive its ack. Var (not const) so tests can shrink it.
var handshakeTimeout = 10 * time.Second

// connSlack is added on top of the pool size to bound the number of
// concurrently tracked connections. Var (not const) so tests can shrink it.
var connSlack = 8

type shmServer struct {
	ln          net.Listener
	eval        Evaluator
	token       string
	dataPath    string
	wg          sync.WaitGroup
	closing     chan struct{}
	evalCtx     context.Context
	evalCancel  context.CancelFunc
	evalTimeout time.Duration
	maxConns    int
	mu          sync.Mutex
	conns       map[net.Conn]struct{}
	closed      bool
	closeOnce   sync.Once
}

func serveSHM(cfg config.SharedMemoryConfig, e Evaluator) (Server, error) {
	network, sockPath, err := config.ParseAddress(cfg.ControlSocket)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(sockPath), 0o700); err != nil {
		return nil, fmt.Errorf("shm: control socket dir: %w", err)
	}
	if network == "unix" {
		_ = os.Remove(sockPath) // clear a stale socket
	}
	ln, err := listenControl(network, sockPath)
	if err != nil {
		return nil, fmt.Errorf("shm: listen: %w", err)
	}
	if network == "unix" {
		if err := os.Chmod(sockPath, 0o600); err != nil {
			ln.Close()
			return nil, fmt.Errorf("shm: chmod control socket: %w", err)
		}
	}
	evalCtx, evalCancel := context.WithCancel(context.Background())
	s := &shmServer{
		ln: ln, eval: e, dataPath: cfg.DataPath,
		token:       os.Getenv(cfg.AuthTokenEnv),
		closing:     make(chan struct{}),
		evalCtx:     evalCtx,
		evalCancel:  evalCancel,
		evalTimeout: cfg.CallTimeout(),
		maxConns:    poolSize + connSlack,
		conns:       make(map[net.Conn]struct{}),
	}
	s.wg.Add(1)
	go s.acceptLoop()
	return s, nil
}

// track registers conn as live. Returns false if the server is closing or the
// connection cap is reached.
func (s *shmServer) track(conn net.Conn) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return false
	}
	if len(s.conns) >= s.maxConns {
		return false
	}
	s.conns[conn] = struct{}{}
	return true
}

func (s *shmServer) untrack(conn net.Conn) {
	s.mu.Lock()
	delete(s.conns, conn)
	s.mu.Unlock()
}

func (s *shmServer) acceptLoop() {
	defer s.wg.Done()
	for {
		conn, err := s.ln.Accept()
		if err != nil {
			select {
			case <-s.closing:
				return
			default:
				return // listener closed
			}
		}
		if !s.track(conn) {
			conn.Close()
			continue
		}
		s.wg.Add(1)
		go s.handle(conn)
	}
}

func (s *shmServer) handle(conn net.Conn) {
	defer s.wg.Done()
	defer conn.Close()
	defer s.untrack(conn)

	_ = conn.SetDeadline(time.Now().Add(handshakeTimeout))

	version, token, err := readHello(conn)
	if err != nil {
		return
	}
	if version != ctlVersion {
		_ = writeAck(conn, ackVersionMismatch, 0, "")
		return
	}
	if s.token != "" && subtle.ConstantTimeCompare([]byte(token), []byte(s.token)) != 1 {
		_ = writeAck(conn, ackUnauthorized, 0, "")
		return
	}

	// The ack carries the data path (so the client can verify it matches its
	// config). Slot field is always 0 — there are no slots in the new design.
	if err := writeAck(conn, ackOK, 0, s.dataPath); err != nil {
		return
	}
	_ = conn.SetDeadline(time.Time{}) // clear for normal use

	for {
		requestID, err := readSubmit(conn)
		if err != nil {
			return
		}

		// Build a minimal InterceptRequest. The full body is in pf_data for S2;
		// the evaluator receives metadata only.
		ir := model.InterceptRequest{
			ID: fmt.Sprintf("pf-%d", requestID),
		}

		v, err := s.evaluate(ir)
		if err != nil {
			_ = writeControlVerdict(conn, string(model.ActionBlock), "evaluation failed")
			continue
		}

		if err := writeControlVerdict(conn, string(v.Action), v.Reason); err != nil {
			return
		}
	}
}

// evaluate runs one evaluation under a per-call deadline.
func (s *shmServer) evaluate(ir model.InterceptRequest) (model.Verdict, error) {
	ctx := s.evalCtx
	if s.evalTimeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, s.evalTimeout)
		defer cancel()
	}
	return s.eval.Evaluate(ctx, ir)
}

func (s *shmServer) Close() error {
	var err error
	s.closeOnce.Do(func() {
		close(s.closing)
		s.evalCancel()
		err = s.ln.Close()
		s.mu.Lock()
		s.closed = true
		for conn := range s.conns {
			conn.Close()
		}
		s.mu.Unlock()
		s.wg.Wait()
	})
	return err
}
