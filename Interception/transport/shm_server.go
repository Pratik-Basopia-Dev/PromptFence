package transport

import (
	"context"
	"crypto/subtle"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"time"

	"github.com/promptfence/s0/config"
	"github.com/promptfence/s0/internal/logger"
	"github.com/promptfence/s0/model"
	"github.com/promptfence/s0/pfstatus"
	"go.uber.org/zap"
)

// handshakeTimeout bounds how long a freshly accepted connection may take to
// send its hello and receive its ack. Var (not const) so tests can shrink it.
var handshakeTimeout = 10 * time.Second

// connSlack is added on top of the client's pool size to bound the number of
// concurrently tracked connections. The slack absorbs reconnects: a client that
// discarded a dirty connection redials while the old one is still being reaped,
// so the cap has to sit above the steady-state count or a legitimate redial
// would be refused. Var (not const) so tests can shrink it.
var connSlack = 8

type shmServer struct {
	ln          net.Listener
	eval        Evaluator
	token       string
	dataPath    string
	hub         *statusHub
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
	// OutputPath set => S2 is part of this deployment, so S1 waits for the
	// extraction and evaluates its text. Empty => transport-only; say so
	// loudly, because evaluating without extraction inspects nothing.
	var hub *statusHub
	if cfg.OutputPath != "" {
		hub = newStatusHub(cfg.StatusPath, cfg.OutputPath)
	} else {
		logger.Warn("shm: transport.shared_memory.output_path is unset; " +
			"S1 will NOT wait for S2 and will evaluate an empty body")
	}

	// One handler goroutine per accepted connection, each serving its connection's
	// requests in order. So the cap has to track the client's pool size: set it
	// lower and S1 would refuse connections S0 legitimately opened, silently
	// capping parallelism below what the config asked for.
	maxConns := cfg.MaxConcurrency
	if maxConns <= 0 {
		maxConns = poolSize
	}
	maxConns += connSlack

	evalCtx, evalCancel := context.WithCancel(context.Background())
	s := &shmServer{
		ln: ln, eval: e, dataPath: cfg.DataPath,
		hub:         hub,
		token:       os.Getenv(cfg.AuthTokenEnv),
		closing:     make(chan struct{}),
		evalCtx:     evalCtx,
		evalCancel:  evalCancel,
		evalTimeout: cfg.CallTimeout(),
		maxConns:    maxConns,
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
		requestIDs, err := readSubmit(conn)
		if err != nil {
			return
		}

		// S0 wrote one pf_data entry per payload and S2's workers are extracting
		// them in parallel. One verdict covers the whole intercept, so every
		// entry must be extracted and folded in before evaluating — a request is
		// not decided on a subset of its files.
		ir := model.InterceptRequest{
			ID: interceptID(requestIDs[0]),
		}
		if err := s.attachExtracted(&ir, requestIDs); err != nil {
			_ = writeControlVerdict(conn, string(model.ActionBlock), "extraction unavailable")
			continue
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

// interceptID names an intercept after the first pf_data entry of its batch.
// Concatenation rather than fmt.Sprintf: this runs on every request, and Sprintf
// costs reflection plus a second allocation to box the uint64 in an interface.
func interceptID(requestID uint64) string {
	return "pf-" + strconv.FormatUint(requestID, 10)
}

// extractResult is what one pf_data entry produced: the text S2 extracted for
// it, or the reason we could not establish what S2 produced.
type extractResult struct {
	body []byte
	err  error
}

// foldExtracted appends each non-empty extracted body to ir.Body as its own
// prompt span and returns the total bytes folded in.
//
// ir.Body is grown once, to its exact final length. The lengths are all known
// before the first span is recorded, and letting append double instead would
// memmove up to twice the final size on top of the copy readOutput already paid.
//
// Each body is released as soon as it has been copied, which is the whole point
// of doing this in one place: while results and ir.Body both hold the text,
// every extracted byte is live twice, and extraction output arrives after
// admission so neither max_body_bytes nor the inflight limiter bounds it.
func foldExtracted(ir *model.InterceptRequest, results []extractResult) int {
	total := 0
	for _, r := range results {
		total += len(r.body)
	}
	if total > cap(ir.Body)-len(ir.Body) {
		grown := make([]byte, len(ir.Body), len(ir.Body)+total)
		copy(grown, ir.Body)
		ir.Body = grown
	}
	for i := range results {
		if len(results[i].body) == 0 {
			continue
		}
		ir.PromptSpans = append(ir.PromptSpans, model.Span{
			Offset: len(ir.Body),
			Len:    len(results[i].body),
		})
		ir.Body = append(ir.Body, results[i].body...)
		results[i].body = nil
	}
	return total
}

// attachExtracted waits for every entry in the batch and folds each extracted
// text into ir as its own prompt span.
//
// All of them, not the first: one verdict covers the whole intercept, so
// deciding before every file is in would be deciding on a subset. The waits run
// concurrently because S2's workers extract in parallel — serialising them here
// would make one slow file delay inspection of the rest for no reason.
//
// A non-nil error means we could not establish what S2 produced for some entry
// (timeout, ring gone, output unreadable), and the caller fails closed. A
// completion whose status is not `passed` is not an error: S2 successfully told
// us it could not extract that payload, and contributing no text for it is the
// honest input.
//
// Spans are appended rather than replacing Body, so text S0 already parsed out
// of the request survives alongside the extracted file text. This is safe only
// because the shm control socket carries action and reason alone — no redaction
// offsets — so a span over appended bytes can never drive a body rewrite.
func (s *shmServer) attachExtracted(ir *model.InterceptRequest, requestIDs []uint64) error {
	if s.hub == nil {
		return nil // transport-only mode; warned about at startup
	}

	ctx := s.evalCtx
	if s.evalTimeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, s.evalTimeout)
		defer cancel()
	}

	results := make([]extractResult, len(requestIDs))
	var wg sync.WaitGroup
	for i, id := range requestIDs {
		wg.Add(1)
		go func(i int, id uint64) {
			defer wg.Done()
			results[i].body, results[i].err = s.extractOne(ctx, id)
		}(i, id)
	}
	wg.Wait()

	// Fail closed on the first unresolved entry, in batch order so the reported
	// failure is deterministic rather than whichever goroutine lost the race.
	for i, r := range results {
		if r.err != nil {
			logger.Debug("shm: extraction unresolved",
				zap.Uint64("request_id", requestIDs[i]),
				zap.Int("batch_index", i),
				zap.Int("batch_size", len(requestIDs)),
				zap.Error(r.err),
			)
			return r.err
		}
	}

	total := foldExtracted(ir, results)

	// Metadata only — counts, never extracted content.
	logger.Debug("shm: evaluating s2 extracted text",
		zap.Int("payloads", len(requestIDs)),
		zap.Int("extracted_bytes", total),
		zap.Int("prompt_spans", len(ir.PromptSpans)),
	)
	return nil
}

// extractOne waits for one pf_data entry and returns its extracted text. An
// empty result with a nil error means S2 reported the payload but produced no
// text (unsupported format, extraction failure) — that is an answer, not a
// failure to get one.
func (s *shmServer) extractOne(ctx context.Context, requestID uint64) ([]byte, error) {
	c, err := s.hub.wait(ctx, requestID)
	if err != nil {
		return nil, err
	}
	if c.Status != pfstatus.StatusPassed {
		logger.Debug("shm: s2 could not extract payload",
			zap.Uint64("request_id", requestID),
			zap.Uint32("te_status", c.Status),
			zap.Int32("error_code", c.ErrorCode),
		)
		return nil, nil
	}

	body, err := s.hub.readOutput(c)
	if err != nil {
		return nil, err
	}
	if c.StopTE() {
		logger.Warn("shm: s2 truncated extracted content",
			zap.Uint64("request_id", requestID),
			zap.Uint64("s2_reported_bytes", c.OutputSize),
			zap.Int("read_bytes", len(body)),
		)
	}
	return body, nil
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
		// After the handlers are joined, nothing is waiting on the hub.
		if s.hub != nil {
			_ = s.hub.Close()
		}
	})
	return err
}
