package transport

import (
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	"github.com/promptfence/s0/config"
	"github.com/promptfence/s0/internal/logger"
	"github.com/promptfence/s0/model"
	"github.com/promptfence/s0/pfdata"
	"go.uber.org/zap"
)

// poolSize is the fallback number of pooled UDS connections, used when the
// config does not set transport.shared_memory.max_concurrency. Var (not const)
// so tests can shrink it to force single-conn scenarios (dirty-conn regression,
// etc.).
var poolSize = 8

type shmClient struct {
	ring   *pfdata.Ring
	ringMu sync.Mutex // serializes ring.Submit + guards against Close
	nextID atomic.Uint64
	pool   chan net.Conn

	// poolSize is this client's concurrency ceiling: the number of control
	// connections, hence the number of captures evaluated in parallel. Held per
	// client rather than read from the package var, so a config value and the
	// tests' var cannot disagree about how large the pool actually is.
	poolSize int

	callTimeout time.Duration
	dialTimeout time.Duration
	network     string
	sockPath    string
	dataPath    string
	token       string
	closeOnce   sync.Once

	// refillMu serializes capacity restoration so two concurrent refills cannot
	// both pass the "tracked < c.poolSize" check and push more conns than the pool
	// can hold.
	refillMu sync.Mutex
	// closing is set at the very start of Close so a refill in flight bails out.
	closing atomic.Bool

	mu             sync.Mutex // guards all, lastRedialWarn
	all            []net.Conn
	lastRedialWarn time.Time

	closed bool // guarded by ringMu
}

func newSHMClient(cfg config.SharedMemoryConfig) (Client, error) {
	network, sockPath, err := config.ParseAddress(cfg.ControlSocket)
	if err != nil {
		return nil, err
	}
	token := ""
	if cfg.AuthTokenEnv != "" {
		token = getenv(cfg.AuthTokenEnv)
	}
	// Ensure the pf_data parent directory exists (the client is the producer).
	if cfg.DataPath != "" {
		if err := os.MkdirAll(filepath.Dir(cfg.DataPath), 0o700); err != nil {
			return nil, fmt.Errorf("shm: data dir: %w", err)
		}
	}
	ps := cfg.MaxConcurrency
	if ps <= 0 {
		ps = poolSize
	}
	c := &shmClient{
		pool:        make(chan net.Conn, ps),
		poolSize:    ps,
		callTimeout: cfg.CallTimeout(),
		dialTimeout: cfg.DialTimeout(),
		network:     network,
		sockPath:    sockPath,
		dataPath:    cfg.DataPath,
		token:       token,
	}
	for i := 0; i < ps; i++ {
		conn, err := c.dialConn()
		if err != nil {
			c.Close()
			return nil, err
		}
		c.track(conn)
		c.pool <- conn
	}
	ring, err := pfdata.OpenOrCreate(cfg.DataPath, cfg.DataSize)
	if err != nil {
		c.Close()
		return nil, err
	}
	c.ring = ring
	return c, nil
}

// dialConn dials the control socket and completes the hello/ack handshake.
func (c *shmClient) dialConn() (net.Conn, error) {
	conn, err := dialControl(c.network, c.sockPath, c.dialTimeout)
	if err != nil {
		return nil, fmt.Errorf("shm: dial: %w", err)
	}
	if c.dialTimeout > 0 {
		_ = conn.SetDeadline(time.Now().Add(c.dialTimeout))
	}
	if err := writeHello(conn, c.token); err != nil {
		conn.Close()
		return nil, err
	}
	status, _, path, err := readAck(conn) // slot field is unused
	if err != nil {
		conn.Close()
		return nil, err
	}
	if status != ackOK {
		conn.Close()
		return nil, fmt.Errorf("shm: handshake rejected (status %d)", status)
	}
	// The ack carries the server's data path. Require agreement so a rogue peer
	// cannot redirect us.
	if path != c.dataPath {
		conn.Close()
		return nil, fmt.Errorf("shm: peer advertised data path %q, expected %q", path, c.dataPath)
	}
	_ = conn.SetDeadline(time.Time{}) // clear before normal per-call use
	return conn, nil
}

// track records conn so Close will shut it down.
func (c *shmClient) track(conn net.Conn) {
	c.mu.Lock()
	c.all = append(c.all, conn)
	c.mu.Unlock()
}

// untrack drops conn from the tracking list.
func (c *shmClient) untrack(conn net.Conn) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for i, existing := range c.all {
		if existing == conn {
			last := len(c.all) - 1
			c.all[i] = c.all[last]
			c.all[last] = nil
			c.all = c.all[:last]
			return
		}
	}
}

// trackedCount reports how many conns the client currently owns.
func (c *shmClient) trackedCount() int {
	c.mu.Lock()
	n := len(c.all)
	c.mu.Unlock()
	return n
}

// poolWait is how long acquire waits on the pool before re-checking whether
// capacity was lost to earlier discards.
const poolWait = 250 * time.Millisecond

func (c *shmClient) acquire(ctx context.Context) (net.Conn, error) {
	select {
	case conn := <-c.pool:
		return conn, nil
	default:
	}
	if err := c.refillIfShort(); err != nil {
		return nil, err
	}
	t := time.NewTimer(poolWait)
	defer t.Stop()
	for {
		select {
		case conn := <-c.pool:
			return conn, nil
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-t.C:
			if err := c.refillIfShort(); err != nil {
				return nil, err
			}
			t.Reset(poolWait)
		}
	}
}

func (c *shmClient) refillIfShort() error {
	if c.trackedCount() >= c.poolSize {
		return nil
	}
	if err := c.tryRefill(); err != nil && c.trackedCount() == 0 {
		return ErrEvaluate
	}
	return nil
}

func (c *shmClient) tryRefill() error {
	if c.closing.Load() {
		return ErrEvaluate
	}
	c.refillMu.Lock()
	defer c.refillMu.Unlock()
	if c.closing.Load() {
		return ErrEvaluate
	}
	if c.trackedCount() >= c.poolSize {
		return nil
	}
	conn, err := c.dialConn()
	if err != nil {
		c.warnRedialFailed()
		return err
	}
	c.track(conn)
	logger.Debug("shm: redialed control socket",
		zap.Int("tracked", c.trackedCount()),
		zap.Int("pool_size", c.poolSize),
	)
	select {
	case c.pool <- conn:
	default:
		c.untrack(conn)
		conn.Close()
	}
	return nil
}

func (c *shmClient) Evaluate(ctx context.Context, ir model.InterceptRequest) (model.Verdict, error) {
	if c.callTimeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, c.callTimeout)
		defer cancel()
	}
	dbg := logger.DebugEnabled()
	var t0 time.Time
	if dbg {
		t0 = time.Now()
	}
	conn, err := c.acquire(ctx)
	if err != nil {
		if dbg {
			logger.Debug("shm: acquire failed",
				zap.Duration("waited", time.Since(t0)),
				zap.Int("tracked", c.trackedCount()),
				zap.Int("pool_size", c.poolSize),
				zap.Error(err),
			)
		}
		return model.Verdict{}, err
	}
	var poolWaitDur time.Duration
	if dbg {
		poolWaitDur = time.Since(t0)
		t0 = time.Now()
	}

	v, dirty, err := c.roundTrip(ctx, conn, ir)
	if dbg {
		logger.Debug("shm: round trip",
			zap.Duration("took", time.Since(t0)),
			zap.Duration("pool_wait", poolWaitDur),
			zap.Bool("dirty", dirty),
			zap.String("action", string(v.Action)),
			zap.Error(err),
		)
	}
	if dirty {
		c.discard(conn)
		return model.Verdict{}, err
	}
	c.pool <- conn
	return v, err
}

// roundTrip performs one submit→verdict exchange.
func (c *shmClient) roundTrip(ctx context.Context, conn net.Conn, ir model.InterceptRequest) (model.Verdict, bool, error) {
	deadline := time.Time{}
	if c.callTimeout > 0 {
		deadline = time.Now().Add(c.callTimeout)
	}
	if d, ok := ctx.Deadline(); ok && (deadline.IsZero() || d.Before(deadline)) {
		deadline = d
	}
	if !deadline.IsZero() {
		_ = conn.SetDeadline(deadline)
	}

	// The cancellation watchdog below pokes conn's deadline to unblock a read
	// that outlived ctx. Once this call is over, conn goes back to the pool and
	// belongs to whoever takes it next, so the watchdog must be unable to touch
	// it from that moment on: a late poke would expire a *different* request's
	// read and fail it closed for no reason. Closing `stop` alone does not
	// achieve that — with both channels closed, select picks either arm — so
	// ownership is handed back under a lock.
	var deadlineMu sync.Mutex
	returned := false
	releaseConn := func() {
		deadlineMu.Lock()
		returned = true
		if !deadline.IsZero() {
			_ = conn.SetDeadline(time.Time{}) // clear for the next user
		}
		deadlineMu.Unlock()
	}
	defer releaseConn()

	if done := ctx.Done(); done != nil {
		stop := make(chan struct{})
		defer close(stop)
		go func() {
			select {
			case <-done:
				deadlineMu.Lock()
				if !returned {
					_ = conn.SetDeadline(time.Now())
				}
				deadlineMu.Unlock()
			case <-stop:
			}
		}()
	}

	// One pf_data entry per payload: each inline attachment separately, so S2
	// extracts the real document instead of the JSON envelope wrapping it.
	payloads, err := submitPayloads(ir)
	if err != nil {
		return model.Verdict{}, false, ErrEvaluate
	}

	requestIDs := make([]uint64, 0, len(payloads))

	// Serialized — the ring is not thread-safe. The whole batch goes under one
	// lock so another caller cannot interleave entries into it.
	c.ringMu.Lock()
	if c.closed {
		c.ringMu.Unlock()
		return model.Verdict{}, false, ErrEvaluate
	}
	for _, p := range payloads {
		id := c.nextID.Add(1)
		if err := c.ring.Submit(id, p.data, p.mime, p.filename); err != nil {
			c.ringMu.Unlock()
			return model.Verdict{}, false, ErrEvaluate
		}
		requestIDs = append(requestIDs, id)
	}
	c.ringMu.Unlock()

	// Send submit control message over UDS.
	if err := writeSubmit(conn, requestIDs); err != nil {
		return model.Verdict{}, true, ErrEvaluate
	}

	// Read verdict from UDS.
	action, reason, err := readControlVerdict(conn)
	if err != nil {
		return model.Verdict{}, true, ErrEvaluate
	}

	return model.Verdict{Action: model.Action(action), Reason: reason}, false, nil
}

func (c *shmClient) discard(conn net.Conn) {
	conn.Close()
	c.untrack(conn)
	logger.Debug("shm: discarded dirty conn",
		zap.Int("tracked", c.trackedCount()),
		zap.Int("pool_size", c.poolSize),
	)
}

const redialWarnEvery = 30 * time.Second

func (c *shmClient) warnRedialFailed() {
	now := time.Now()
	c.mu.Lock()
	quiet := now.Sub(c.lastRedialWarn) < redialWarnEvery
	if !quiet {
		c.lastRedialWarn = now
	}
	c.mu.Unlock()
	if quiet {
		return
	}
	logger.Warn("shm: could not redial the control socket; verdict pool capacity reduced")
}

func (c *shmClient) Close() error {
	c.closeOnce.Do(func() {
		c.closing.Store(true)
		c.refillMu.Lock()
		defer c.refillMu.Unlock()

		c.mu.Lock()
		conns := c.all
		c.all = nil
		c.mu.Unlock()
		for _, conn := range conns {
			conn.Close()
		}
		c.ringMu.Lock()
		c.closed = true
		if c.ring != nil {
			c.ring.Close()
		}
		c.ringMu.Unlock()
	})
	return nil
}
