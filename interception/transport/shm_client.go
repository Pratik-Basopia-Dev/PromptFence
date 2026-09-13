package transport

import (
	"context"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/promptfence/s0/config"
	"github.com/promptfence/s0/internal/logger"
	"github.com/promptfence/s0/model"
	pb "github.com/promptfence/s0/proto"
	"go.uber.org/zap"
	"google.golang.org/protobuf/proto"
)

type shmConn struct {
	conn net.Conn
	slot int
}

type shmClient struct {
	arena       *arena
	pool        chan *shmConn
	slots       int
	callTimeout time.Duration
	dialTimeout time.Duration
	network     string
	sockPath    string
	arenaPath   string
	token       string
	closeOnce   sync.Once

	// refillMu serializes capacity restoration so two concurrent refills cannot
	// both pass the "tracked < slots" check and push more conns than the pool can
	// hold (a full pool would block the pusher forever).
	refillMu sync.Mutex
	// closing is set at the very start of Close so a refill in flight bails out
	// instead of dialing a conn nobody will ever close.
	closing atomic.Bool

	mu             sync.Mutex // guards all, lastRedialWarn
	all            []*shmConn
	lastRedialWarn time.Time

	// arenaMu guards the arena mapping against teardown. Evaluate holds it for
	// read while a roundTrip touches the mmap'd arena; Close takes it for write
	// before munmap, so an in-flight evaluation can never touch a freed mapping
	// (which would SIGSEGV). closed (guarded by arenaMu) rejects evaluations
	// that arrive after teardown has begun.
	arenaMu sync.RWMutex
	closed  bool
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
	c := &shmClient{
		pool:        make(chan *shmConn, cfg.Slots),
		slots:       cfg.Slots,
		callTimeout: cfg.CallTimeout(),
		dialTimeout: cfg.DialTimeout(),
		network:     network,
		sockPath:    sockPath,
		arenaPath:   cfg.ArenaPath,
		token:       token,
	}
	for i := 0; i < cfg.Slots; i++ {
		sc, err := c.dialConn()
		if err != nil {
			c.Close()
			return nil, err
		}
		c.track(sc)
		c.pool <- sc
	}
	ar, err := openArena(cfg.ArenaPath, cfg.Slots, cfg.SlotBytes)
	if err != nil {
		c.Close()
		return nil, err
	}
	c.arena = ar
	return c, nil
}

// dialConn dials the control socket and completes the hello/ack handshake. The
// handshake exchange is bounded by dialTimeout so a peer that accepts and then
// stalls cannot hang startup (or a replacement dial) forever; the deadline is
// cleared before the conn enters normal per-call use.
func (c *shmClient) dialConn() (*shmConn, error) {
	dialer := net.Dialer{Timeout: c.dialTimeout}
	conn, err := dialer.Dial(c.network, c.sockPath)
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
	status, slot, path, err := readAck(conn)
	if err != nil {
		conn.Close()
		return nil, err
	}
	if status != ackOK {
		conn.Close()
		return nil, fmt.Errorf("shm: handshake rejected (status %d)", status)
	}
	// The ack carries the server's arena path. Trusting it would mean mmap'ing
	// whatever file the peer names — a peer that is not the S1 we were configured
	// to talk to could point us at a file of its choosing (and we then read
	// verdicts out of it). We know the path we expect from config, so require
	// agreement instead of following the peer. Checked here, not just at startup,
	// so a conn dialed later (after an S1 restart) is held to the same rule.
	if path != c.arenaPath {
		conn.Close()
		return nil, fmt.Errorf("shm: peer advertised arena path %q, expected %q", path, c.arenaPath)
	}
	_ = conn.SetDeadline(time.Time{}) // clear before normal per-call use
	return &shmConn{conn: conn, slot: slot}, nil
}

// track records sc so Close will shut it down. Safe for concurrent use.
func (c *shmClient) track(sc *shmConn) {
	c.mu.Lock()
	c.all = append(c.all, sc)
	c.mu.Unlock()
}

// untrack drops sc from the tracking list. Without this, every discarded conn
// stays referenced for the process lifetime: a flaky S1 (each failure discards
// one conn and tracks its replacement) grows `all` without bound on a process
// that is meant to run for weeks.
func (c *shmClient) untrack(sc *shmConn) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for i, existing := range c.all {
		if existing == sc {
			last := len(c.all) - 1
			c.all[i] = c.all[last]
			c.all[last] = nil
			c.all = c.all[:last]
			return
		}
	}
}

// trackedCount reports how many conns the client currently owns. Pool capacity is
// exactly this number, because every tracked conn is either parked in the pool or
// checked out by an in-flight call.
func (c *shmClient) trackedCount() int {
	c.mu.Lock()
	n := len(c.all)
	c.mu.Unlock()
	return n
}

// poolWait is how long acquire waits on the pool before re-checking whether
// capacity was lost to earlier discards. It is not a request deadline — that is
// callTimeout, applied by Evaluate — only the granularity at which a starved pool
// notices it should redial.
const poolWait = 250 * time.Millisecond

// acquire takes a conn from the pool, restoring lost capacity if the pool is
// starved. Capacity is lost whenever a round trip desyncs its conn (discard drops
// it), and nothing else ever puts a conn back: without this, `slots` failures — one
// S1 restart is enough — empty the pool permanently, and every later request parks
// on a channel that will never receive again.
func (c *shmClient) acquire(ctx context.Context) (*shmConn, error) {
	select {
	case sc := <-c.pool:
		return sc, nil
	default:
	}
	// Nothing free. Try to redial before waiting: if capacity is short, waiting is
	// waiting on conns that no longer exist.
	if err := c.refillIfShort(); err != nil {
		return nil, err
	}
	t := time.NewTimer(poolWait)
	defer t.Stop()
	for {
		select {
		case sc := <-c.pool:
			return sc, nil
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

// refillIfShort adds one conn when the client owns fewer than slots. It reports an
// error only when the client owns *no* conns and cannot get one: at that point
// waiting cannot help, so the caller must fail closed now rather than hold its
// in-flight slot until the request deadline. While at least one conn survives, a
// failed redial is not fatal — the surviving conn will free up.
func (c *shmClient) refillIfShort() error {
	if c.trackedCount() >= c.slots {
		return nil
	}
	if err := c.tryRefill(); err != nil && c.trackedCount() == 0 {
		return ErrEvaluate
	}
	return nil
}

// tryRefill dials, handshakes and pools one replacement conn. refillMu serializes
// it so two concurrent callers cannot both pass the capacity check and push more
// conns than the pool can hold (a full pool would block the pusher forever).
func (c *shmClient) tryRefill() error {
	if c.closing.Load() {
		return ErrEvaluate
	}
	c.refillMu.Lock()
	defer c.refillMu.Unlock()
	// Re-check under the lock: Close sets closing and then takes refillMu, so a
	// caller that got here just before teardown bails instead of dialing.
	if c.closing.Load() {
		return ErrEvaluate
	}
	if c.trackedCount() >= c.slots {
		return nil
	}
	// The new conn's slot index is meaningful only in the server's *current* arena,
	// so re-map first if S1 replaced the file. A stale mapping must not be used.
	if err := c.refreshArena(); err != nil {
		c.warnRedialFailed()
		return err
	}
	sc, err := c.dialConn()
	if err != nil {
		c.warnRedialFailed()
		return err
	}
	c.track(sc)
	// Recovery is otherwise invisible: warnRedialFailed is throttled to one line
	// every 30 s, so without this a fleet log shows the outage but never the
	// recovery, and "did it come back on its own?" stays unanswerable.
	logger.Debug("shm: redialed control socket",
		zap.Int("slot", sc.slot),
		zap.Int("tracked", c.trackedCount()),
		zap.Int("slots", c.slots),
	)
	select {
	case c.pool <- sc:
	default:
		// Unreachable while refillMu is held and the capacity check passed, but a
		// blocking push here would wedge a request goroutine forever, so drop the
		// conn instead of risking it.
		c.untrack(sc)
		sc.conn.Close()
	}
	return nil
}

// refreshArena re-opens the arena when the file at arenaPath is no longer the one
// we mapped (see arena.sameFileAs). Called only from tryRefill, which holds
// refillMu, so it never races itself; the write lock makes it safe against
// in-flight round trips, which hold arenaMu for read while touching the mapping.
func (c *shmClient) refreshArena() error {
	c.arenaMu.Lock()
	defer c.arenaMu.Unlock()
	if c.closed || c.arena == nil || c.arena.sameFileAs(c.arenaPath) {
		return nil
	}
	ar, err := openArena(c.arenaPath, c.arena.slots, c.arena.slotBytes)
	if err != nil {
		return err
	}
	old := c.arena
	c.arena = ar
	old.Close()
	// An S1 restart is the only thing that produces this line, so it is the marker
	// to grep for when correlating a verdict gap with an engine upgrade.
	logger.Debug("shm: arena re-mapped after S1 replaced the file",
		zap.String("path", c.arenaPath),
		zap.Int("slots", ar.slots),
	)
	return nil
}

func (c *shmClient) Evaluate(ctx context.Context, ir model.InterceptRequest) (model.Verdict, error) {
	// Bound the whole call — the wait for a pooled conn included — exactly as
	// grpcClient.Evaluate does. Every surface passes a deadline-free r.Context(),
	// so without this a request contending for a conn parks for as long as the
	// client keeps the socket open, all the while holding one of the process-wide
	// max_inflight slots.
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
	sc, err := c.acquire(ctx)
	if err != nil {
		if dbg {
			// Distinguishes "no conn available" from "S1 answered slowly" — the two
			// produce the same 502 at the surface.
			logger.Debug("shm: acquire failed",
				zap.Duration("waited", time.Since(t0)),
				zap.Int("tracked", c.trackedCount()),
				zap.Int("slots", c.slots),
				zap.Error(err),
			)
		}
		return model.Verdict{}, err
	}
	// pool_wait is carried by the round-trip record below rather than one of its
	// own: two records per Evaluate for one call is what made debug output
	// unreadable, and the wait only means anything next to the service time it
	// preceded.
	var poolWait time.Duration
	if dbg {
		poolWait = time.Since(t0)
		t0 = time.Now()
	}

	// Hold arenaMu for read across the roundTrip so a concurrent Close cannot
	// munmap the arena while this call is touching it. If teardown has already
	// begun, refuse rather than touch a mapping about to be freed; the conn is
	// not returned to the pool (Close is closing all conns anyway).
	c.arenaMu.RLock()
	if c.closed {
		c.arenaMu.RUnlock()
		return model.Verdict{}, ErrEvaluate
	}
	v, dirty, err := c.roundTrip(ctx, sc, ir)
	c.arenaMu.RUnlock()
	if dbg {
		// The one per-call record from this layer, and the only place S1's own
		// service time is observable: took excludes pool contention, pool_wait is
		// that contention (non-zero means slots is too low relative to
		// max_inflight — 8 vs 16 by default). Every surface relies on this instead
		// of timing Evaluate itself.
		logger.Debug("shm: round trip",
			zap.Int("slot", sc.slot),
			zap.Duration("took", time.Since(t0)),
			zap.Duration("pool_wait", poolWait),
			zap.Bool("dirty", dirty),
			zap.String("action", string(v.Action)),
			zap.Error(err),
		)
	}
	if dirty {
		// The control channel desynced (timeout or I/O error) while the server
		// handler may still be mid-flight writing this slot. Control frames
		// carry no request IDs, so recycling this conn could hand the next
		// borrower a stale sigOK / a half-written verdict → cross-talk + a data
		// race on the slot. Drop it; never return a dirty conn to the pool.
		// Capacity is restored lazily by acquire, not here — see discard.
		c.discard(sc)
		return model.Verdict{}, err
	}
	c.pool <- sc
	return v, err
}

// roundTrip performs one request→sigOK→verdict exchange. It returns dirty=true
// only when the control channel itself may be out of sync (a signal write/read
// failed or the reply was not a clean sigOK). Failures that occur before any
// signal is sent, or after a clean sigOK is received, leave the channel in sync
// and are reported dirty=false so the conn can be safely reused.
func (c *shmClient) roundTrip(ctx context.Context, sc *shmConn, ir model.InterceptRequest) (model.Verdict, bool, error) {
	// Bound the exchange by the smaller of the configured call timeout and the
	// caller's context deadline, and interrupt a blocked read/write promptly if
	// the context is canceled — a blocking net.Conn op does not otherwise observe
	// ctx, so without this a checked-out call ignores caller cancellation until
	// callTimeout elapses.
	deadline := time.Time{}
	if c.callTimeout > 0 {
		deadline = time.Now().Add(c.callTimeout)
	}
	if d, ok := ctx.Deadline(); ok && (deadline.IsZero() || d.Before(deadline)) {
		deadline = d
	}
	if !deadline.IsZero() {
		_ = sc.conn.SetDeadline(deadline)
		defer sc.conn.SetDeadline(time.Time{})
	}
	if done := ctx.Done(); done != nil {
		stop := make(chan struct{})
		// LIFO: this runs before the deadline-clearing defer above, so the watcher
		// is stopped before we reset the deadline. SetDeadline is goroutine-safe.
		defer close(stop)
		go func() {
			select {
			case <-done:
				// Force any parked read/write to fail now; the desynced conn is then
				// reported dirty and discarded by the caller (fail closed).
				_ = sc.conn.SetDeadline(time.Now())
			case <-stop:
			}
		}()
	}
	reqBytes, err := proto.Marshal(reqToProto(ir))
	if err != nil {
		return model.Verdict{}, false, ErrEvaluate
	}
	if err := c.arena.writeSlot(sc.slot, reqBytes); err != nil {
		return model.Verdict{}, false, ErrEvaluate
	}
	if err := writeSignal(sc.conn, sigRequest); err != nil {
		return model.Verdict{}, true, ErrEvaluate
	}
	reply, err := readSignal(sc.conn)
	if err != nil || reply != sigOK {
		return model.Verdict{}, true, ErrEvaluate
	}
	respBytes, err := c.arena.readSlot(sc.slot)
	if err != nil {
		return model.Verdict{}, false, ErrEvaluate
	}
	var pv pb.Verdict
	if err := proto.Unmarshal(respBytes, &pv); err != nil {
		return model.Verdict{}, false, ErrEvaluate
	}
	return verdictFromProto(&pv), false, nil
}

// discard closes a dirty conn (which makes the server's handler for it error out
// and release its slot server-side) and drops it from tracking. It deliberately
// does *not* redial: this runs on the path of a request that has already failed,
// and a synchronous redial would add up to dialTimeout to its latency — and during
// an S1 outage every request would pay that, serially, for nothing. acquire
// restores capacity instead, when a request actually needs a conn.
func (c *shmClient) discard(sc *shmConn) {
	sc.conn.Close()
	c.untrack(sc)
	// Unthrottled on purpose: a dirty conn is rare and each one costs the pool a
	// slot until acquire refills, so seeing every occurrence matters. tracked
	// falling and not recovering is the signature of the outage this replaced.
	logger.Debug("shm: discarded dirty conn",
		zap.Int("slot", sc.slot),
		zap.Int("tracked", c.trackedCount()),
		zap.Int("slots", c.slots),
	)
}

// redialWarnEvery throttles the redial-failure warning. While S1 is down every
// request fails, discards its conn and fails to redial; logging each one turns a
// dependency outage into unbounded log growth on the endpoint.
const redialWarnEvery = 30 * time.Second

// warnRedialFailed logs at most once per redialWarnEvery.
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
		// Set closing before anything else: a refill that has not yet taken
		// refillMu will see it and bail instead of dialing a conn nobody closes.
		c.closing.Store(true)
		// Then hold refillMu for the rest of teardown. Taking it drains a refill
		// already in flight (so nothing is tracked or re-mapped after the sweep
		// below), and any refill waiting on it re-checks closing and gives up.
		c.refillMu.Lock()
		defer c.refillMu.Unlock()

		c.mu.Lock()
		conns := c.all
		c.all = nil
		c.mu.Unlock()
		// Close conns first: this unblocks any in-flight roundTrip parked in a
		// blocking read, so it releases its arenaMu read-lock promptly.
		for _, sc := range conns {
			sc.conn.Close()
		}
		// Then take arenaMu for write. This blocks until every in-flight
		// evaluation has released its read-lock, guaranteeing no goroutine is
		// touching the mapping when we munmap it.
		c.arenaMu.Lock()
		c.closed = true
		if c.arena != nil {
			c.arena.Close()
		}
		c.arenaMu.Unlock()
	})
	return nil
}
