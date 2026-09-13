package transport

import (
	"context"
	"fmt"
	"log"
	"net"
	"sync"
	"time"

	"github.com/promptfence/s0/config"
	"github.com/promptfence/s0/model"
	pb "github.com/promptfence/s0/proto"
	"google.golang.org/protobuf/proto"
)

type shmConn struct {
	conn net.Conn
	slot int
}

type shmClient struct {
	arena       *arena
	pool        chan *shmConn
	callTimeout time.Duration
	dialTimeout time.Duration
	network     string
	sockPath    string
	token       string
	closeOnce   sync.Once

	mu  sync.Mutex // guards all
	all []*shmConn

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
		callTimeout: cfg.CallTimeout(),
		dialTimeout: cfg.DialTimeout(),
		network:     network,
		sockPath:    sockPath,
		token:       token,
	}
	var arenaPath string
	for i := 0; i < cfg.Slots; i++ {
		sc, path, err := c.dialConn()
		if err != nil {
			c.Close()
			return nil, err
		}
		arenaPath = path
		c.track(sc)
		c.pool <- sc
	}
	ar, err := openArena(arenaPath, cfg.Slots, cfg.SlotBytes)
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
func (c *shmClient) dialConn() (*shmConn, string, error) {
	dialer := net.Dialer{Timeout: c.dialTimeout}
	conn, err := dialer.Dial(c.network, c.sockPath)
	if err != nil {
		return nil, "", fmt.Errorf("shm: dial: %w", err)
	}
	if c.dialTimeout > 0 {
		_ = conn.SetDeadline(time.Now().Add(c.dialTimeout))
	}
	if err := writeHello(conn, c.token); err != nil {
		conn.Close()
		return nil, "", err
	}
	status, slot, path, err := readAck(conn)
	if err != nil {
		conn.Close()
		return nil, "", err
	}
	if status != ackOK {
		conn.Close()
		return nil, "", fmt.Errorf("shm: handshake rejected (status %d)", status)
	}
	_ = conn.SetDeadline(time.Time{}) // clear before normal per-call use
	return &shmConn{conn: conn, slot: slot}, path, nil
}

// track records sc so Close will shut it down. Safe for concurrent use.
func (c *shmClient) track(sc *shmConn) {
	c.mu.Lock()
	c.all = append(c.all, sc)
	c.mu.Unlock()
}

func (c *shmClient) Evaluate(ctx context.Context, ir model.InterceptRequest) (model.Verdict, error) {
	var sc *shmConn
	select {
	case sc = <-c.pool:
	case <-ctx.Done():
		return model.Verdict{}, ctx.Err()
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
	if dirty {
		// The control channel desynced (timeout or I/O error) while the server
		// handler may still be mid-flight writing this slot. Control frames
		// carry no request IDs, so recycling this conn could hand the next
		// borrower a stale sigOK / a half-written verdict → cross-talk + a data
		// race on the slot. Discard it and try to restore pool capacity with a
		// fresh conn; never return a dirty/nil conn to the pool.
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

// discard closes a dirty conn (which makes the server's handler for it error
// out and release its slot server-side) and attempts to replace it with a
// freshly dialed+handshaked conn to preserve pool capacity. If the replacement
// dial/handshake fails, capacity degrades safely rather than ever recycling a
// dirty conn.
func (c *shmClient) discard(sc *shmConn) {
	sc.conn.Close()
	repl, _, err := c.dialConn()
	if err != nil {
		log.Printf("shm: dropped a control conn after an error and could not redial; pool capacity reduced")
		return
	}
	c.track(repl)
	c.pool <- repl
}

func (c *shmClient) Close() error {
	c.closeOnce.Do(func() {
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
