package transport

import (
	"context"
	"crypto/subtle"
	"fmt"
	"net"
	"os"
	"sync"
	"time"

	"github.com/promptfence/s0/config"
	pb "github.com/promptfence/s0/proto"
	"google.golang.org/protobuf/proto"
)

// handshakeTimeout bounds how long a freshly accepted connection may take to
// send its hello and receive its ack. A peer that connects and then stalls
// before authenticating would otherwise park a server goroutine (and hold an fd)
// forever. The deadline is CLEARED once the handshake succeeds, so a legitimate
// pooled connection may idle between calls without being dropped. Var (not
// const) so tests can shrink it.
var handshakeTimeout = 10 * time.Second

// connSlack is added on top of the slot count to bound the number of
// concurrently tracked connections. Slack absorbs the client's dirty-conn
// redial (close-then-dial can briefly overlap) without letting an unbounded
// number of connections pile up goroutines/fds while parked pre-slot. Var (not
// const) so tests can shrink it.
var connSlack = 8

type shmServer struct {
	ln         net.Listener
	arena      *arena
	eval       Evaluator
	token      string
	arenaFP    string
	nextSlot   chan int
	wg         sync.WaitGroup
	closing    chan struct{}
	evalCtx    context.Context
	evalCancel context.CancelFunc
	maxConns   int
	mu         sync.Mutex
	conns      map[net.Conn]struct{}
	closed     bool
	closeOnce  sync.Once
}

func serveSHM(cfg config.SharedMemoryConfig, e Evaluator) (Server, error) {
	network, sockPath, err := config.ParseAddress(cfg.ControlSocket)
	if err != nil {
		return nil, err
	}
	_ = os.Remove(sockPath) // clear a stale socket
	ln, err := net.Listen(network, sockPath)
	if err != nil {
		return nil, fmt.Errorf("shm: listen: %w", err)
	}
	ar, err := createArena(cfg.ArenaPath, cfg.Slots, cfg.SlotBytes)
	if err != nil {
		ln.Close()
		return nil, err
	}
	evalCtx, evalCancel := context.WithCancel(context.Background())
	s := &shmServer{
		ln: ln, arena: ar, eval: e, arenaFP: cfg.ArenaPath,
		token:      os.Getenv(cfg.AuthTokenEnv),
		nextSlot:   make(chan int, cfg.Slots),
		closing:    make(chan struct{}),
		evalCtx:    evalCtx,
		evalCancel: evalCancel,
		maxConns:   cfg.Slots + connSlack,
		conns:      make(map[net.Conn]struct{}),
	}
	for i := 0; i < cfg.Slots; i++ {
		s.nextSlot <- i
	}
	s.wg.Add(1)
	go s.acceptLoop()
	return s, nil
}

// track registers conn as live. It returns false (and the caller closes conn)
// if the server is closing OR the connection cap is already reached — the cap
// bounds goroutines/fds so a flood of connections cannot exhaust resources
// while parked in the handshake or waiting for a slot.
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

	// Bound the pre-auth handshake so a connection that stalls before sending
	// its hello cannot hold a goroutine/fd forever.
	_ = conn.SetDeadline(time.Now().Add(handshakeTimeout))

	_, token, err := readHello(conn)
	if err != nil {
		return
	}
	if s.token != "" && subtle.ConstantTimeCompare([]byte(token), []byte(s.token)) != 1 {
		_ = writeAck(conn, ackUnauthorized, 0, "")
		return
	}
	var slot int
	select {
	case slot = <-s.nextSlot:
	case <-s.closing:
		return
	}
	defer func() { s.nextSlot <- slot }()

	if err := writeAck(conn, ackOK, slot, s.arenaFP); err != nil {
		return
	}
	// Handshake complete. Clear the deadline: a pooled connection legitimately
	// idles between calls, so it must not be dropped for silence here.
	_ = conn.SetDeadline(time.Time{})
	for {
		sig, err := readSignal(conn)
		if err != nil || sig != sigRequest {
			return
		}
		reqBytes, err := s.arena.readSlot(slot)
		if err != nil {
			_ = writeSignal(conn, sigErr)
			return
		}
		var p pb.InterceptRequest
		if err := proto.Unmarshal(reqBytes, &p); err != nil {
			_ = writeSignal(conn, sigErr)
			continue
		}
		v, err := s.eval.Evaluate(s.evalCtx, reqFromProto(&p))
		if err != nil {
			_ = writeSignal(conn, sigErr)
			continue
		}
		out, err := proto.Marshal(verdictToProto(v))
		if err != nil {
			_ = writeSignal(conn, sigErr)
			continue
		}
		if err := s.arena.writeSlot(slot, out); err != nil {
			_ = writeSignal(conn, sigErr)
			continue
		}
		if err := writeSignal(conn, sigOK); err != nil {
			return
		}
	}
}

func (s *shmServer) Close() error {
	var err error
	s.closeOnce.Do(func() {
		close(s.closing)
		// Cancel in-flight evaluations so a stuck evaluator cannot wedge
		// wg.Wait() below (only effective if the Evaluator honors ctx).
		s.evalCancel()
		err = s.ln.Close()
		s.mu.Lock()
		s.closed = true
		for conn := range s.conns {
			conn.Close()
		}
		s.mu.Unlock()
		s.wg.Wait()
		s.arena.Close()
		_ = os.Remove(s.arenaFP)
	})
	return err
}
