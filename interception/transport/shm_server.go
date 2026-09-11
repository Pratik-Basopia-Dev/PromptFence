package transport

import (
	"context"
	"crypto/subtle"
	"fmt"
	"net"
	"os"
	"sync"

	"github.com/promptfence/s0/config"
	pb "github.com/promptfence/s0/proto"
	"google.golang.org/protobuf/proto"
)

type shmServer struct {
	ln       net.Listener
	arena    *arena
	eval     Evaluator
	token    string
	arenaFP  string
	nextSlot chan int
	wg       sync.WaitGroup
	closing  chan struct{}
	mu       sync.Mutex
	conns    map[net.Conn]struct{}
	closed   bool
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
	s := &shmServer{
		ln: ln, arena: ar, eval: e, arenaFP: cfg.ArenaPath,
		token:    os.Getenv(cfg.AuthTokenEnv),
		nextSlot: make(chan int, cfg.Slots),
		closing:  make(chan struct{}),
		conns:    make(map[net.Conn]struct{}),
	}
	for i := 0; i < cfg.Slots; i++ {
		s.nextSlot <- i
	}
	s.wg.Add(1)
	go s.acceptLoop()
	return s, nil
}

// track registers conn as live; returns false if the server is already closing.
func (s *shmServer) track(conn net.Conn) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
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
		v, err := s.eval.Evaluate(context.Background(), reqFromProto(&p))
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
	close(s.closing)
	err := s.ln.Close()
	s.mu.Lock()
	s.closed = true
	for conn := range s.conns {
		conn.Close()
	}
	s.mu.Unlock()
	s.wg.Wait()
	s.arena.Close()
	_ = os.Remove(s.arenaFP)
	return err
}
