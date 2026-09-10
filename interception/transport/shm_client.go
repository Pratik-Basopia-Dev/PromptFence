package transport

import (
	"context"
	"fmt"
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
	all         []*shmConn
	callTimeout time.Duration
	closeOnce   sync.Once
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
	}
	dialer := net.Dialer{Timeout: cfg.DialTimeout()}
	var arenaPath string
	for i := 0; i < cfg.Slots; i++ {
		conn, err := dialer.Dial(network, sockPath)
		if err != nil {
			c.Close()
			return nil, fmt.Errorf("shm: dial: %w", err)
		}
		if err := writeHello(conn, token); err != nil {
			conn.Close()
			c.Close()
			return nil, err
		}
		status, slot, path, err := readAck(conn)
		if err != nil {
			conn.Close()
			c.Close()
			return nil, err
		}
		if status != ackOK {
			conn.Close()
			c.Close()
			return nil, fmt.Errorf("shm: handshake rejected (status %d)", status)
		}
		arenaPath = path
		sc := &shmConn{conn: conn, slot: slot}
		c.all = append(c.all, sc)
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

func (c *shmClient) Evaluate(ctx context.Context, ir model.InterceptRequest) (model.Verdict, error) {
	var sc *shmConn
	select {
	case sc = <-c.pool:
	case <-ctx.Done():
		return model.Verdict{}, ctx.Err()
	}
	defer func() { c.pool <- sc }()

	if c.callTimeout > 0 {
		_ = sc.conn.SetDeadline(time.Now().Add(c.callTimeout))
		defer sc.conn.SetDeadline(time.Time{})
	}
	reqBytes, err := proto.Marshal(reqToProto(ir))
	if err != nil {
		return model.Verdict{}, ErrEvaluate
	}
	if err := c.arena.writeSlot(sc.slot, reqBytes); err != nil {
		return model.Verdict{}, ErrEvaluate
	}
	if err := writeSignal(sc.conn, sigRequest); err != nil {
		return model.Verdict{}, ErrEvaluate
	}
	reply, err := readSignal(sc.conn)
	if err != nil || reply != sigOK {
		return model.Verdict{}, ErrEvaluate
	}
	respBytes, err := c.arena.readSlot(sc.slot)
	if err != nil {
		return model.Verdict{}, ErrEvaluate
	}
	var pv pb.Verdict
	if err := proto.Unmarshal(respBytes, &pv); err != nil {
		return model.Verdict{}, ErrEvaluate
	}
	return verdictFromProto(&pv), nil
}

func (c *shmClient) Close() error {
	c.closeOnce.Do(func() {
		for _, sc := range c.all {
			sc.conn.Close()
		}
		if c.arena != nil {
			c.arena.Close()
		}
	})
	return nil
}
