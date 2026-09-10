package transport

import (
	"context"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/promptfence/s0/config"
	"github.com/promptfence/s0/model"
)

// fakeEval returns a canned verdict keyed off the body, with no real detection.
type fakeEval struct{}

func (fakeEval) Evaluate(_ context.Context, ir model.InterceptRequest) (model.Verdict, error) {
	switch {
	case strings.Contains(string(ir.Body), "BLOCK"):
		return model.Verdict{Action: model.ActionBlock, Reason: "blocked"}, nil
	case strings.Contains(string(ir.Body), "secret"):
		return model.Verdict{Action: model.ActionRedact, Reason: "redact",
			Redactions: []model.Redaction{{Span: model.Span{Offset: 0, Len: 6}, Replacement: []byte("X")}}}, nil
	default:
		return model.Verdict{Action: model.ActionAllow}, nil
	}
}

func shmTestConfig(t *testing.T) config.SharedMemoryConfig {
	dir := t.TempDir()
	return config.SharedMemoryConfig{
		ControlSocket: "unix://" + filepath.Join(dir, "ctl.sock"),
		ArenaPath:     filepath.Join(dir, "arena"),
		Slots:         4, SlotBytes: 1 << 20,
		DialTimeoutMS: 1000, CallTimeoutMS: 2000,
	}
}

func TestSHMEndToEnd(t *testing.T) {
	cfg := shmTestConfig(t)
	srv, err := serveSHM(cfg, fakeEval{})
	if err != nil {
		t.Fatalf("serveSHM: %v", err)
	}
	defer srv.Close()

	cli, err := newSHMClient(cfg)
	if err != nil {
		t.Fatalf("newSHMClient: %v", err)
	}
	defer cli.Close()

	allow, err := cli.Evaluate(context.Background(), model.InterceptRequest{Body: []byte("hello")})
	if err != nil || allow.Action != model.ActionAllow {
		t.Fatalf("allow: %+v err=%v", allow, err)
	}
	red, err := cli.Evaluate(context.Background(), model.InterceptRequest{Body: []byte("secret data")})
	if err != nil || red.Action != model.ActionRedact || len(red.Redactions) != 1 {
		t.Fatalf("redact: %+v err=%v", red, err)
	}
	blk, err := cli.Evaluate(context.Background(), model.InterceptRequest{Body: []byte("BLOCK me")})
	if err != nil || blk.Action != model.ActionBlock {
		t.Fatalf("block: %+v err=%v", blk, err)
	}
}

func TestSHMConcurrent(t *testing.T) {
	cfg := shmTestConfig(t)
	srv, err := serveSHM(cfg, fakeEval{})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	cli, err := newSHMClient(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()

	var wg sync.WaitGroup
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			v, err := cli.Evaluate(context.Background(), model.InterceptRequest{Body: []byte("hello")})
			if err != nil || v.Action != model.ActionAllow {
				t.Errorf("concurrent eval: %+v err=%v", v, err)
			}
		}()
	}
	wg.Wait()
}

func TestSHMClientDialFailure(t *testing.T) {
	cfg := shmTestConfig(t) // no server listening
	if _, err := newSHMClient(cfg); err == nil {
		t.Fatal("expected dial failure when no server is up")
	}
}

func TestSHMServerCloseWithLiveClient(t *testing.T) {
	cfg := shmTestConfig(t)
	srv, err := serveSHM(cfg, fakeEval{})
	if err != nil {
		t.Fatal(err)
	}
	cli, err := newSHMClient(cfg) // persistent conn pool: handlers block in readSignal
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()

	done := make(chan error, 1)
	go func() { done <- srv.Close() }()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("srv.Close() hung with a live client connection")
	}
}
