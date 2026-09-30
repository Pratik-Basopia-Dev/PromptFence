package transport

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/promptfence/s0/config"
	"github.com/promptfence/s0/model"
)

// errWriter always fails on Write
type errWriter struct{}

func (errWriter) Write([]byte) (int, error) { return 0, io.ErrClosedPipe }

// errReader always fails on Read
type errReader struct{}

func (errReader) Read([]byte) (int, error) { return 0, io.ErrClosedPipe }

// errEval always fails, exercising the server's block-verdict path.
type errEval struct{}

func (errEval) Evaluate(context.Context, model.InterceptRequest) (model.Verdict, error) {
	return model.Verdict{}, context.DeadlineExceeded
}

func TestSHMServerEvalErrorFailsClosed(t *testing.T) {
	cfg := shmTestConfig(t)
	srv, err := serveSHM(cfg, errEval{})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	cli, err := newSHMClient(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()
	v, err := cli.Evaluate(context.Background(), model.InterceptRequest{Body: []byte("x")})
	if err == nil && v.Action != model.ActionBlock {
		t.Fatal("expected fail-closed (block verdict or error) when server eval errors")
	}
}

func TestSHMClientRejectedByAuth(t *testing.T) {
	t.Setenv("PF_SHM_TOK", "right")
	cfg := shmTestConfig(t)
	cfg.AuthTokenEnv = "PF_SHM_TOK"
	srv, err := serveSHM(cfg, fakeEval{})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	// client presents the wrong token
	getenvOrig := getenv
	getenv = func(string) string { return "wrong" }
	defer func() { getenv = getenvOrig }()
	if _, err := newSHMClient(cfg); err == nil {
		t.Fatal("expected handshake rejection for wrong token")
	}
}

func TestControlReadStrTruncatedBody(t *testing.T) {
	buf := bytes.NewBuffer([]byte{0x00, 0x03, 'a'})
	if _, err := readStr(buf); err == nil {
		t.Fatal("expected truncation error")
	}
}

// Test control.go corner cases
func TestControlWriteStrOversize(t *testing.T) {
	var buf bytes.Buffer
	huge := string(make([]byte, maxCtlString+1))
	if err := writeStr(&buf, huge); err == nil {
		t.Fatal("expected error writing oversized string")
	}
}

func TestControlReadStrOversizeLength(t *testing.T) {
	buf := bytes.NewBuffer([]byte{0xFF, 0xFF, 'a', 'b'})
	if _, err := readStr(buf); err == nil {
		t.Fatal("expected error for oversize length prefix")
	}
}

func TestControlReadHelloTruncated(t *testing.T) {
	buf := bytes.NewBuffer([]byte{0x00, 0x02, 'h'})
	if _, _, err := readHello(buf); err == nil {
		t.Fatal("expected truncation error")
	}
}

func TestControlReadAckTruncated(t *testing.T) {
	buf := bytes.NewBuffer([]byte{0x01})
	if _, _, _, err := readAck(buf); err == nil {
		t.Fatal("expected truncation error")
	}
}

func TestControlReadSignalTruncated(t *testing.T) {
	buf := bytes.NewBuffer([]byte{})
	if _, err := readSignal(buf); err == nil {
		t.Fatal("expected truncation error")
	}
}

func TestControlAllAckStatuses(t *testing.T) {
	statuses := []byte{ackOK, ackUnauthorized, ackVersionMismatch}
	for _, s := range statuses {
		buf := bytes.NewBuffer([]byte{s, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00})
		status, slots, _, err := readAck(buf)
		if err != nil {
			t.Errorf("readAck(status=%d) failed: %v", s, err)
		}
		if status != s || slots != 2 {
			t.Errorf("readAck(status=%d) = (%d, %d)", s, status, slots)
		}
	}
}

// Test SHM client with call timeout set
func TestSHMClientWithCallTimeout(t *testing.T) {
	cfg := shmTestConfig(t)
	cfg.CallTimeoutMS = 5000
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
	v, err := cli.Evaluate(context.Background(), model.InterceptRequest{Body: []byte("hello")})
	if err != nil || v.Action != model.ActionAllow {
		t.Fatalf("Evaluate with timeout: %+v err=%v", v, err)
	}
}

func TestSHMServerTrackAfterClose(t *testing.T) {
	cfg := shmTestConfig(t)
	srv, err := serveSHM(cfg, fakeEval{})
	if err != nil {
		t.Fatal(err)
	}
	srv.Close()

	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	srvTyped := srv.(*shmServer)
	if srvTyped.track(c1) {
		t.Fatal("expected track to return false after server closed")
	}
}

func TestSHMClientDoubleClose(t *testing.T) {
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
	cli.Close()
	cli.Close()
}

// ========== New control message tests ==========

func TestSubmitRoundTrip(t *testing.T) {
	var buf bytes.Buffer
	if err := writeSubmit(&buf, []uint64{42}); err != nil {
		t.Fatal(err)
	}
	ids, err := readSubmit(&buf)
	if err != nil {
		t.Fatalf("readSubmit: %v", err)
	}
	if len(ids) != 1 || ids[0] != 42 {
		t.Fatalf("readSubmit = %v, want [42]", ids)
	}
}

// TestSubmitBatchRoundTrip covers the multi-file case: one intercept carrying
// several attachments becomes several pf_data entries in one submit, and order
// must survive so S1 can report failures by batch position.
func TestSubmitBatchRoundTrip(t *testing.T) {
	var buf bytes.Buffer
	want := []uint64{7, 1 << 40, 3, 0}
	if err := writeSubmit(&buf, want); err != nil {
		t.Fatal(err)
	}
	got, err := readSubmit(&buf)
	if err != nil {
		t.Fatalf("readSubmit: %v", err)
	}
	if len(got) != len(want) {
		t.Fatalf("readSubmit returned %d ids, want %d", len(got), len(want))
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("id[%d] = %d, want %d (order not preserved)", i, got[i], want[i])
		}
	}
}

func TestWriteSubmitRejectsEmptyBatch(t *testing.T) {
	var buf bytes.Buffer
	if err := writeSubmit(&buf, nil); err == nil {
		t.Fatal("expected error for an empty submit batch")
	}
}

func TestWriteSubmitRejectsOversizedBatch(t *testing.T) {
	var buf bytes.Buffer
	if err := writeSubmit(&buf, make([]uint64, maxSubmitBatch+1)); err == nil {
		t.Fatalf("expected error for a batch above %d", maxSubmitBatch)
	}
}

func TestReadSubmitRejectsZeroCount(t *testing.T) {
	buf := bytes.NewBuffer([]byte{msgSubmit, 0, 0})
	if _, err := readSubmit(buf); err == nil {
		t.Fatal("expected error for a zero-count submit")
	}
}

func TestReadSubmitRejectsOversizedCount(t *testing.T) {
	var hdr [3]byte
	hdr[0] = msgSubmit
	binary.BigEndian.PutUint16(hdr[1:], uint16(maxSubmitBatch+1))
	buf := bytes.NewBuffer(hdr[:])
	if _, err := readSubmit(buf); err == nil {
		t.Fatalf("expected error for a declared count above %d", maxSubmitBatch)
	}
}

func TestReadSubmitTruncatedBatchBody(t *testing.T) {
	// Declares 3 IDs, supplies one.
	var hdr [3]byte
	hdr[0] = msgSubmit
	binary.BigEndian.PutUint16(hdr[1:], 3)
	buf := bytes.NewBuffer(hdr[:])
	buf.Write(make([]byte, 8))
	if _, err := readSubmit(buf); err == nil {
		t.Fatal("expected error when fewer IDs arrive than declared")
	}
}

func TestReadSubmitWrongMessageType(t *testing.T) {
	var buf bytes.Buffer
	buf.Write([]byte{msgVerdict, 0, 0, 0, 0, 0, 0, 0, 1})
	if _, err := readSubmit(&buf); err == nil {
		t.Fatal("expected error for wrong message type")
	}
}

func TestReadSubmitTruncated(t *testing.T) {
	buf := bytes.NewBuffer([]byte{msgSubmit, 0x01})
	if _, err := readSubmit(buf); err == nil {
		t.Fatal("expected error on truncated submit")
	}
}

func TestWriteSubmitError(t *testing.T) {
	if err := writeSubmit(errWriter{}, []uint64{1}); err == nil {
		t.Fatal("expected write error")
	}
}

func TestControlVerdictRoundTrip(t *testing.T) {
	var buf bytes.Buffer
	if err := writeControlVerdict(&buf, "allow", "ok"); err != nil {
		t.Fatal(err)
	}
	action, reason, err := readControlVerdict(&buf)
	if err != nil {
		t.Fatalf("readControlVerdict: %v", err)
	}
	if action != "allow" || reason != "ok" {
		t.Fatalf("verdict = (%q, %q), want (allow, ok)", action, reason)
	}
}

func TestReadControlVerdictWrongMessageType(t *testing.T) {
	var buf bytes.Buffer
	buf.Write([]byte{msgSubmit})
	// writeStr for action + reason
	writeStr(&buf, "allow")
	writeStr(&buf, "ok")
	if _, _, err := readControlVerdict(&buf); err == nil {
		t.Fatal("expected error for wrong message type")
	}
}

func TestReadControlVerdictTruncated(t *testing.T) {
	buf := bytes.NewBuffer([]byte{msgVerdict})
	if _, _, err := readControlVerdict(buf); err == nil {
		t.Fatal("expected error on truncated verdict")
	}
}

func TestWriteControlVerdictError(t *testing.T) {
	if err := writeControlVerdict(errWriter{}, "allow", "ok"); err == nil {
		t.Fatal("expected write error")
	}
}

func TestReadByteError(t *testing.T) {
	if _, err := readByte(errReader{}); err == nil {
		t.Fatal("expected error from readByte")
	}
}

func TestWriteByteError(t *testing.T) {
	if err := writeByte(errWriter{}, 0); err == nil {
		t.Fatal("expected error from writeByte")
	}
}

// ========== Transport mode dispatch tests ==========

func TestNewClientUnknownModeBogus(t *testing.T) {
	tcfg := config.TransportConfig{Mode: "bogus"}
	if _, err := NewClient(tcfg); err == nil {
		t.Fatal("expected error for unknown mode")
	}
}

func TestServeUnknownModeBogus(t *testing.T) {
	tcfg := config.TransportConfig{Mode: "bogus"}
	if _, err := Serve(tcfg, 0, fakeEval{}); err == nil {
		t.Fatal("expected error for unknown mode")
	}
}

// ========== UDS error path tests ==========

func TestWriteHelloWriteError(t *testing.T) {
	if err := writeHello(errWriter{}, "token"); err == nil {
		t.Fatal("expected write error")
	}
}

func TestWriteAckWriteError(t *testing.T) {
	if err := writeAck(errWriter{}, ackOK, 0, "path"); err == nil {
		t.Fatal("expected write error")
	}
}

func TestWriteSignalWriteError(t *testing.T) {
	if err := writeSignal(errWriter{}, sigOK); err == nil {
		t.Fatal("expected write error")
	}
}

func TestWriteStrWriteError(t *testing.T) {
	if err := writeStr(errWriter{}, "x"); err == nil {
		t.Fatal("expected write error")
	}
}

func TestWriteStrTooLong(t *testing.T) {
	var buf bytes.Buffer
	huge := strings.Repeat("a", maxCtlString+1)
	if err := writeStr(&buf, huge); err == nil {
		t.Fatal("expected error for too-long string")
	}
}

func TestReadAckTruncatedInput(t *testing.T) {
	buf := bytes.NewReader([]byte{0x01})
	if _, _, _, err := readAck(buf); err == nil {
		t.Fatal("expected error on truncated ack")
	}
}

func TestReadAckReadStrFails(t *testing.T) {
	buf := bytes.NewBuffer([]byte{ackOK, 0, 0, 0, 1, 0xFF, 0xFF})
	if _, _, _, err := readAck(buf); err == nil {
		t.Fatal("expected error when readStr fails")
	}
}

func TestReadHelloTruncatedInput(t *testing.T) {
	buf := bytes.NewReader([]byte{0x01})
	if _, _, err := readHello(buf); err == nil {
		t.Fatal("expected error on truncated hello")
	}
}

func TestReadStrLengthExceedsMax(t *testing.T) {
	buf := bytes.NewBuffer([]byte{0xFF, 0xFF})
	if _, err := readStr(buf); err == nil {
		t.Fatal("expected error for length exceeding maxCtlString")
	}
}

// ========== Raw UDS helpers for fail-closed error arm testing ==========

func rawServer(t *testing.T, handler func(net.Conn)) string {
	t.Helper()
	dir := shortTempDir(t)
	addr := testControlSocket(t, dir)
	network, sockPath, err := config.ParseAddress(addr)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := listenControl(network, sockPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go handler(c)
		}
	}()
	return addr
}

func TestSHMClientReadAckEOF(t *testing.T) {
	url := rawServer(t, func(c net.Conn) {
		readHello(c)
		c.Close()
	})
	cfg := config.SharedMemoryConfig{
		ControlSocket: url,
		DataPath:      filepath.Join(shortTempDir(t), "pf-data"),
		DataSize:      1 << 20,
		DialTimeoutMS: 1000,
	}
	if _, err := newSHMClient(cfg); err == nil {
		t.Fatal("expected error when readAck hits EOF")
	}
}

func TestSHMClientHandshakeRejectedVersionMismatch(t *testing.T) {
	url := rawServer(t, func(c net.Conn) {
		readHello(c)
		writeAck(c, ackVersionMismatch, 0, "")
	})
	cfg := config.SharedMemoryConfig{
		ControlSocket: url,
		DataPath:      filepath.Join(shortTempDir(t), "pf-data"),
		DataSize:      1 << 20,
		DialTimeoutMS: 1000,
	}
	if _, err := newSHMClient(cfg); err == nil {
		t.Fatal("expected error for version mismatch status")
	}
}

func TestSHMClientWriteHelloError(t *testing.T) {
	url := rawServer(t, func(c net.Conn) {
		c.Close()
	})
	cfg := config.SharedMemoryConfig{
		ControlSocket: url,
		DataPath:      filepath.Join(shortTempDir(t), "pf-data"),
		DataSize:      1 << 20,
		DialTimeoutMS: 100,
	}
	if _, err := newSHMClient(cfg); err == nil {
		t.Fatal("expected error when writeHello fails")
	}
}

func TestSHMClientEvaluateWriteSubmitError(t *testing.T) {
	dataPath := filepath.Join(shortTempDir(t), "pf-data")
	connChan := make(chan net.Conn, 1)
	url := rawServer(t, func(c net.Conn) {
		readHello(c)
		writeAck(c, ackOK, 0, dataPath)
		connChan <- c
		select {} // keep alive
	})
	cfg := config.SharedMemoryConfig{
		ControlSocket: url,
		DataPath:      dataPath,
		DataSize:      1 << 20,
		DialTimeoutMS: 1000,
	}
	old := poolSize
	poolSize = 1
	defer func() { poolSize = old }()
	cli, err := newSHMClient(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()

	c := <-connChan
	c.Close()

	if _, err := cli.Evaluate(context.Background(), model.InterceptRequest{Body: []byte("test")}); err == nil {
		t.Fatal("expected error when writeSubmit fails")
	}
}

func TestSHMClientEvaluateReadVerdictEOF(t *testing.T) {
	dataPath := filepath.Join(shortTempDir(t), "pf-data")
	url := rawServer(t, func(c net.Conn) {
		readHello(c)
		writeAck(c, ackOK, 0, dataPath)
		readSubmit(c)
		c.Close()
	})
	cfg := config.SharedMemoryConfig{
		ControlSocket: url,
		DataPath:      dataPath,
		DataSize:      1 << 20,
		DialTimeoutMS: 1000,
	}
	old := poolSize
	poolSize = 1
	defer func() { poolSize = old }()
	cli, err := newSHMClient(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()

	if _, err := cli.Evaluate(context.Background(), model.InterceptRequest{Body: []byte("test")}); err == nil {
		t.Fatal("expected ErrEvaluate when readControlVerdict fails")
	}
}

func TestSHMServerHandleWriteAckError(t *testing.T) {
	cfg := shmTestConfig(t)
	cfg.AuthTokenEnv = ""
	srv, err := serveSHM(cfg, fakeEval{})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	network, sockPath, _ := config.ParseAddress(cfg.ControlSocket)
	conn, err := dialControl(network, sockPath, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if err := writeHello(conn, ""); err != nil {
		t.Fatal(err)
	}
	conn.Close()
}

// Test server eval error via raw client protocol.
func TestSHMServerHandleEvalErrorRaw(t *testing.T) {
	cfg := shmTestConfig(t)
	cfg.AuthTokenEnv = ""
	srv, err := serveSHM(cfg, errEval{})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	network, sockPath, _ := config.ParseAddress(cfg.ControlSocket)
	conn, err := dialControl(network, sockPath, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	if err := writeHello(conn, ""); err != nil {
		t.Fatal(err)
	}
	status, _, _, err := readAck(conn)
	if err != nil || status != ackOK {
		t.Fatalf("handshake failed: status=%d err=%v", status, err)
	}

	if err := writeSubmit(conn, []uint64{1}); err != nil {
		t.Fatal(err)
	}
	action, reason, err := readControlVerdict(conn)
	if err != nil {
		t.Fatal(err)
	}
	if action != string(model.ActionBlock) || reason != "evaluation failed" {
		t.Fatalf("expected block/evaluation failed, got %q/%q", action, reason)
	}
}

func TestServeSHMBadControlSocket(t *testing.T) {
	cfg := shmTestConfig(t)
	cfg.ControlSocket = "ftp://invalid"
	if _, err := serveSHM(cfg, fakeEval{}); err == nil {
		t.Fatal("expected error for bad control socket scheme")
	}
}

func TestServeSHMCreatesMissingParentDirs(t *testing.T) {
	cfg := shmTestConfig(t)
	base := shortTempDir(t)
	cfg.ControlSocket = testControlSocket(t, filepath.Join(base, "sock"))
	srv, err := serveSHM(cfg, fakeEval{})
	if err != nil {
		t.Fatalf("serveSHM with missing parent dirs: %v", err)
	}
	srv.Close()
}

// ========== NewClient / Serve dispatch ==========

func TestNewClientSharedMemoryMode(t *testing.T) {
	cfg := shmTestConfig(t)
	srv, err := serveSHM(cfg, fakeEval{})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	tcfg := config.TransportConfig{
		Mode:         config.ModeSharedMemory,
		SharedMemory: cfg,
	}
	cli, err := NewClient(tcfg)
	if err != nil {
		t.Fatalf("NewClient(shared_memory): %v", err)
	}
	defer cli.Close()

	v, err := cli.Evaluate(context.Background(), model.InterceptRequest{Body: []byte("test")})
	if err != nil {
		t.Errorf("Evaluate: %v", err)
	}
	if v.Action != model.ActionAllow {
		t.Errorf("expected Allow, got %v", v.Action)
	}
}

func TestServeSharedMemoryMode(t *testing.T) {
	cfg := shmTestConfig(t)
	tcfg := config.TransportConfig{
		Mode:         config.ModeSharedMemory,
		SharedMemory: cfg,
	}
	srv, err := Serve(tcfg, 0, fakeEval{})
	if err != nil {
		t.Fatalf("Serve(shared_memory): %v", err)
	}
	defer srv.Close()

	cli, err := newSHMClient(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()

	v, err := cli.Evaluate(context.Background(), model.InterceptRequest{Body: []byte("test")})
	if err != nil {
		t.Errorf("Evaluate: %v", err)
	}
	if v.Action != model.ActionAllow {
		t.Errorf("expected Allow, got %v", v.Action)
	}
}
