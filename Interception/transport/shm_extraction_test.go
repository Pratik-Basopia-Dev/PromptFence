package transport

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unsafe"

	"github.com/promptfence/s0/config"
	"github.com/promptfence/s0/model"
	"github.com/promptfence/s0/pfstatus"
)

// fakeS2 stands in for pfextractd on the S2 -> S1 edge: it owns the status ring
// and the output directory, and posts completions on demand. It writes the same
// 64-byte layout as s2::completion_status.
//
// It publishes *through its own mapping of the ring*, which is what the real S2
// does. The earlier version reopened the file and used WriteAt while S1 held it
// mmap'd; that works on Linux only because the page cache is unified, and Windows
// gives no coherence guarantee for mixing file I/O with mapped I/O on one file.
type fakeS2 struct {
	statusPath string
	outputDir  string
	buf        []byte // the mapping, shared with S1's reader
	slots      uint64
}

const (
	fs2HeaderSize     = 192
	fs2CompletionSize = 64
	fs2Slots          = 64
	fs2RegionSize     = fs2HeaderSize + fs2Slots*fs2CompletionSize
)

func newFakeS2(t *testing.T, dir string) *fakeS2 {
	t.Helper()
	f := &fakeS2{
		statusPath: filepath.Join(dir, "pf-status"),
		outputDir:  filepath.Join(dir, "output"),
		slots:      fs2Slots,
	}
	if err := os.MkdirAll(f.outputDir, 0o700); err != nil {
		t.Fatalf("fakeS2: mkdir output: %v", err)
	}
	f.create(t)
	return f
}

// create sizes the ring file and maps it. Sizing happens before the mapping and
// never again: Windows refuses to resize a file with an active mapped section.
func (f *fakeS2) create(t *testing.T) {
	t.Helper()
	fh, err := os.OpenFile(f.statusPath, os.O_RDWR|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		t.Fatalf("fakeS2: create status: %v", err)
	}
	defer fh.Close()
	if err := fh.Truncate(fs2RegionSize); err != nil {
		t.Fatalf("fakeS2: size status: %v", err)
	}
	buf, unmap, err := mmapTestFile(fh, fs2RegionSize)
	if err != nil {
		t.Fatalf("fakeS2: map status: %v", err)
	}
	t.Cleanup(func() { _ = unmap() })
	f.buf = buf

	// Header: write_pos@0, read_pos@64, capacity@128.
	binary.LittleEndian.PutUint64(f.buf[128:], f.slots)
}

// extract writes the output file and posts a passed completion, mimicking S2
// finishing a request.
func (f *fakeS2) extract(t *testing.T, requestID uint64, text string) {
	t.Helper()
	name := filepath.Join(f.outputDir, itoa(requestID)+".txt")
	if err := os.WriteFile(name, []byte(text), 0o600); err != nil {
		t.Fatalf("fakeS2: write output: %v", err)
	}
	f.post(t, requestID, pfstatus.StatusPassed, uint64(len(text)), 0)
}

// post writes one completion record and publishes it by bumping write_pos.
//
// The record is stored before write_pos advances, and write_pos advances with an
// atomic store — the same release-publish ordering S2 uses, so a reader can never
// see an index that advertises a slot it has not finished writing.
func (f *fakeS2) post(t *testing.T, requestID uint64, status uint32, outputSize uint64, flags uint32) {
	t.Helper()
	wp := atomic.LoadUint64((*uint64)(unsafe.Pointer(&f.buf[0])))
	off := fs2HeaderSize + (wp%f.slots)*fs2CompletionSize
	le := binary.LittleEndian
	le.PutUint64(f.buf[off+0:], requestID)
	le.PutUint32(f.buf[off+8:], status)
	le.PutUint32(f.buf[off+12:], 0) // error_code
	le.PutUint64(f.buf[off+16:], outputSize)
	le.PutUint32(f.buf[off+24:], flags)
	atomic.StoreUint64((*uint64)(unsafe.Pointer(&f.buf[0])), wp+1)
}

func itoa(v uint64) string {
	if v == 0 {
		return "0"
	}
	var b [20]byte
	i := len(b)
	for v > 0 {
		i--
		b[i] = byte('0' + v%10)
		v /= 10
	}
	return string(b[i:])
}

// capturingEval records the request it was handed so a test can assert on what
// S1 actually evaluated.
type capturingEval struct {
	got atomic.Pointer[model.InterceptRequest]
}

func (c *capturingEval) Evaluate(_ context.Context, ir model.InterceptRequest) (model.Verdict, error) {
	cp := ir
	c.got.Store(&cp)
	return model.Verdict{Action: model.ActionAllow}, nil
}

func shmExtractionConfig(t *testing.T, f *fakeS2, dir string) config.SharedMemoryConfig {
	return config.SharedMemoryConfig{
		ControlSocket: testControlSocket(t, dir),
		DataPath:      filepath.Join(dir, "pf-data"),
		DataSize:      8 << 20,
		StatusPath:    f.statusPath,
		OutputPath:    f.outputDir,
		DialTimeoutMS: 1000,
		CallTimeoutMS: 3000,
	}
}

// TestSHMEvaluatesExtractedText is the S0 -> S2 -> S1 edge: S1 must wait for
// S2's completion and hand the evaluator the extracted text, not the raw body.
func TestSHMEvaluatesExtractedText(t *testing.T) {
	dir := shortTempDir(t)
	f2 := newFakeS2(t, dir)
	cfg := shmExtractionConfig(t, f2, dir)

	eval := &capturingEval{}
	srv, err := serveSHM(cfg, eval)
	if err != nil {
		t.Fatalf("serveSHM: %v", err)
	}
	defer srv.Close()

	cli, err := newSHMClient(cfg)
	if err != nil {
		t.Fatalf("newSHMClient: %v", err)
	}
	defer cli.Close()

	const extracted = "EXTRACTED BY S2: account 4111-1111-1111-1111"

	// S0's first request gets ID 1 (nextID.Add(1)). Post S2's completion from a
	// goroutine so it can land either before or after S1 starts waiting.
	go func() {
		time.Sleep(20 * time.Millisecond)
		f2.extract(t, 1, extracted)
	}()

	// The raw body S0 submits is deliberately different from the extracted text,
	// so a pass-through would be visible.
	v, err := cli.Evaluate(context.Background(), model.InterceptRequest{
		Body: []byte("RAW PDF BYTES, NOT TEXT"),
	})
	if err != nil {
		t.Fatalf("Evaluate: %v", err)
	}
	if v.Action != model.ActionAllow {
		t.Fatalf("action = %q, want allow", v.Action)
	}

	got := eval.got.Load()
	if got == nil {
		t.Fatal("evaluator was never called")
	}
	if string(got.Body) != extracted {
		t.Fatalf("evaluator body = %q, want the extracted text %q", got.Body, extracted)
	}
	if len(got.PromptSpans) != 1 {
		t.Fatalf("PromptSpans = %+v, want one span covering the body", got.PromptSpans)
	}
	if sp := got.PromptSpans[0]; sp.Offset != 0 || sp.Len != len(extracted) {
		t.Fatalf("span = %+v, want {0 %d}", sp, len(extracted))
	}
}

// TestSHMExtractionFailureEvaluatesEmptyBody pins the contract for a request S2
// could not extract: S1 still evaluates (with nothing), rather than hanging.
func TestSHMExtractionFailureEvaluatesEmptyBody(t *testing.T) {
	dir := shortTempDir(t)
	f2 := newFakeS2(t, dir)
	cfg := shmExtractionConfig(t, f2, dir)

	eval := &capturingEval{}
	srv, err := serveSHM(cfg, eval)
	if err != nil {
		t.Fatalf("serveSHM: %v", err)
	}
	defer srv.Close()

	cli, err := newSHMClient(cfg)
	if err != nil {
		t.Fatalf("newSHMClient: %v", err)
	}
	defer cli.Close()

	go func() {
		time.Sleep(20 * time.Millisecond)
		// No output file: extraction failed.
		f2.post(t, 1, pfstatus.StatusExtractFailed, 0, 0)
	}()

	if _, err := cli.Evaluate(context.Background(), model.InterceptRequest{
		Body: []byte("unparseable"),
	}); err != nil {
		t.Fatalf("Evaluate: %v", err)
	}

	got := eval.got.Load()
	if got == nil {
		t.Fatal("evaluator was never called")
	}
	if len(got.Body) != 0 {
		t.Fatalf("body = %q, want empty on extraction failure", got.Body)
	}
}

// TestSHMBlocksWhenS2Silent pins fail-closed: if S2 never reports, S1 must not
// allow the request through on an unexamined body.
func TestSHMBlocksWhenS2Silent(t *testing.T) {
	dir := shortTempDir(t)
	f2 := newFakeS2(t, dir)
	cfg := shmExtractionConfig(t, f2, dir)
	cfg.CallTimeoutMS = 300 // S2 stays silent; don't wait 3s for it

	srv, err := serveSHM(cfg, fakeEval{}) // would ALLOW if it were reached
	if err != nil {
		t.Fatalf("serveSHM: %v", err)
	}
	defer srv.Close()

	cli, err := newSHMClient(cfg)
	if err != nil {
		t.Fatalf("newSHMClient: %v", err)
	}
	defer cli.Close()

	v, err := cli.Evaluate(context.Background(), model.InterceptRequest{Body: []byte("x")})
	if err != nil {
		return // a transport-level failure is also fail-closed
	}
	if v.Action != model.ActionBlock {
		t.Fatalf("action = %q, want block when S2 never completes", v.Action)
	}
}

// TestSHMMultiFileWaitsForEveryFile is the multi-file contract: one intercept
// carrying N attachments becomes N pf_data entries, and S1 must fold in every
// extraction before answering once. A verdict decided on a subset would let a
// later file through uninspected.
func TestSHMMultiFileWaitsForEveryFile(t *testing.T) {
	dir := shortTempDir(t)
	f2 := newFakeS2(t, dir)
	cfg := shmExtractionConfig(t, f2, dir)

	eval := &capturingEval{}
	srv, err := serveSHM(cfg, eval)
	if err != nil {
		t.Fatalf("serveSHM: %v", err)
	}
	defer srv.Close()

	cli, err := newSHMClient(cfg)
	if err != nil {
		t.Fatalf("newSHMClient: %v", err)
	}
	defer cli.Close()

	files := [][]byte{
		[]byte("%PDF-1.7 first"),
		[]byte("%PDF-1.7 second"),
		[]byte("%PDF-1.7 third"),
	}
	body, refs := inlineBody(t, files)

	// Text unique to each file, so a missing one is identifiable rather than
	// just changing a byte count.
	extracted := []string{
		"TEXT-FROM-FILE-ONE",
		"TEXT-FROM-FILE-TWO",
		"TEXT-FROM-FILE-THREE",
	}

	// Complete out of order, and stagger the last one well past the others, so
	// the test fails if S1 answers as soon as the first completion lands.
	go func() {
		time.Sleep(20 * time.Millisecond)
		f2.extract(t, 2, extracted[1])
		f2.extract(t, 1, extracted[0])
		time.Sleep(120 * time.Millisecond)
		f2.extract(t, 3, extracted[2])
	}()

	if _, err := cli.Evaluate(context.Background(), model.InterceptRequest{
		Body:        body,
		Attachments: refs,
	}); err != nil {
		t.Fatalf("Evaluate: %v", err)
	}

	got := eval.got.Load()
	if got == nil {
		t.Fatal("evaluator was never called")
	}
	for i, want := range extracted {
		if !bytes.Contains(got.Body, []byte(want)) {
			t.Errorf("file %d missing from evaluated body: S1 answered without %q",
				i+1, want)
		}
	}
	// One span per extracted file.
	if len(got.PromptSpans) != len(files) {
		t.Fatalf("PromptSpans = %d, want %d (one per file)", len(got.PromptSpans), len(files))
	}
	// Each span must actually select its own text.
	for _, sp := range got.PromptSpans {
		if sp.Offset < 0 || sp.End() > len(got.Body) {
			t.Fatalf("span %+v outside body (%d bytes)", sp, len(got.Body))
		}
	}
}

// TestSHMMultiFileBlocksWhenOneFileNeverCompletes pins fail-closed on a subset:
// two of three files extract, the third is never reported, so the request must
// not be allowed on the strength of the two that finished.
func TestSHMMultiFileBlocksWhenOneFileNeverCompletes(t *testing.T) {
	dir := shortTempDir(t)
	f2 := newFakeS2(t, dir)
	cfg := shmExtractionConfig(t, f2, dir)
	cfg.CallTimeoutMS = 300 // don't wait the full timeout for the missing file

	srv, err := serveSHM(cfg, fakeEval{}) // would ALLOW if it were reached
	if err != nil {
		t.Fatalf("serveSHM: %v", err)
	}
	defer srv.Close()

	cli, err := newSHMClient(cfg)
	if err != nil {
		t.Fatalf("newSHMClient: %v", err)
	}
	defer cli.Close()

	body, refs := inlineBody(t, [][]byte{
		[]byte("file one"), []byte("file two"), []byte("file three"),
	})

	go func() {
		time.Sleep(20 * time.Millisecond)
		f2.extract(t, 1, "ONE")
		f2.extract(t, 2, "TWO")
		// request 3 is never completed.
	}()

	v, err := cli.Evaluate(context.Background(), model.InterceptRequest{
		Body: body, Attachments: refs,
	})
	if err != nil {
		return // transport-level failure is also fail-closed
	}
	if v.Action != model.ActionBlock {
		t.Fatalf("action = %q, want block when one file never completed", v.Action)
	}
}

// TestSHMMultiFilePartialExtractionStillEvaluates covers a file S2 could not
// parse: that file contributes no text, but the others must still be inspected
// rather than the whole request failing.
func TestSHMMultiFilePartialExtractionStillEvaluates(t *testing.T) {
	dir := shortTempDir(t)
	f2 := newFakeS2(t, dir)
	cfg := shmExtractionConfig(t, f2, dir)

	eval := &capturingEval{}
	srv, err := serveSHM(cfg, eval)
	if err != nil {
		t.Fatalf("serveSHM: %v", err)
	}
	defer srv.Close()

	cli, err := newSHMClient(cfg)
	if err != nil {
		t.Fatalf("newSHMClient: %v", err)
	}
	defer cli.Close()

	body, refs := inlineBody(t, [][]byte{[]byte("good"), []byte("corrupt")})

	go func() {
		time.Sleep(20 * time.Millisecond)
		f2.extract(t, 1, "GOOD-FILE-TEXT")
		// File 2 is unparseable: reported, but no output file.
		f2.post(t, 2, pfstatus.StatusExtractFailed, 0, 0)
	}()

	if _, err := cli.Evaluate(context.Background(), model.InterceptRequest{
		Body: body, Attachments: refs,
	}); err != nil {
		t.Fatalf("Evaluate: %v", err)
	}

	got := eval.got.Load()
	if got == nil {
		t.Fatal("evaluator was never called")
	}
	if !bytes.Contains(got.Body, []byte("GOOD-FILE-TEXT")) {
		t.Fatal("the file that did extract was not inspected")
	}
	if len(got.PromptSpans) != 1 {
		t.Fatalf("PromptSpans = %d, want 1 (only the file that extracted)",
			len(got.PromptSpans))
	}
}

// TestSHMPooledConnNotPoisonedByFinishedCall pins connection ownership: once a
// call finishes, its cancellation watchdog must not touch the connection again.
//
// The watchdog expires the socket deadline to unblock a read that outlived its
// context. Each call's context is the per-call timeout context, cancelled the
// instant the call returns — microseconds after the watchdog is told to stand
// down, so both its channels close together and it can take either arm. If it
// takes the cancel arm it expires a connection that is already back in the pool,
// which fails whichever request picked that connection up next: an
// i/o timeout after microseconds against a multi-second budget, reported to the
// caller as a block.
//
// Many concurrent callers over the pool keep connections recycling so the window
// is hit rather than merely existing.
func TestSHMPooledConnNotPoisonedByFinishedCall(t *testing.T) {
	cfg := shmTestConfig(t)
	cfg.CallTimeoutMS = 2000 // generous: a timeout here means poisoning, not slowness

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

	// Capped below the ring's capacity: nothing consumes pf_data here, so read_pos
	// never advances and further submits would legitimately fail as ring-full,
	// which would look like the defect under test.
	calls := int(cli.(*shmClient).ring.Capacity()) - 8

	errs := make(chan error, calls)
	var wg sync.WaitGroup
	for i := 0; i < calls; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			v, err := cli.Evaluate(context.Background(), model.InterceptRequest{
				Body: []byte("hello"),
			})
			switch {
			case err != nil:
				errs <- err
			case v.Action != model.ActionAllow:
				errs <- fmt.Errorf("action = %q, want allow", v.Action)
			}
		}()
	}
	wg.Wait()
	close(errs)

	n := 0
	for err := range errs {
		if n == 0 {
			t.Errorf("uncancelled request failed: %v", err)
		}
		n++
	}
	if n > 0 {
		t.Fatalf("%d of %d uncancelled requests failed", n, calls)
	}
}

// TestStatusHubNilWithoutOutputPath documents the transport-only mode: with no
// OutputPath there is no hub, and S1 does not wait for S2.
func TestStatusHubNilWithoutOutputPath(t *testing.T) {
	cfg := shmTestConfig(t) // no OutputPath
	srv, err := serveSHM(cfg, fakeEval{})
	if err != nil {
		t.Fatalf("serveSHM: %v", err)
	}
	defer srv.Close()

	s, ok := srv.(*shmServer)
	if !ok {
		t.Fatalf("serveSHM returned %T, want *shmServer", srv)
	}
	if s.hub != nil {
		t.Fatal("hub should be nil when output_path is unset")
	}
}

// TestStatusHubDemuxesByRequestID is the reason a single poller exists: Poll
// drains every slot, so completions must be routed to the right waiter.
func TestStatusHubDemuxesByRequestID(t *testing.T) {
	dir := shortTempDir(t)
	f2 := newFakeS2(t, dir)
	hub := newStatusHub(f2.statusPath, f2.outputDir)
	defer hub.Close()

	// Post out of order, and before anyone waits, to cover the pending path.
	f2.extract(t, 7, "seven")
	f2.extract(t, 3, "three")

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	for _, id := range []uint64{3, 7} {
		c, err := hub.wait(ctx, id)
		if err != nil {
			t.Fatalf("wait(%d): %v", id, err)
		}
		if c.RequestID != id {
			t.Fatalf("wait(%d) returned completion for %d", id, c.RequestID)
		}
	}
}

// TestStatusHubStopTEFlag covers the partial-extraction signal crossing the
// ring: S2 sets bit 0 when it truncated the content.
func TestStatusHubStopTEFlag(t *testing.T) {
	dir := shortTempDir(t)
	f2 := newFakeS2(t, dir)
	hub := newStatusHub(f2.statusPath, f2.outputDir)
	defer hub.Close()

	f2.post(t, 1, pfstatus.StatusPassed, 10, pfstatus.FlagStopTE)

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	c, err := hub.wait(ctx, 1)
	if err != nil {
		t.Fatalf("wait: %v", err)
	}
	if !c.StopTE() {
		t.Fatalf("StopTE() = false, want true (flags=%#x)", c.Flags)
	}
}

// TestStatusHubWaitRespectsContext ensures a silent S2 cannot park a waiter.
func TestStatusHubWaitRespectsContext(t *testing.T) {
	dir := shortTempDir(t)
	f2 := newFakeS2(t, dir)
	hub := newStatusHub(f2.statusPath, f2.outputDir)
	defer hub.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()

	start := time.Now()
	if _, err := hub.wait(ctx, 99); err == nil {
		t.Fatal("wait returned nil error for a request S2 never completed")
	}
	if d := time.Since(start); d > time.Second {
		t.Fatalf("wait took %v, should have honored the 100ms deadline", d)
	}
}

// TestStatusHubMissingStatusFile covers S1 starting before S2 has created the
// ring: the hub must keep retrying rather than failing permanently.
func TestStatusHubMissingStatusFile(t *testing.T) {
	dir := shortTempDir(t)
	statusPath := filepath.Join(dir, "not-yet")
	outputDir := filepath.Join(dir, "output")
	if err := os.MkdirAll(outputDir, 0o700); err != nil {
		t.Fatal(err)
	}

	hub := newStatusHub(statusPath, outputDir)
	defer hub.Close()

	// Nothing to open yet.
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	if _, err := hub.wait(ctx, 1); err == nil {
		t.Fatal("expected timeout while the status ring is absent")
	}
	cancel()

	// S2 appears; the hub's next tick must pick it up.
	f2 := &fakeS2{
		statusPath: statusPath,
		outputDir:  outputDir,
		slots:      fs2Slots,
	}
	f2.create(t)
	f2.extract(t, 1, "late but present")

	ctx2, cancel2 := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel2()
	if _, err := hub.wait(ctx2, 1); err != nil {
		t.Fatalf("wait after S2 appeared: %v", err)
	}
}

// pollUntil polls cond until it holds, and fails the test if it never does.
// Used for hub state the poll loop reaches on its own schedule.
func pollUntil(t *testing.T, what string, timeout time.Duration, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out after %v waiting for %s", timeout, what)
		}
		time.Sleep(time.Millisecond)
	}
}

func (h *statusHub) pendingLen() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.pending)
}

// TestFoldExtractedPreSizesBody pins the pre-sizing: every extracted length is
// known before the first span is recorded, so a capacity above the final length
// means append reallocated and memmoved bytes that were already in the right
// place. The second phase covers a body S0 had already parsed text into, which
// the fold must preserve rather than replace.
func TestFoldExtractedPreSizesBody(t *testing.T) {
	newResults := func() []extractResult {
		return []extractResult{
			{body: []byte("0123456789")},
			{body: nil}, // reported by S2, but no text — contributes no span
			{body: []byte("abcdefghij")},
			{body: []byte("ABCDEFGHIJ")},
		}
	}
	const wantBody = "0123456789abcdefghijABCDEFGHIJ"

	var ir model.InterceptRequest
	total := foldExtracted(&ir, newResults())
	if total != len(wantBody) {
		t.Fatalf("total = %d, want %d", total, len(wantBody))
	}
	if string(ir.Body) != wantBody {
		t.Fatalf("ir.Body = %q, want %q", ir.Body, wantBody)
	}
	if cap(ir.Body) != len(ir.Body) {
		t.Fatalf("cap(ir.Body) = %d, len = %d: the body was grown by append instead of "+
			"sized from the known total", cap(ir.Body), len(ir.Body))
	}
	// One span per non-empty body, each selecting its own text.
	if len(ir.PromptSpans) != 3 {
		t.Fatalf("PromptSpans = %+v, want one per non-empty body", ir.PromptSpans)
	}
	for i, want := range []string{"0123456789", "abcdefghij", "ABCDEFGHIJ"} {
		sp := ir.PromptSpans[i]
		if got := string(ir.Body[sp.Offset:sp.End()]); got != want {
			t.Errorf("span %d selects %q, want %q", i, got, want)
		}
	}

	prefixed := model.InterceptRequest{Body: []byte("FROM-S0:")}
	total = foldExtracted(&prefixed, newResults())
	if string(prefixed.Body) != "FROM-S0:"+wantBody {
		t.Fatalf("ir.Body = %q, want the S0 text followed by the extracted text", prefixed.Body)
	}
	if cap(prefixed.Body) != len("FROM-S0:")+total {
		t.Fatalf("cap(ir.Body) = %d, want %d", cap(prefixed.Body), len("FROM-S0:")+total)
	}
	if sp := prefixed.PromptSpans[0]; sp.Offset != len("FROM-S0:") {
		t.Fatalf("first span at offset %d, want %d: spans must index the whole body",
			sp.Offset, len("FROM-S0:"))
	}
}

// TestFoldExtractedReleasesResultBodies pins the halving of peak footprint: while
// both the result slice and ir.Body reference the text, every extracted byte is
// live twice, and extraction output is admitted after the inflight limiter has
// already let the request through.
func TestFoldExtractedReleasesResultBodies(t *testing.T) {
	results := []extractResult{
		{body: []byte("first file text")},
		{body: []byte("second file text")},
	}
	var ir model.InterceptRequest
	foldExtracted(&ir, results)

	if string(ir.Body) != "first file textsecond file text" {
		t.Fatalf("ir.Body = %q", ir.Body)
	}
	for i, r := range results {
		if r.body != nil {
			t.Errorf("results[%d] still references %d extracted bytes after the fold: "+
				"they are live twice until the caller drops the slice", i, len(r.body))
		}
	}
}

// TestInterceptIDMatchesSprintf pins the ID format across the change away from
// fmt.Sprintf: the intercept ID is what every log line and every downstream
// record is keyed by, so the cheaper formatting has to be byte-identical.
func TestInterceptIDMatchesSprintf(t *testing.T) {
	for _, id := range []uint64{0, 1, 9, 10, 255, 256, 1 << 40, ^uint64(0)} {
		if got, want := interceptID(id), fmt.Sprintf("pf-%d", id); got != want {
			t.Errorf("interceptID(%d) = %q, want %q", id, got, want)
		}
	}
}

// TestStatusHubReadOutputRejectsOversizeOutput pins the absolute ceiling.
// Extraction output enters the process after admission, so neither
// max_body_bytes nor the inflight limiter bounds it; the ceiling is the only
// thing standing between a wrong output_size and an unbounded read.
func TestStatusHubReadOutputRejectsOversizeOutput(t *testing.T) {
	dir := shortTempDir(t)
	f2 := newFakeS2(t, dir)
	hub := newStatusHub(f2.statusPath, f2.outputDir)
	defer hub.Close()

	const id = 9
	f, err := os.Create(filepath.Join(f2.outputDir, itoa(id)+".txt"))
	if err != nil {
		t.Fatal(err)
	}
	// Sparse: the ceiling is decided from the file's length before any byte is
	// read, so no 100 MB has to exist for the test to be honest.
	if err := f.Truncate(maxOutputBytes + 1); err != nil {
		f.Close()
		t.Fatal(err)
	}
	f.Close()

	c := pfstatus.Completion{
		RequestID:  id,
		Status:     pfstatus.StatusPassed,
		OutputSize: maxOutputBytes + 1,
	}
	body, err := hub.readOutput(c)
	if err == nil {
		t.Fatalf("readOutput returned %d bytes for a file past the %d-byte ceiling",
			len(body), int64(maxOutputBytes))
	}
}

// TestStatusHubReadOutputRejectsSizeMismatch pins the per-request bound. S1
// cannot tell a short file from a complete one by content, so a length that
// disagrees with what S2 reported must fail closed rather than be inspected and
// reported on as if the whole document had been seen.
func TestStatusHubReadOutputRejectsSizeMismatch(t *testing.T) {
	dir := shortTempDir(t)
	f2 := newFakeS2(t, dir)
	hub := newStatusHub(f2.statusPath, f2.outputDir)
	defer hub.Close()

	const id = 5
	text := []byte("considerably more text than S2 said it wrote")
	if err := os.WriteFile(filepath.Join(f2.outputDir, itoa(id)+".txt"), text, 0o600); err != nil {
		t.Fatal(err)
	}

	c := pfstatus.Completion{RequestID: id, Status: pfstatus.StatusPassed, OutputSize: 4}
	if body, err := hub.readOutput(c); err == nil {
		t.Fatalf("readOutput returned %d bytes for a file S2 said was %d bytes",
			len(body), c.OutputSize)
	}

	// The honest case must still read, or the bound would just break extraction.
	c.OutputSize = uint64(len(text))
	body, err := hub.readOutput(c)
	if err != nil {
		t.Fatalf("readOutput rejected a file matching its reported size: %v", err)
	}
	if !bytes.Equal(body, text) {
		t.Fatalf("readOutput = %q, want %q", body, text)
	}
}

// TestStatusHubEvictsAbandonedPending pins the TTL. Completions stranded by a
// timed-out batch have no future claimant, and without eviction 1024 of them
// fill the map permanently — after which every early arrival is dropped and
// every request S2 answered before S1 waited blocks for the full call timeout
// and then fails closed.
func TestStatusHubEvictsAbandonedPending(t *testing.T) {
	restore := pendingTTL
	pendingTTL = 100 * time.Millisecond
	t.Cleanup(func() { pendingTTL = restore })

	dir := shortTempDir(t)
	f2 := newFakeS2(t, dir)
	hub := newStatusHub(f2.statusPath, f2.outputDir)
	defer hub.Close()

	// Nobody ever waits for 42: its caller gave up, or a sibling in its batch did.
	f2.extract(t, 42, "abandoned")

	// It has to reach pending first, or an eviction assertion would also pass on a
	// hub that never saw the completion at all.
	pollUntil(t, "the abandoned completion to land in pending", 2*time.Second,
		func() bool { return hub.pendingLen() == 1 })
	pollUntil(t, "the abandoned completion to be evicted", 2*time.Second,
		func() bool { return hub.pendingLen() == 0 })

	// Eviction must not have cost the hub its normal early-arrival path.
	f2.extract(t, 43, "still delivered")
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if _, err := hub.wait(ctx, 43); err != nil {
		t.Fatalf("wait after eviction: %v", err)
	}
}

// TestStatusHubTimeoutDoesNotLoseDeliveredCompletion covers the handoff race: a
// waiter that times out at the moment drain delivers into its buffered channel
// is the only party that can receive from that channel, so failing to look for
// the value loses a completion S2 really did post — and with it the request's
// only chance of being inspected.
func TestStatusHubTimeoutDoesNotLoseDeliveredCompletion(t *testing.T) {
	dir := shortTempDir(t)
	f2 := newFakeS2(t, dir)
	hub := newStatusHub(f2.statusPath, f2.outputDir)
	defer hub.Close()

	const id = 77
	ctx, cancel := context.WithCancel(context.Background())
	type outcome struct {
		c   pfstatus.Completion
		err error
	}
	done := make(chan outcome, 1)
	go func() {
		c, err := hub.wait(ctx, id)
		done <- outcome{c, err}
	}()
	pollUntil(t, "the waiter to register", 2*time.Second, func() bool {
		hub.mu.Lock()
		defer hub.mu.Unlock()
		_, ok := hub.waiters[id]
		return ok
	})

	// Reproduce the interleaving exactly. wait's deregistration needs h.mu, so
	// holding it parks the waiter after its select has already committed to the
	// context arm; the send then lands in a channel nobody else can drain. This is
	// byte for byte what drain does, under the same lock.
	hub.mu.Lock()
	ch := hub.waiters[id]
	delete(hub.waiters, id)
	cancel()
	time.Sleep(50 * time.Millisecond)
	ch <- pfstatus.Completion{RequestID: id, Status: pfstatus.StatusPassed, OutputSize: 3}
	hub.mu.Unlock()

	got := <-done
	if got.err != nil {
		t.Fatalf("wait returned %v, dropping a completion already delivered to its channel", got.err)
	}
	if got.c.RequestID != id {
		t.Fatalf("completion = %+v, want request %d", got.c, id)
	}
}

// TestStatusHubWaitFailsClosedOnClosedWaiterChannel covers hub shutdown: Close
// closes the waiter channels, and a receive from a closed channel yields
// Completion{} whose Status is 0 — which is StatusPassed. Without the ok check
// the caller reads a shut-down hub as a successful extraction and only fails
// closed by accident, when the output file happens not to be readable.
func TestStatusHubWaitFailsClosedOnClosedWaiterChannel(t *testing.T) {
	dir := shortTempDir(t)
	f2 := newFakeS2(t, dir)
	hub := newStatusHub(f2.statusPath, f2.outputDir)
	defer hub.Close()

	const id = 88
	type outcome struct {
		c   pfstatus.Completion
		err error
	}
	done := make(chan outcome, 1)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	go func() {
		c, err := hub.wait(ctx, id)
		done <- outcome{c, err}
	}()
	pollUntil(t, "the waiter to register", 2*time.Second, func() bool {
		hub.mu.Lock()
		defer hub.mu.Unlock()
		_, ok := hub.waiters[id]
		return ok
	})

	// Just the channel-closing step of Close, so the receive resolves on the
	// waiter channel rather than on h.closing.
	hub.mu.Lock()
	ch := hub.waiters[id]
	delete(hub.waiters, id)
	close(ch)
	hub.mu.Unlock()

	got := <-done
	if got.err == nil {
		t.Fatalf("wait returned %+v with a nil error from a closed channel: status %d is "+
			"StatusPassed, so the caller would proceed as if extraction succeeded",
			got.c, got.c.Status)
	}
}

// TestStatusHubReaderDoesNotBlockWaitersWhileS2IsDown pins that the status ring
// is opened outside h.mu. S2 creating the region after S1 starts is normal, so
// the open is retried every 2 ms; held under the mutex, each failing attempt
// serialises every wait() and every deregistration behind it.
func TestStatusHubReaderDoesNotBlockWaitersWhileS2IsDown(t *testing.T) {
	dir := shortTempDir(t)
	outputDir := filepath.Join(dir, "output")
	if err := os.MkdirAll(outputDir, 0o700); err != nil {
		t.Fatal(err)
	}

	// S2 is down, and finding that out is not free: open + stat + mmap against a
	// loaded host. 200 ms stands in for it so the effect is measurable.
	restore := openStatusReader
	openStatusReader = func(string) (*pfstatus.StatusReader, error) {
		time.Sleep(200 * time.Millisecond)
		return nil, errors.New("s2 not up")
	}
	t.Cleanup(func() { openStatusReader = restore })

	hub := newStatusHub(filepath.Join(dir, "not-yet"), outputDir)
	defer hub.Close()
	time.Sleep(20 * time.Millisecond) // let the poll loop enter the open

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	start := time.Now()
	if _, err := hub.wait(ctx, 1); err == nil {
		t.Fatal("wait succeeded with no status ring")
	}
	if d := time.Since(start); d > 150*time.Millisecond {
		t.Fatalf("wait took %v to honour a 20ms deadline: it was blocked on h.mu while "+
			"reader() held it across the open", d)
	}
}
