package transport

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"time"

	"github.com/promptfence/s0/pfstatus"
)

// statusHub is S1's side of the S2 -> S1 edge. One goroutine polls the
// pf_status ring and hands each completion to whoever is waiting on that
// request ID.
//
// A single poller is required, not a nicety: pfstatus.Poll drains every
// unread slot and advances read_pos, so two callers racing on the same
// reader would consume each other's completions.
type statusHub struct {
	statusPath string
	outputPath string

	mu      sync.Mutex
	sr      *pfstatus.StatusReader
	waiters map[uint64]chan pfstatus.Completion
	// pending holds completions that landed before anyone waited on them.
	// S2 can finish and post before S1 has read the submit off the control
	// socket, so dropping early arrivals would hang that request.
	pending map[uint64]pendingCompletion
	closed  bool

	closing   chan struct{}
	closeOnce sync.Once
	wg        sync.WaitGroup
}

// pendingCompletion is an early arrival plus the time it was observed, so an
// entry no waiter ever claims can be evicted instead of occupying a slot in the
// bounded map for the life of the process.
type pendingCompletion struct {
	c  pfstatus.Completion
	at time.Time
}

const (
	// statusPollInterval is how often the hub drains the ring. S2 posts one
	// 64-byte record per request; 2 ms keeps added latency well under the
	// millisecond-scale noise of an extraction.
	statusPollInterval = 2 * time.Millisecond

	// maxPendingCompletions bounds the early-arrival map so a request whose
	// waiter never shows up (client vanished mid-call) cannot grow it without
	// limit. It is the second line of defence behind pendingTTL: the TTL is what
	// keeps the map from filling up, the cap is what holds if the TTL is ever
	// misconfigured.
	maxPendingCompletions = 1024

	// maxOutputBytes is the absolute ceiling on one extracted output file. It
	// matches S2's own max_content_size (100 MB in s2-pfdemo.yaml), which is the
	// largest output S2 will produce: a file above it means the reported size or
	// the file itself is wrong, and reading it would put unbounded bytes into a
	// process whose memory bound is max_inflight x max_body_bytes. Extraction
	// output enters after admission, so neither the limiter nor max_body_bytes
	// covers it and this is the only bound it has.
	maxOutputBytes = 100 << 20
)

// pendingTTL is how long an early arrival is held for a waiter that has not
// appeared yet. A waiter can only arrive while its caller's call is still in
// flight, so anything older than the call timeout (call_timeout_ms, 30 s as
// shipped) has no possible claimant; twice that leaves room for a longer
// configured timeout. Without eviction, completions stranded by a timed-out
// batch accumulate until the map hits maxPendingCompletions, after which every
// future early arrival is dropped and every request S2 answered early blocks
// for the full call timeout and then fails closed.
//
// Var (not const) so tests can shrink it.
var pendingTTL = 60 * time.Second

// openStatusReader opens the pf_status region. Var (not const) so tests can
// substitute a slow or failing open, which is what S2 being down looks like.
var openStatusReader = pfstatus.Open

var errHubClosed = errors.New("shm: status hub closed")

func newStatusHub(statusPath, outputPath string) *statusHub {
	h := &statusHub{
		statusPath: statusPath,
		outputPath: outputPath,
		waiters:    make(map[uint64]chan pfstatus.Completion),
		pending:    make(map[uint64]pendingCompletion),
		closing:    make(chan struct{}),
	}
	h.wg.Add(1)
	go h.pollLoop()
	return h
}

// reader opens the status ring on first successful attempt. S2 creates the
// region, so S1 starting first is normal and must not be an error — the next
// tick retries.
func (h *statusHub) reader() *pfstatus.StatusReader {
	h.mu.Lock()
	sr, closed := h.sr, h.closed
	h.mu.Unlock()
	if sr != nil || closed {
		return sr
	}

	// The open (open + stat + mmap) runs outside h.mu deliberately. Once S2 is up
	// this happens once, but while S2 is down it is a failing syscall on every
	// 2 ms tick, and holding the mutex across it would put every wait() and every
	// unregister() behind a syscall we expect to fail.
	opened, err := openStatusReader(h.statusPath)
	if err != nil {
		return nil // S2 not up yet
	}

	h.mu.Lock()
	defer h.mu.Unlock()
	// Another caller may have installed a reader, or Close may have run, while we
	// were in the open. First success still wins; our mapping is surplus and is
	// unmapped rather than leaked.
	if h.sr != nil || h.closed {
		_ = opened.Close()
		return h.sr
	}
	h.sr = opened
	return opened
}

func (h *statusHub) pollLoop() {
	defer h.wg.Done()
	t := time.NewTicker(statusPollInterval)
	defer t.Stop()
	for {
		select {
		case <-h.closing:
			return
		case <-t.C:
			h.drain()
		}
	}
}

func (h *statusHub) drain() {
	sr := h.reader()
	if sr == nil {
		return
	}
	completions, err := sr.Poll()
	if err != nil {
		return
	}

	h.mu.Lock()
	defer h.mu.Unlock()

	// Eviction runs on every tick, not only when there is something to deliver: a
	// hub whose pending map has filled with abandoned completions stops accepting
	// new early arrivals, so there may be no further traffic to piggyback the
	// cleanup on — which is exactly the state that has to be recoverable.
	now := time.Now()
	for id, p := range h.pending {
		if now.Sub(p.at) > pendingTTL {
			delete(h.pending, id)
		}
	}

	for _, c := range completions {
		if ch, ok := h.waiters[c.RequestID]; ok {
			ch <- c // buffered (cap 1); the waiter is the only receiver
			delete(h.waiters, c.RequestID)
			continue
		}
		if len(h.pending) < maxPendingCompletions {
			h.pending[c.RequestID] = pendingCompletion{c: c, at: now}
		}
	}
}

// wait blocks until S2 posts a completion for id, ctx expires, or the hub
// closes.
func (h *statusHub) wait(ctx context.Context, id uint64) (pfstatus.Completion, error) {
	h.mu.Lock()
	if h.closed {
		h.mu.Unlock()
		return pfstatus.Completion{}, errHubClosed
	}
	if p, ok := h.pending[id]; ok {
		delete(h.pending, id)
		h.mu.Unlock()
		return p.c, nil
	}
	ch := make(chan pfstatus.Completion, 1)
	h.waiters[id] = ch
	h.mu.Unlock()

	// unregister deregisters this waiter and reports a completion drain handed
	// over in the window between our select waking and the map entry being
	// removed. Looking is required, not defensive: drain sends under h.mu and only
	// then drops the waiter, so a completion delivered into our buffered channel
	// just as we timed out would otherwise be lost — nobody else can receive from
	// this channel, and S2's output file for it would never be read.
	//
	// Taking h.mu here is also what makes the check race-free: once we have
	// deleted the entry under the lock, drain can no longer find us, so any send
	// it was going to make has already happened.
	unregister := func() (pfstatus.Completion, bool) {
		h.mu.Lock()
		delete(h.waiters, id)
		h.mu.Unlock()
		select {
		case c, ok := <-ch:
			return c, ok
		default:
			return pfstatus.Completion{}, false
		}
	}

	select {
	case c, ok := <-ch:
		if !ok {
			// Close closes the waiter channels, and a receive from a closed channel
			// yields Completion{} — whose Status is 0, which is StatusPassed. Without
			// this check the caller would read a shut-down hub as a successful
			// extraction and only fail closed by accident, when the output file read
			// happened to error.
			return pfstatus.Completion{}, errHubClosed
		}
		return c, nil
	case <-ctx.Done():
		if c, ok := unregister(); ok {
			return c, nil
		}
		return pfstatus.Completion{}, ctx.Err()
	case <-h.closing:
		if c, ok := unregister(); ok {
			return c, nil
		}
		return pfstatus.Completion{}, errHubClosed
	}
}

// readOutput reads the extracted text S2 wrote for c.RequestID.
//
// The size is established before any bytes are read, because os.ReadFile would
// already have the whole file on the heap by the time we could look at it. Two
// bounds apply. S2's reported output_size is the tighter one, but it crosses
// shared memory, so it is checked against the absolute maxOutputBytes ceiling
// first rather than trusted on its own. And a file whose length disagrees with
// what S2 said it wrote is a fault in its own right — S1 cannot tell a partial
// file from a complete one by content, so it must not inspect one and report a
// verdict as if the whole document had been seen.
func (h *statusHub) readOutput(c pfstatus.Completion) ([]byte, error) {
	name := strconv.FormatUint(c.RequestID, 10) + ".txt"
	f, err := os.Open(filepath.Join(h.outputPath, name))
	if err != nil {
		return nil, err
	}
	defer f.Close()

	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	size := fi.Size()
	if size < 0 || size > maxOutputBytes {
		return nil, fmt.Errorf("shm: extraction output for %d is %d bytes, over the %d-byte ceiling",
			c.RequestID, size, int64(maxOutputBytes))
	}
	if c.OutputSize > maxOutputBytes {
		return nil, fmt.Errorf("shm: s2 reported %d output bytes for %d, over the %d-byte ceiling",
			c.OutputSize, c.RequestID, int64(maxOutputBytes))
	}
	// stop_te means S2 stopped writing part-way, so output_size is only an upper
	// bound on what reached the file; without it the two must agree exactly.
	if (c.StopTE() && uint64(size) > c.OutputSize) || (!c.StopTE() && uint64(size) != c.OutputSize) {
		return nil, fmt.Errorf("shm: extraction output for %d is %d bytes, s2 reported %d",
			c.RequestID, size, c.OutputSize)
	}

	buf := make([]byte, size)
	if _, err := io.ReadFull(f, buf); err != nil {
		return nil, fmt.Errorf("shm: read extraction output for %d: %w", c.RequestID, err)
	}
	return buf, nil
}

func (h *statusHub) Close() error {
	var err error
	h.closeOnce.Do(func() {
		close(h.closing)
		h.wg.Wait()

		h.mu.Lock()
		h.closed = true
		for id, ch := range h.waiters {
			close(ch)
			delete(h.waiters, id)
		}
		if h.sr != nil {
			err = h.sr.Close()
			h.sr = nil
		}
		h.mu.Unlock()
	})
	return err
}
