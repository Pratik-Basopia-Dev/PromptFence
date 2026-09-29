package pfdata

import (
	"path/filepath"
	"sync/atomic"
	"testing"
)

// consumer stands in for S2's side of the header: it advances read_pos and
// publishes the reclaim barrier the same way the C++ reader and worker pool do.
type consumer struct {
	r *Ring
}

func (c consumer) setReadPos(v uint64) {
	atomic.StoreUint64((*uint64)(ptrAt(c.r.buf, 64)), v)
}

// reclaim publishes "every request below pos is finished with".
func (c consumer) reclaim(pos uint64) {
	atomic.StoreUint64((*uint64)(ptrAt(c.r.buf, 136)), pos)
}

// drainAll marks everything submitted so far as fully consumed.
func (c consumer) drainAll() {
	wp := c.r.WritePos()
	c.setReadPos(wp)
	c.reclaim(wp)
}

func newRing(t *testing.T, size int64) *Ring {
	t.Helper()
	r, err := OpenOrCreate(filepath.Join(t.TempDir(), "pf-data"), size)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { r.Close() })
	return r
}

// TestSubmitSurvivesCumulativeTrafficOnceReclaimed is the C1 regression. Before
// the reclaim barrier the data region was a one-shot bump allocator: with the
// consumer draining after every single submit — nothing ever outstanding — a
// 4 MiB region accepted 1022 submits of 4 KiB and then failed permanently. The
// region must instead be reusable indefinitely.
func TestSubmitSurvivesCumulativeTrafficOnceReclaimed(t *testing.T) {
	r := newRing(t, 4<<20)
	c := consumer{r}
	payload := make([]byte, 4096)

	// Far more cumulative bytes than the region holds: 10000 x 4 KiB = 40 MiB
	// through a 4 MiB region. A forward-only allocator dies at ~1022.
	for i := 0; i < 10000; i++ {
		if err := r.Submit(uint64(i+1), payload, nil, nil); err != nil {
			t.Fatalf("submit %d of 10000 failed (%d MiB cumulative through a 4 MiB region): %v",
				i+1, (i+1)*4096>>20, err)
		}
		c.drainAll()
	}
}

// TestSubmitRefusesToOverwriteLivePayload is the safety half: reclamation must
// never hand back bytes a worker is still extracting from. S2 advances read_pos
// at enqueue and keeps reading the payload afterwards, so read_pos alone must not
// unlock anything.
func TestSubmitRefusesToOverwriteLivePayload(t *testing.T) {
	r := newRing(t, 4<<20)
	c := consumer{r}

	// One request occupies the start of the region and stays live.
	live := make([]byte, 64<<10)
	if err := r.Submit(1, live, nil, nil); err != nil {
		t.Fatal(err)
	}
	liveStart := r.readDescriptor(0).DataOffset

	// S2 consumed the descriptor but is still extracting: read_pos advances,
	// reclaim does not.
	c.setReadPos(1)
	c.reclaim(0)

	// Fill the rest of the region. Every accepted submit must land clear of the
	// live payload, and eventually the region must refuse rather than wrap onto it.
	filler := make([]byte, 256<<10)
	refused := false
	for i := 0; i < 1000; i++ {
		start, err := trySubmit(r, uint64(i+2), filler)
		if err != nil {
			refused = true
			break
		}
		if start < liveStart+uint64(len(live)) && start+uint64(len(filler)) > liveStart {
			t.Fatalf("submit %d landed at %d, overlapping the live payload at [%d,%d)",
				i+2, start, liveStart, liveStart+uint64(len(live)))
		}
		// The descriptor ring would fill first; keep it drained without reclaiming.
		c.setReadPos(r.WritePos())
	}
	if !refused {
		t.Fatal("region never refused a submit while a payload was still live")
	}

	// Once S2 reports the live payload finished, the region opens up again.
	c.drainAll()
	if err := r.Submit(9999, filler, nil, nil); err != nil {
		t.Fatalf("submit after the live payload was reclaimed: %v", err)
	}
}

// trySubmit submits and reports where the payload landed.
func trySubmit(r *Ring, id uint64, data []byte) (uint64, error) {
	wp := r.WritePos()
	if err := r.Submit(id, data, nil, nil); err != nil {
		return 0, err
	}
	return r.readDescriptor(wp).DataOffset, nil
}

// TestSubmitWithoutReclaimInfoStaysForwardOnly covers an S2 that predates the
// reclaim fields: it never writes them, so the offset stays below the data floor.
// A zero must not be read as "the whole region is free" — the producer has to
// fall back to its old forward-only behaviour, which is safe if limited.
func TestSubmitWithoutReclaimInfoStaysForwardOnly(t *testing.T) {
	r := newRing(t, 4<<20)
	c := consumer{r}
	payload := make([]byte, 4096)

	n := 0
	for i := 0; i < 5000; i++ {
		if err := r.Submit(uint64(i+1), payload, nil, nil); err != nil {
			break
		}
		n++
		// Legacy consumer: advances read_pos only, never the reclaim fields.
		c.setReadPos(r.WritePos())
	}
	if n == 0 {
		t.Fatal("no submit succeeded at all")
	}
	if n >= 5000 {
		t.Fatalf("accepted %d submits without reclaim info — a zero barrier was "+
			"treated as free space, which would overwrite live payloads", n)
	}
	t.Logf("forward-only fallback accepted %d submits before exhausting the region", n)
}

// TestSubmitRejectsPayloadLargerThanRegion pins the permanent-failure case as
// distinct from the transient one: a payload that cannot ever fit must say so,
// not look like temporary backpressure.
func TestSubmitRejectsPayloadLargerThanRegion(t *testing.T) {
	r := newRing(t, 1<<20)
	c := consumer{r}
	c.drainAll()
	if err := r.Submit(1, make([]byte, 2<<20), nil, nil); err == nil {
		t.Fatal("expected an error for a payload larger than the whole region")
	}
}

// TestSubmitWrapsWithoutStraddling pins contiguity: S2 addresses each payload by
// absolute offset and length, so a run must never be split across the wrap.
func TestSubmitWrapsWithoutStraddling(t *testing.T) {
	r := newRing(t, 2<<20)
	c := consumer{r}

	data := make([]byte, 300<<10)
	mime := []byte("application/pdf")
	name := []byte("report.pdf")

	for i := 0; i < 200; i++ {
		wp := r.WritePos()
		if err := r.Submit(uint64(i+1), data, mime, name); err != nil {
			t.Fatalf("submit %d: %v", i+1, err)
		}
		d := r.readDescriptor(wp)
		end := d.DataOffset + d.DataSize +
			uint64(d.MIMELen) + uint64(d.FilenameLen)
		if end > uint64(r.size) {
			t.Fatalf("submit %d runs off the end of the region: [%d,%d) in %d bytes",
				i+1, d.DataOffset, end, r.size)
		}
		if d.DataOffset < r.DataFloor() {
			t.Fatalf("submit %d landed at %d, below the data floor %d",
				i+1, d.DataOffset, r.DataFloor())
		}
		c.drainAll()
	}
}
