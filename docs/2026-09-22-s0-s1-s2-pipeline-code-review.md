# S0 → S1 → S2 Zero-Copy Shared-Memory Pipeline — Code Review

**Date:** 2026-09-22
**Scope:** Full data path from browser extension through text extraction.
**Files reviewed:** 16 source files across Go (interception/) and C++ (Text-extraction/s2/).

---

## 1. Summary Verdict

The pipeline is well-engineered. The ring protocols are correctly synchronised
with acquire/release atomics, the TOCTOU defence (memcpy the descriptor before
validating) is present, and every attacker-influenced offset from the descriptor
is range-checked against the mapping plus a data-floor guard before use. The
shutdown sequence is ordered correctly (reader → workers → resources), and the
Xberg FFI boundary is wrapped with per-worker sessions and exception fences. Two
issues merit attention before a long-running production deployment: the data
region's bump allocator never reclaims space, so pf_data is exhaustible within a
single process lifetime; and an S0 crash-restart can silently corrupt data that
S2 workers are still reading. Neither blocks a guarded first deployment, but
both need a solution before the system can run unsupervised.

---

## 2. Copy Count Trace (byte-by-byte path)

| Hop | Location | What happens | Copy? |
|-----|----------|-------------|-------|
| 1 | `ring.go:158-160` | Go `copy()` of `data`, `mime`, `filename` from Go heap into mmap'd pf_data. | **Write #1** — the single write into shared memory. Not a copy in the pipeline sense; this is the origin. |
| 2 | `shm_reader.cpp:114-115` | `std::memcpy(&desc, &slots_[rp % capacity_], sizeof(desc))` — 64 bytes. | **Copy #1** — TOCTOU defence. Necessary. |
| 3 | `worker_pool.cpp:97-104` | Workers create `std::string_view` / `std::span` pointing directly into the mmap'd region. | **No copy.** Zero-copy access to the document bytes. |
| 4 | `xberg_processor.cpp:296-297, 302-303` | `memcpy` of MIME (≤255 B) and filename (≤1023 B) into stack buffers for NUL termination. | **Copies #2–3** — bounded metadata, not the document body. |
| 5 | `xberg_processor.cpp:307-308` | `xberg_extract_input_from_bytes(bytes.data(), bytes.size(), ...)` — pointer into mmap handed to Xberg. | **No copy** at the S2/Xberg boundary. Xberg may copy internally (documented in `xberg_processor.h:48`), but that is inside the FFI. |
| 6 | `xberg_processor.cpp:327` | `xberg_extraction_result_results(result)` returns a `char*` JSON string allocated by Xberg. | **Xberg-internal allocation.** |
| 7 | `xberg_processor.cpp:336` | `detail::parse_first_result` copies `content` into `extraction_result.content` (std::string). | **Copy #4** — extracted text, unavoidable. |
| 8 | `output_writer.cpp:64` | `memcpy` from `content` string into output shm (or `fwrite` to disk). | **Copy #5** — output write. |

**Document body between S0 and Xberg: 0 copies.** The claim "zero copy between
S0 and S2" is accurate for the payload. The only copies are: the 64-byte
descriptor (defensive), two small metadata NUL-termination copies, and the
extracted text being written to the output destination.

---

## 3. Findings by Severity

### Critical

*None.*

### Important

#### I-1. S0 restart overwrites data that S2 workers may still be reading

**File:** `interception/pfdata/ring.go:104`
**What:** When `OpenOrCreate` opens an existing pf_data file, it reads
`capacity` from the header and resets `dataOffset` to `dataFloor`. It does
**not** inspect `write_pos` / `read_pos` to determine how far the previous
session's bump allocator advanced.

**Why it matters:** If S0 crashed while S2 had pending descriptors
(`read_pos < write_pos`), those descriptors point at data offsets starting from
`dataFloor`. The restarted S0 writes new data starting at the same `dataFloor`,
overwriting the bytes that in-flight S2 workers are reading. The workers pass
corrupted bytes to Xberg, which may crash, produce wrong output, or — in a
worst-case — trigger an exploitable parser bug in Xberg.

**Suggested fix:** On open-existing, either:
(a) reset `write_pos` and `read_pos` to zero (discarding pending requests
    cleanly), or
(b) scan the ring to find the highest `data_offset + data_size` among the
    `wp - rp` pending descriptors and resume the bump allocator past it, or
(c) add a generation counter: S0 writes a new generation on start; S2 rejects
    descriptors whose generation does not match the current header.

Option (a) is simplest and correct if S0 restart implies "discard in-flight
work."

---

#### I-2. pf_data data region is a non-reclaimable bump allocator

**Files:** `interception/pfdata/ring.go:148-152`, `output_writer.h:49-55`
**What:** `dataOffset` advances monotonically. Once `dataOffset + need > size`,
every subsequent `Submit` fails with `ErrRegionFull`. The descriptor ring wraps
(it is circular), but the data region does not.

**Why it matters:** At the default 256 MiB region size, a workload averaging
100 KiB per request exhausts the region after ~2,500 requests. After that, every
request fails until S0 is restarted (which recreates the file) or a manual
process deletes the file.

**Suggested fix:**
(a) Document the region as session-scoped — S0 deletes and recreates pf_data on
    each start. This is trivial and acceptable when the descriptor ring is also
    treated as session-scoped (see I-1).
(b) Alternatively, add a wraparound protocol: once S2 has drained all
    descriptors (`read_pos == write_pos`), S0 may reset `dataOffset` to
    `dataFloor`. This requires a synchronisation handshake.

The same limitation applies to `output_writer`'s shm-mode bump allocator
(`output_writer.cpp:51-62`). The output region will also fill up and start
returning `output_failed`. Identical mitigation applies.

---

#### I-3. Dropped completion leaves S1 waiting indefinitely

**File:** `Text-extraction/s2/src/worker_pool.cpp:139-140`,
`Text-extraction/s2/include/s2/status_writer.h:38-40`
**What:** If the status ring is full when a worker calls `status_.post(st)`, the
completion is dropped with a log warning. S1 never learns the request's outcome.

**Why it matters:** S1 polls the status ring (via `pfstatus.StatusReader.Poll`)
to learn that a given `request_id` finished. A dropped completion means S1
waits forever for that request — or until the call timeout fires. In the call
timeout path, S1 returns a verdict of "block / evaluation failed" to S0, which
is the correct fail-closed behaviour. So the impact is a request that takes the
full 30 s timeout rather than completing promptly.

**Suggested fix:** Size the status ring at least as large as the input ring's
capacity so it cannot fill before the input ring. Or: add a retry/backoff in
`status_writer::post` (the current design deliberately avoids blocking a worker
on a stalled S1, but a bounded spin of 3–5 attempts would recover transient
fullness).

---

#### I-4. Xberg result is returned as JSON — per-request heap allocation

**Files:** `Text-extraction/s2/src/xberg_processor.cpp:327-337`,
`Text-extraction/s2/include/s2/xberg_processor.h:47-55`
**What:** `xberg_extraction_result_results()` returns a `char*` JSON array.
`parse_first_result` allocates an `std::string` to hold the decoded `content`
field.

**Why it matters:** This is the single per-request heap allocation in the hot
path. For a 10 MiB document, the `content` string alone is 10 MiB. The Xberg
JSON wrapper also contains the same text escaped, doubling peak per-request
memory. This is outside S2's control (the FFI has no streaming output accessor),
but it limits the achievable memory efficiency.

**Suggested fix:** Document as an accepted cost. If a future Xberg FFI version
exposes a streaming or pointer-returning accessor for the extracted text, switch
to it to eliminate this allocation.

---

### Minor

#### M-1. ErrRegionFull is masked to a generic ErrEvaluate

**Files:** `interception/transport/shm_client.go:317-319`,
`interception/pfdata/ring.go:21`
**What:** When `ring.Submit` returns `ErrRegionFull`, the caller wraps it as
`ErrEvaluate`. The gateway maps `ErrEvaluate` to a 502. The specific
"region full" cause is lost.

**Why it matters:** Operators troubleshooting a sudden spike of 502s cannot
distinguish "ring exhausted" from "S1 down" or "UDS timeout" without reading S0
logs. `ErrRegionFull` should propagate to logs or metrics separately.

**Suggested fix:** Log the specific error before returning `ErrEvaluate`:
```go
if submitErr != nil {
    logger.Warn("shm: ring.Submit failed", zap.Error(submitErr))
    return model.Verdict{}, false, ErrEvaluate
}
```

---

#### M-2. MIME-less requests silently rejected as invalid_descriptor

**Files:** `interception/transport/shm_client.go:311-314`,
`Text-extraction/s2/src/shm_reader.cpp:139-147`
**What:** If `ir.Attachments` is empty, `mime` is nil. `Submit` writes
`mime_offset = 0, mime_len = 0`. S2's reader rejects it as
`invalid_descriptor` because `mime_len == 0`.

**Why it matters:** Text-only prompt bodies have no MIME type. These are
rejected silently; S1 never learns why. If the intent is that non-file requests
bypass S2 entirely, the client should skip `ring.Submit` rather than submitting
an invalid descriptor.

**Suggested fix:** In `shm_client.roundTrip`, short-circuit before
`ring.Submit` when there is no attachment and the body doesn't need text
extraction, or set a default MIME of `text/plain`.

---

#### M-3. shared_memory_region::backing_ is never assigned for opened regions

**File:** `Text-extraction/s2/src/shared_memory.cpp:108-115`
**What:** The `backing_` variant (which holds either a `shared_memory_object` or
a `file_mapping`) is default-constructed and never assigned when the region is
opened via `open_file_existing` or `open_shm_existing`. The local
`file_mapping` / `shared_memory_object` is destroyed when the helper returns.

**Why it matters:** Functionally harmless: `mapped_region` duplicates the fd
internally, so the mapping survives. But `backing_` is 72+ bytes of dead state
per region, and its type does not match what the region actually uses.

**Suggested fix:** Either remove `backing_` (the region doesn't need it after
construction) or assign it from the helper functions.

---

#### M-4. Status ring capacity computed differently by S2 vs. S1

**Files:** `Text-extraction/s2/src/status_writer.cpp:21`,
`interception/pfstatus/reader.go:65`
**What:** S2 computes capacity as
`(region_size - sizeof(ring_header)) / sizeof(completion_status)` and writes it
into `hdr_->capacity`. S1 reads `capacity` from the header at `buf[128:136]`.
If S2 creates the region, the header is consistent. But if the region was
pre-created by a different tool with a different capacity formula, S2 throws
(status_writer.cpp:29-33), which is the right thing to do.

No bug here, but the capacity derivation is not documented as a protocol
invariant. If a future version changes `sizeof(ring_header)` or
`sizeof(completion_status)` on one side, the mismatch would go undetected until
runtime.

**Suggested fix:** Add a magic/version word at the start of the ring header, or
add a static_assert / Go constant check that the sizes are 192 and 64.

---

#### M-5. read_pos in pf_data is loaded relaxed by S2 reader (correct but undocumented)

**File:** `Text-extraction/s2/src/shm_reader.cpp:88`
**What:** `hdr_->read_pos.load(std::memory_order_relaxed)` — S2 reads its own
last write. Since S2's reader thread is the sole writer of `read_pos` in the
input ring, relaxed is correct.

**Why it matters:** A reader unfamiliar with the protocol might expect acquire
here. A one-line comment would prevent future confusion.

**Suggested fix:** Add:
```cpp
// We are the only writer of read_pos; relaxed reads our own last write.
```

---

#### M-6. ARM64 correctness is correct but merits a platform-support comment

**Files:** `interception/pfdata/ring_unix.go:21-23`,
`Text-extraction/s2/include/s2/request.h:20-21`
**What:** Go `sync/atomic.StoreUint64` emits STLR on ARM64 (sequentially
consistent). C++ `memory_order_acquire` emits LDAR. These pair correctly.
`ring_header` fields are 64-byte-aligned; descriptor fields are naturally
aligned within the 64-byte struct.

**Why it matters:** The code is correct, but the cross-language atomics contract
is not documented anywhere. If a future port targets a platform where Go's
atomic model differs, the assumption breaks silently.

**Suggested fix:** Add a comment in `ring.go` near the `atomic.StoreUint64`
call:
```go
// Pairs with C++ std::memory_order_acquire in shm_reader.cpp.
// On x86: all stores are release; on ARM64: StoreUint64 emits STLR.
```

---

#### M-7. set_unrestricted() before set_permissions(0600) in POSIX shm creation

**File:** `Text-extraction/s2/src/shared_memory.cpp:88-89`
**What:** `perms.set_unrestricted()` is called before `set_permissions(0600)`.
On POSIX, `set_unrestricted()` sets the internal mask to 0666 (Boost source),
and `set_permissions(0600)` overrides it. The override is correct and the shm
object ends up 0600.

**Why it matters:** The `set_unrestricted()` call is dead code. On a
hypothetical non-POSIX Boost port, it might leave permissions wider than
intended.

**Suggested fix:** Remove `set_unrestricted()`.

---

#### M-8. Overrun recovery in shm_reader drops requests without completion

**File:** `Text-extraction/s2/src/shm_reader.cpp:102-109`
**What:** When `wp - rp > capacity_` (S0 outran S2), the reader advances
`read_pos` to `wp - capacity_`, silently dropping the overrun descriptors
without posting a completion for each.

**Why it matters:** The dropped requests never receive a `completion_status`,
so S1 waits for them until a timeout fires. In normal operation this cannot
happen (S0 checks the ring-full condition), but a corrupted or restarted S0
could trigger it.

**Suggested fix:** Post `te_status::shutdown` or a new `te_status::overrun` for
each dropped request. This requires reading the request_ids from the overwritten
slots, which may themselves be corrupted — so alternatively, log the count and
accept the timeout path.

---

#### M-9. Endianness assumption is undocumented

**Files:** `interception/pfdata/ring.go:87-89` (uses `binary.LittleEndian`),
all C++ reads (use native `uint64_t` / `atomic<uint64_t>`)
**What:** Go writes the ring header fields as little-endian. C++ reads them as
native integers. This is correct on x86-64 and ARM64 (both little-endian) but
would silently produce wrong values on a big-endian host.

**Suggested fix:** Add to both ring.go and request.h:
```
// Protocol assumption: both processes run on the same little-endian host.
```

---

## 4. Risks Accepted

| Risk | Why it is acceptable |
|------|---------------------|
| Go atomics on mmap'd memory | Well-defined on Linux (x86-64, ARM64). The `unsafe.Pointer` conversion from a live slice element backed by mmap is valid under Go's pointer rules. The mmap base is page-aligned, and field offsets (0, 64, 128) are 8-byte-aligned. |
| `status_writer` uses a process-local `std::mutex` | S2 is the sole producer on the status ring, so intra-process serialisation is sufficient. The mutex is uncontended in practice (held for one 64-byte copy, once per request, against extraction times measured in milliseconds). |
| Xberg internally copies the input bytes | Unavoidable with the current FFI. The copy happens inside Xberg's own allocator and is not counted against S2's zero-copy claim. |
| Boost `mapped_region` outlives its `file_mapping` | Boost duplicates the fd during `mapped_region` construction. The mapping remains valid after the `file_mapping` destructor closes the fd. Standard Boost.Interprocess usage. |
| Non-atomic slot writes in status_writer | The 64-byte struct assignment to `slots_[wp % capacity_]` is non-atomic. It is safely ordered: the release store of `write_pos` (after the assignment) ensures S1's acquire load sees the complete slot. S1 never reads a slot whose index is ≥ the loaded `write_pos`. |
| `extraction_result.content` heap allocation per request | The extracted text must be materialised somewhere. This is the only per-request heap allocation on the hot path (excluding Xberg internals). Bounded by `limits.max_input_bytes` (default 64 MiB). |

---

## 5. Totals

| Severity | Count |
|----------|-------|
| Critical | 0 |
| Important | 4 |
| Minor | 9 |
| Accepted risks | 6 |

**Production readiness:** The pipeline is production-ready for a *session-scoped*
deployment where S0 and S2 are restarted together (e.g., via a supervisor that
tears down pf_data on S0 restart). The two Important findings (I-1 data
corruption on S0 restart, I-2 region exhaustion) must be addressed — or the
session-scoped invariant must be enforced and documented — before the system can
run as a long-lived daemon.
