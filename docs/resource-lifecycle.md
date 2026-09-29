# Resource lifecycle — what bounds memory, and who frees what

Every resource in the pipeline is bounded by something. This is the list, and the
two reclamation protocols that are not obvious from the code.

Companion to [the S0→S1→S2 sequence](2026-09-22-s0-s1-s2-sequence.md), which covers the
request path itself.

---

## 1. Input payload bytes (`pf_data`)

The data region is **circular**. Reuse is gated on `reclaim_pos`, not `read_pos`.

```mermaid
sequenceDiagram
    participant S0
    participant Ring as pf_data
    participant Reader as S2 reader
    participant Worker as S2 worker

    S0->>Ring: payload + descriptor, write_pos++
    Reader->>Ring: descriptor → queue, read_pos++
    Note over Reader,Worker: descriptor consumed, BYTES still live
    Worker->>Ring: extract in place (seconds for a large PDF)
    Worker->>Ring: release → reclaim_pos++
    S0->>Ring: may now reuse that space
```

`read_pos` cannot gate reuse: it advances when the descriptor is *queued*, while the
worker reads the payload in place for the whole extraction. Reclaiming against it
would overwrite bytes mid-extraction.

- `reclaim_pos` counts requests whose payload S2 will never read again, in submit order.
- It advances only over a **contiguous completed prefix**, so one slow extraction pins
  the region behind it — bounded by S1's `call_timeout_ms`.
- S0 maps the count back to an offset from its own record of each run's start. A count,
  not an offset, because an offset would be ambiguous at the wrap.
- `reclaim_pos == 0` means "nothing reclaimed yet", which is also what an S2 predating
  the field leaves behind: S0 then runs forward only — safe, just no reuse.

**A full region is transient**, cleared by workers finishing. Only a payload larger than
the whole region is permanently un-submittable, and that is reported distinctly.

## 2. Extracted text files (`output.directory`)

S2 writes `<id>.txt`; S1 reads it. **Neither deletes it**, so S2 sweeps on a background
thread — no syscalls are added to the extraction path.

```mermaid
sequenceDiagram
    participant Worker as S2 worker
    participant Disk as output dir (tmpfs)
    participant S1
    participant Sweep as S2 sweep thread

    Worker->>Disk: write <id>.txt.part, rename → <id>.txt
    Worker->>S1: completion (status, output_size, flags)
    S1->>Disk: read <id>.txt
    loop every sweep_interval_secs
        Sweep->>Disk: unlink <id>.txt older than retention_secs
        Sweep->>Disk: unlink orphaned *.part
    end
```

Retention is age-based because age *is* a byte bound (bytes ≤ retention × throughput) and
it maps directly onto the safety property: **an output must not be deleted before S1 could
read it.** `retention_secs` is floored at 60 s — twice S1's `call_timeout_ms` — and the
sweep only unlinks names matching `<digits>.txt[.part]`, so a mistyped `output.directory`
cannot become a file shredder.

## 3. The RAM-backed budget

`tmpfs.size` must hold everything below, and `config.cpp` **rejects a short budget at
startup** rather than letting it become a runtime `stop_te` storm:

```
input_shm.size + status_shm.size + output_reserve + xberg_temp_reserve  ≤  tmpfs.size
```

The reserves are *declared*, not derived — the real ceilings (`max_content_size`, xberg's
50 MB spill threshold) live inside xberg's opaque config, so declaring them is what makes
the number that fails equal the number the operator sized against. `xberg_temp_reserve` is
charged only when `xberg_temp_dir` is on this mount.

## 4. Verdict concurrency

`max_concurrency` is the size of S0's control-connection pool, and each connection carries
one request at a time — so it is how many captures (browser tabs, IDEs, MCP clients) are
evaluated in parallel. It defaults to `gateway.max_inflight`.

Keep it **≥ `max_inflight`**, or the transport becomes a second, narrower queue behind
admission control and one slow extraction delays unrelated captures. Give S2 at least this
many `workers`, or the parallelism is re-serialised there.

Sequential within one request, parallel across requests: a single intercept carrying N
files submits N entries and waits for all N before one verdict is returned.

## 5. Partial extraction (`stop_te`)

Bit 0 of `completion_status.flags`. S2 hit a write error part-way through streaming —
realistically a full RAM-backed filesystem. The bytes that landed are **still inspected**
rather than discarded, and S1 logs the shortfall (`s2_reported_bytes` vs `read_bytes`).
Keeping partial data was a deliberate choice over failing the request closed.

S1 cross-checks the file length against `output_size`: exact when `stop_te` is clear, an
upper bound when it is set. A disagreement fails closed — S1 cannot tell a truncated file
from a complete one by content, so it must not report a verdict as if the whole document
had been seen.

---

## The knobs

| Setting | Where | Bounds |
|---|---|---|
| `max_inflight` | `promptfence.yaml` gateway | Concurrently buffered request bodies |
| `max_body_bytes` | `promptfence.yaml` gateway | One request body (the *envelope* — base64 caps inline files at ~¾ of it) |
| `max_concurrency` | `promptfence.yaml` transport | Captures evaluated in parallel |
| `call_timeout_ms` | `promptfence.yaml` transport | How long S1 waits for extraction |
| `data_size` / `input.shared_memory.size` | both sides, must match | The circular payload region |
| `workers` | `s2.yaml` server | Concurrent extractions |
| `queue.capacity` | `s2.yaml` | Admitted-but-not-started backlog; `0` derives `4 × workers` |
| `max_input_bytes` | `s2.yaml` limits | One input document |
| `max_content_size` | `s2.yaml` xberg | One extracted output |
| `retention_secs` | `s2.yaml` output | How long outputs survive; `0` disables the sweep |
| `tmpfs.size` + the two reserves | `s2.yaml` | Total RAM-backed storage |

Two invariants worth stating because nothing enforces them across the process boundary:

- `data_size` **must equal** S2's `input.shared_memory.size`, and the output/status paths
  must match. Change one side and the two processes stop meeting.
- Status ring slots must be **≥ `queue.capacity` + `workers`**, so a saturated queue cannot
  drop completions.
