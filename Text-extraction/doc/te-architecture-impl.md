# Text-Extraction (TE) — Architecture

> Single source of truth. Last updated: 2026-09-28

---

## 1. System Overview

```text
┌──────┐         ┌─────────────────────────────────────────────────────────┐
│  S0  │         │                    S2  (pfextractd)                    │
│(Int- │ pf_data │  ┌──────────┐  ┌───────┐  ┌────────────────────────┐  │
│cept) │────────▶│  │shm_reader│─▶│request│─▶│     worker_pool        │  │
│      │  (shm)  │  │          │  │_queue │  │  ┌──────────────────┐  │  │
│      │         │  └──────────┘  │(MPMC) │  │  │ te::detect(MIME) │  │  │
│      │         │                └───────┘  │  │ xberg::extract() │  │  │
│      │         │                           │  │ stream → .txt    │  │  │
│      │         │                           │  └──────────────────┘  │  │
│      │         │                           └───────────┬────────────┘  │
│      │         │                                       │               │
│      │pf_status│  ┌──────────────┐                     │               │
│      │◀────────│  │status_writer │◀────────────────────┤               │
│      │  (shm)  │  └──────────────┘                     │               │
│      │         │                                       ▼               │
│      │  output │  ┌──────────────┐          ┌─────────────────┐        │
│      │◀────────│  │output_writer │◀─────────│ disk (on tmpfs) │        │
│      │ (.txt)  │  └──────────────┘          └─────────────────┘        │
└──────┘         └─────────────────────────────────────────────────────────┘
     │                                                    │
     ▼                                                    ▼
    S1 (verdicts)                                     S3 (content inspection)
```

| Stage | Process | Role |
|---|---|---|
| **S0** | Interception (Go) | Writes file bytes + descriptors into `pf_data` ring |
| **S1** | Core (Go) | Polls `pf_status` ring, returns verdicts over UDS |
| **S2** | `pfextractd` (C++) | MIME detect → xberg extract → stream text to file |
| **S3** | Inspection | Reads extracted `.txt` files |

---

## 2. Data Flow — Zero-Copy + Streaming

```text
S0 writes bytes ──▶ pf_data.shm ──▶ S2 reads IN PLACE (zero-copy)
                                          │
                                          ▼
                                    xberg_extract()
                                    (copies once at FFI boundary)
                                          │
                                          ▼
                                    json_unescape_to_file()
                                    (4 KB buffer, streams directly to .txt)
                                          │
                                          ▼
                                    /output/<id>.txt + <id>.meta.json
                                    (on tmpfs = RAM-speed)

Copies: 1 (xberg FFI boundary, unavoidable)
Peak memory per 10 MB doc: ~10 MB (no intermediate std::string)
```

---

## 3. Shared Memory Rings

### pf_data (S0 → S2)

```text
[ring_header 192B] [descriptor slots × 64B] [data region]
 write_pos (atomic)     request_id              file bytes
 read_pos  (atomic)     data_offset/size        MIME strings
 capacity               mime_offset/len         filenames
                        filename_offset/len
```

- S0: CAS on `write_pos` → multiple S0 goroutines write concurrently, no lock
- S2 reader: single thread, `load-acquire` on `write_pos`, memcpy descriptor out (prevents TOCTOU), validates all offsets against `data_floor`

### pf_status (S2 → S1)

Same ring layout. Workers call `status_.post()` under a `std::mutex` (one 64-byte write per request, uncontended at extraction timescales).

```text
completion_status: request_id, te_status, error_code, output_size
```

---

## 4. Threading

```text
Main thread ─── blocks on SIGINT/SIGTERM poll (100 ms)
shm_reader  ─── 1 thread: polls pf_data ring → enqueue to request_queue
worker 0..N ─── N threads (server.workers): dequeue → detect → extract → write
output sweep ── 1 thread: unlinks aged <id>.txt (off the request path)
spdlog      ─── 1 thread: async log writes
xberg       ─── up to max_threads per worker (internal, inside libxberg_ffi.so)

Peak threads: 1 + 1 + workers + 1 + 1 + (workers × xberg.concurrency.max_threads)
Default:      1 + 1 + 4 + 1 + 1 + (4 × 2) = 16
```

| Shared region | Writers | Mechanism | Lock needed? |
|---|---|---|---|
| `pf_data` | One S0 goroutine at a time | `Ring.Submit` is not thread-safe; S0 serialises it with `ringMu` | Yes (S0-side mutex) |
| `pf_status` | Multiple S2 workers | `std::mutex` in `post()` | Yes (uncontended) |
| Output files | Multiple S2 workers + sweep | Disjoint paths (`<id>.txt`); the sweep only unlinks aged entries | No |
| `reclaim_pos` | Multiple S2 workers | `std::mutex` in `payload_reclaimer` | Yes (uncontended) |

---

## 5. tmpfs — RAM-Backed Storage

Everything under one mount. Identical behavior on all platforms.

```text
/promptfence-tmp/                  ← tmpfs.path (one RAM-backed mount)
├── pf_input.shm        256 MB      S0→S2 ring (mmap'd)
├── pf_status.shm       256 KB      S2→S1 ring (mmap'd)
├── output/                          extracted text files
│   ├── 1001.txt                     (streamed directly from xberg)
│   ├── 1001.meta.json
│   └── ...
├── xberg-tmp/                       xberg internal scratch
│   └── tmpXXXXXX                    (OCR images, disk spill > 50 MB)
└── .pf_ramdisk                      marker file for detection
```

### Platform mechanisms

| | Linux | macOS | Windows |
|---|---|---|---|
| Mount | `mount(2)` tmpfs | `hdiutil` + `diskutil mount -mountPoint` | `CreateVirtualDisk` + `format.com` |
| Admin | CAP_SYS_ADMIN | No | Yes (partition + format) |
| Detection | `statfs` TMPFS_MAGIC | marker + `/dev/diskN≥2` | marker + DRIVE_RAMDISK |
| Cleanup | `umount2` | `hdiutil detach` | `DetachVirtualDisk` |
| Failure | Warn + continue on disk | Warn + continue on disk | Warn + continue on disk |

### Config

```yaml
tmpfs:
  enabled: true
  auto_mount: true
  path: /promptfence-tmp           # mount point
  size: 536870912                  # 512 MB (must be > 0 when enabled)
  output_reserve: 134217728        # 128 MB for committed <id>.txt files
  xberg_temp_reserve: 67108864     # 64 MB for xberg scratch + disk spill
  xberg_temp_dir: /promptfence-tmp/xberg-tmp
```

Startup **rejects** a budget that cannot hold what the config permits:

```text
input_shm.size + status_shm.size + output_reserve + xberg_temp_reserve  ≤  tmpfs.size
```

Without that check an undersized mount becomes a runtime `stop_te` storm instead of a
startup error. The reserves are declared rather than derived, because the real ceilings
live inside xberg's opaque config and S2 cannot read them. `xberg_temp_reserve` is charged
only when `xberg_temp_dir` is on this mount.

Xberg's temp I/O is redirected via `TMPDIR` (Unix) / `TEMP` (Windows) before workers start.

Output files are swept by age (`output.retention_secs`, floored at 2× S1's
`call_timeout_ms`) — nothing else deletes them, since S1 only reads. See
[resource-lifecycle.md](../../docs/resource-lifecycle.md).

---

## 6. Startup / Shutdown

```text
Startup:                              Shutdown:
  load + validate YAML                  SIGINT/SIGTERM → g_signalled = 1
  init logging                          stop reader
  mount tmpfs (if auto_mount)           drain workers (join threads)
  setenv TMPDIR (if xberg_temp_dir)     release shm regions
  open pf_data (open_or_create)         unmount tmpfs
  create pf_status writer               flush logs → exit 0
  create output writer
  start workers → start reader
  install signal handlers → block
```

---

## 7. Security

| Constraint | How |
|---|---|
| No document content in logs | Only IDs, MIME, byte counts, codes |
| No extraction cache | `use_cache: true` rejected at startup |
| No URL ingestion | Input is bytes-only |
| Shared memory 0600 | Boost permissions set explicitly |
| Path traversal blocked | `..` components rejected in all paths |
| Offsets validated | All descriptor offsets checked against bounds + `data_floor` |
| Worker fault isolation | Exceptions caught at boundary; process continues |

---

## 8. Dependencies

| Library | Purpose |
|---|---|
| xberg-detect-ffi | MIME detection (Rust→C) |
| xberg FFI | Text extraction (.so/.dylib/.dll) |
| spdlog 1.15.3 | Async rotating logger |
| Boost 1.87 | Interprocess file_mapping |
| moodycamel | Lock-free MPMC queue |
| yaml-cpp | Config parsing |
| GoogleTest | Testing |

---

## 9. Platform Support

| Platform | libte-detect | libte-extract | s2 |
|---|---|---|---|
| Linux x86_64 | ✅ | ✅ | ✅ |
| Linux aarch64 | ✅ | ✅ | ✅ |
| macOS arm64 | ✅ | ✅ | ✅ |
| macOS x86_64 | ✅ | ⚠️ no xberg prebuilt | ⚠️ |
| Windows x86_64 | ✅ | ✅ | ✅ |

---

## 10. Tools

| Tool | Use |
|---|---|
| `tools/inject_request.cpp` (`inject_request`) | Submit a file through the real production path — descriptor + payload into `pf_data`, then wait for the completion. |
| `tools/monitor_memory.sh` | Sample `pfextractd` RSS every 200 ms to CSV. Start the daemon, then inject from another terminal. |

---

## 11. Tests

| Component | Tests | Coverage |
|---|---|---|
| libte-detect | 52 | ~100% |
| libte-extract | 31 | ~88% |
| s2/pfextractd | 204+ | ~95% (10 gaps need FFI mocks) |
| **Total** | **287+** | |

Sanitizers: ASan clean, UBSan clean, TSan clean (6 upstream races in libxberg_ffi).
