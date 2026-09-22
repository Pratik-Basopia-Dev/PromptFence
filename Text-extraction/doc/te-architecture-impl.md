# Text-Extraction (TE) — Implementation Architecture

> Single source of truth for the TE pipeline as built.  
> Last updated: 2026-09-21

---

## 1. System Overview

```
┌──────┐         ┌───────────────────────────────────────────────────────┐
│  S0  │         │                  S2  (pfextractd)                    │
│(Int- │ pf_data │  ┌──────────┐   ┌───────┐   ┌──────────────────┐    │
│cept) │────────▶│  │shm_reader│──▶│request│──▶│  worker_pool     │    │
│      │         │  │          │   │_queue │   │  ┌─────────────┐ │    │
│      │         │  └──────────┘   │(MPMC) │   │  │  Worker 0   │ │    │
│      │         │                 └───────┘   │  │  Worker 1   │ │    │
│      │         │                             │  │  Worker ..N │ │    │
│      │         │                             │  └──────┬──────┘ │    │
│      │         │                             └─────────┼────────┘    │
│      │         │                                       │             │
│      │         │                      ┌────────────────┼──────┐      │
│      │         │                      │                ▼      │      │
│      │         │                      │  xberg_processor      │      │
│      │         │                      │  (detect + extract)   │      │
│      │         │                      └───────┬───────────────┘      │
│      │         │                              │                      │
│      │pf_status│  ┌──────────────┐            │                      │
│      │◀────────│  │status_writer │◀───────────┤                      │
│      │   shm   │  └──────────────┘            │                      │
│      │         │                              ▼                      │
│      │  output │  ┌──────────────┐   ┌──────────────┐                │
│      │◀────────│  │output_writer │◀──│ shm or disk  │                │
│      │   shm   │  └──────────────┘   └──────────────┘                │
└──────┘         └───────────────────────────────────────────────────────┘
     │
     ▼
    S3 (content inspection)
```

### Stages

| Stage | Process | Responsibility |
|---|---|---|
| **S0** | Interception/enforcement | Captures file, writes descriptors + data into `pf_data` ring |
| **S1** | Main Core (Go) | Control-only: watches `pf_status` completion ring, returns verdicts over UDS |
| **S2** | `pfextractd` (C++ daemon) | MIME detection + text extraction via xberg |
| **S3** | Content inspection | Reads extracted text from output shm/disk |
| **S4** | NER | Named-entity recognition (future) |

### Key Properties

- **Zero-copy input**: Workers read file bytes directly from `pf_data` (`base + offset`); S0 creates the region, S2 opens existing
- **File-backed shm**: all regions are regular files mmapped via `file_mapping` — on tmpfs for RAM speed, on real disk for low-memory systems. One code path, cross-platform.
- **No document content in logs**: Only request IDs, MIME types, byte counts, status codes, timings
- **No cache to disk**: `use_cache: false` enforced; rejected at startup if set to `true`
- **Configurable everything**: Workers, queue, limits, output mode, all xberg options — via YAML
- **Graceful shutdown**: SIGINT/SIGTERM → stop reader → drain workers → flush → exit

---

## 2. Component Map

```
Text-extraction/
├── doc/                          # This document + design specs (untracked)
├── libte-detect/                 # MIME detection library
│   ├── include/te/detect.h       # Public API: te::detect()
│   ├── src/detect.cpp            # FFI bridge to xberg-detect-ffi
│   ├── test/test_detect.cpp      # 52 tests
│   └── cmake/                    # Platform toolchains + xberg-detect.cmake
├── libte-extract/                # Text extraction library
│   ├── include/te/extract.h      # Public API: te::extract()
│   ├── src/extract.cpp           # FFI bridge to xberg prebuilt
│   ├── test/test_extract.cpp     # 31 tests
│   └── cmake/                    # Platform toolchains + xberg-ffi.cmake
├── libte-log/                    # Shared async rotating logger
│   ├── include/te/log.h          # TE_LOG_* macros
│   └── src/log.cpp               # spdlog async + rotating file sink
└── s2/                           # pfextractd daemon
    ├── config/s2.yaml            # Default production config
    ├── include/s2/               # 11 headers
    ├── src/                      # 10 source files + main.cpp
    └── tests/                    # 59 tests + C ABI guard
```

---

## 3. Shared Memory Protocol

### 3.1 Input Region (S0 → S2)

Layout:

```
┌──────────────────────────────────────────────────────────┐
│  ring_header (192 bytes, cache-line aligned)              │
│    write_pos: atomic<uint64_t>   [64B padded]            │
│    read_pos:  atomic<uint64_t>   [64B padded]            │
│    capacity:  uint64_t           [64B padded]            │
├──────────────────────────────────────────────────────────┤
│  Descriptor slots [capacity × 64 bytes each]             │
│    request_descriptor: request_id, data_offset,          │
│    data_size, flags, mime_offset, mime_len,              │
│    filename_offset, filename_len                          │
├──────────────────────────────────────────────────────────┤
│  Data region (file bytes, MIME strings, filenames)        │
│    ← descriptors point here via offsets                  │
└──────────────────────────────────────────────────────────┘
```

- `write_pos` advanced by S0 after writing a descriptor
- `read_pos` advanced by S2 after reading and validating
- All offsets are validated against bounds AND `data_floor` (must be above header + slots)
- Descriptors are 64 bytes = one cache line, no false sharing
- `std::atomic<uint64_t>::is_always_lock_free` asserted at compile time

### 3.2 Status Region (S2 → S1)

Same ring structure. S2 writes `completion_status` (64 bytes):

```
request_id:    uint64_t
status:        te_status (passed | failed | internal_error | ...)
error_code:    int32_t
output_offset: uint64_t
output_size:   uint64_t
```

### 3.3 Output Region (S2 → S1/S3)

Two modes:

| Mode | Mechanism | When |
|---|---|---|
| `shared_memory` | Atomic bump allocator (CAS loop) into named shm | Default — low latency |
| `disk` | One UTF-8 file per request (`.part` + rename) | Low-memory systems |

---

## 4. Request Lifecycle

```
S0                          S2 shm_reader              S2 worker              S1
 │                               │                        │                    │
 │  write descriptor + data      │                        │                    │
 │  to pf_data ring              │                        │                    │
 │  advance write_pos            │                        │                    │
 │──────────────────────────────▶│                        │                    │
 │                               │                        │                    │
 │                               │ read descriptor        │                    │
 │                               │ validate offsets       │                    │
 │                               │ validate data_floor    │                    │
 │                               │ validate max_input_bytes                    │
 │                               │ advance read_pos       │                    │
 │                               │                        │                    │
 │                               │ enqueue work_item      │                    │
 │                               │ (desc only, no copy)   │                    │
 │                               │───────────────────────▶│                    │
 │                               │                        │                    │
 │                               │                        │ resolve bytes from shm
 │                               │                        │ resolve MIME from shm
 │                               │                        │                    │
 │                               │                        │ xberg_session.extract()
 │                               │                        │   config (built once)
 │                               │                        │   input_from_bytes
 │                               │                        │   extract
 │                               │                        │   parse results JSON
 │                               │                        │   unescape content
 │                               │                        │   free handles
 │                               │                        │                    │
 │                               │                        │ output_writer.write()
 │                               │                        │   shm: CAS bump + memcpy
 │                               │                        │   disk: fwrite .part + rename
 │                               │                        │                    │
 │                               │                        │ status_writer.post()
 │                               │                        │   {request_id, passed/failed,
 │                               │                        │    output_offset, output_size}
 │                               │                        │───────────────────▶│
 │                               │                        │                    │
 │                               │                        │              S1 reads status
 │                               │                        │              S1/S3 reads output
```

### Concurrent Requests

```
S0₁ ──▶ pf_data  ──▶ reader ──▶ queue ──▶ worker₁ ──▶ xberg ──▶ output + status
S0₂ ──▶ pf_data  ──▶ reader ──▶ queue ──▶ worker₂ ──▶ xberg ──▶ output + status
S0₃ ──▶ pf_data  ──▶ reader ──▶ queue ──▶ worker₃ ──▶ xberg ──▶ output + status
  ...                                  ──▶ workerₙ ──▶ xberg ──▶ output + status
```

- Reader is single-threaded, sequential ring drain — no contention
- Queue is lock-free MPMC (moodycamel::BlockingConcurrentQueue)
- Workers are independent — no shared mutable state except atomic counters
- Output writer uses CAS (shm) or disjoint files (disk) — no locking
- Status writer serialises slot publication via atomic CAS

---

## 5. Startup Sequence

```
main()
  │
  ├── load YAML config
  ├── validate config (fail fast)
  │     ├── workers 1..256
  │     ├── input shm name/size
  │     ├── output mode + params
  │     ├── xberg config JSON (parsed + validated by xberg itself)
  │     └── use_cache: true → rejected
  │
  ├── init logging (spdlog async + rotating file)
  │
  ├── open input shared memory (open_existing — pf_data created by S0)
  ├── create status writer (ring in shm)
  ├── create output writer (shm bump or disk dir)
  │
  ├── start worker pool (N threads, each builds one xberg_session)
  ├── start shm reader (1 thread, polls ring)
  │
  ├── install SIGINT/SIGTERM handler (volatile sig_atomic_t)
  └── block until signalled
```

---

## 6. Shutdown Sequence

```
signal(SIGINT/SIGTERM)
  │
  ├── set g_signalled = 1  (async-signal-safe)
  │
  ├── main loop wakes (100ms poll)
  │
  ├── stop reader (no new enqueues)
  ├── stop workers (drain queue, join threads)
  │
  ├── release: reader, workers, writer, status, input_shm
  ├── flush logs
  └── exit 0
```

---

## 7. Third-Party Dependencies

All resolved from `/opt/PromptFence-3p/` (installed by `scripts/fetch-tooling.sh`).

| Library | Purpose | Linked by |
|---|---|---|
| xberg-detect-ffi | MIME detection (Rust→C static archive) | libte-detect |
| xberg FFI prebuilt | Text extraction (.so/.dylib/.dll) | libte-extract, s2 |
| spdlog 1.15.3 | Async rotating logger | libte-log → all |
| Boost 1.87 | Interprocess shared memory | s2 |
| moodycamel | Lock-free MPMC queue | s2 |
| yaml-cpp | YAML config parsing | s2 |
| GoogleTest | Unit testing | all |

Source of truth: `Pratik-Basopia-Dev/PromptFence-Tooling` repo (develop branch).

---

## 8. Platform Support

| Platform | libte-detect | libte-extract | s2 |
|---|---|---|---|
| Linux x86_64 | ✅ built + tested | ✅ built + tested | ✅ built + tested |
| Linux aarch64 | ✅ (needs native build) | ✅ | ✅ |
| macOS arm64 | ✅ (universal via lipo) | ✅ | ✅ |
| macOS x86_64 | ✅ (universal via lipo) | ⚠️ no xberg prebuilt | ⚠️ |
| Windows x86_64 | ✅ (MSVC /MT) | ✅ | ✅ |

CMake toolchain files per platform under each library's `cmake/` directory.  
Rust toolchain pinned at 1.95.0 (`rust-toolchain.toml` in xberg-detect-ffi).

---

## 9. Security Constraints

| Constraint | Enforcement |
|---|---|
| No document content in logs | TE_LOG_* macros log only IDs, MIME, byte counts, codes |
| No cache to disk | `use_cache: true` rejected at config validation |
| No URL ingestion | xberg config omits URL section; input is bytes-only |
| Shared memory 0600 | Boost.Interprocess permissions set explicitly |
| Region name validation | `[A-Za-z0-9_.-]` only; path traversal rejected |
| Descriptor offset validation | Must be within bounds AND above data_floor |
| Max input size | Configurable `limits.max_input_bytes` |
| Worker fault isolation | Exceptions caught at boundary; request fails, process continues |
| Xberg redaction disabled | Redaction is S3's responsibility, not S2's |

---

## 10. Configuration Reference

See `s2/config/s2.yaml` for the full schema with comments.

Key sections:
- `server.workers` — extraction parallelism
- `queue.capacity` — backpressure point
- `limits.max_input_bytes` — per-request size cap
- `input.shared_memory` — S0→S2 channel (pf_data created by S0, opened by S2)
- `status.shared_memory` — S2→S1 completion ring (pf_status)
- `output.mode` — `shared_memory` or `disk`
- `xberg.*` — passed through to xberg's ExtractionConfig (validated by xberg)
- `logging.*` — level, directory, rotation

---

## 11. Test Summary

| Component | Tests | Coverage |
|---|---|---|
| libte-detect | 52 | 100% lines |
| libte-extract | 31 | 88.5% lines |
| s2/pfextractd | 59 | — |
| **Total** | **142** | |

Sanitizers: ASan clean, UBSan clean, TSan clean (6 upstream races in libxberg_ffi).
