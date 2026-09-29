# Performance review — zero-copy, memory footprint, latency

> **STATUS: RESOLVED.** Every finding below was fixed in the commit that added this
> line, except **I11, which was withdrawn** (its premise was wrong — see its section) and
> **M8, which was rejected with measurements** (`uuid.EnableRandPool()` is 3.2x *slower*
> on modern Go, not faster). Read this as the reasoning behind those changes, not as a
> description of current behaviour. For how the system behaves now, see
> [resource-lifecycle.md](resource-lifecycle.md).
>
> One correction worth carrying forward: the fix this document prescribes for **I7**
> (`out.GetBody = nil`) does **not** work. Measured, the body stays pinned — net/http
> holds its own reference to the in-flight request until the response is consumed. The
> working fix is a request-body reader that drops the buffer at EOF.

Date: 2026-09-29. Scope: S0/S1 (`Interception/`, Go) and S2 (`Text-extraction/s2/`, C++).
Axes: redundant copies, memory footprint, latency. No architecture changes proposed.

Every finding below is marked with how it was established:

- **[executed]** — reproduced by running code on this host
- **[measured]** — numbers from a benchmark run on this host (13th-gen i7, WSL2, Go 1.26)
- **[read]** — established by reading the code; the mechanism is certain, the cost is arithmetic
- **[relayed]** — found by a reviewing agent, mechanism plausible and consistent with the code, but not independently confirmed here

---

## Summary

The **input** path is genuinely zero-copy and well built. S0 writes the payload into the
mmap with a single `memmove`; S2 reads it in place through `std::span` with no container
ever constructed from mapped bytes; the ring's release-publish ordering is correct and
there is no `msync`. Span recording in `normalize` aliases the body with no copy. These
are the parts that were designed for this and they hold up.

Everything expensive is somewhere else:

1. Two resource paths grow without bound and eventually brick the system — the ring's
   data region and the extracted-output directory. Both are **verified by execution or
   grep**, not inferred.
2. The **output** path costs four copies of the extracted text and one `write(2)` per
   4 KB.
3. `strictJSON` allocates 5× the body and spends 52 ms per 8 MiB request, and on one
   shape of input burns 222 ms before the request is refused anyway.
4. The documented memory bound (`max_inflight × max_body_bytes = 128 MiB`) excludes four
   of the largest consumers.

---

## Critical

### C1 — `pf_data`'s data region is a one-shot bump allocator **[executed]**

`Interception/pfdata/ring.go:104,150,158-161`

`r.dataOffset` is set once to `dataFloor` and only ever incremented. Nothing resets it,
nothing wraps it, and `read_pos` advancing reclaims nothing — the one piece of
information needed to reclaim is read at `:143` and discarded. The descriptor ring
correctly guards `wp-rp >= capacity` (`:144`); the data region has no such guard.

Reproduced: a 4 MiB region with the consumer draining to `write_pos` after **every single
submit** — so nothing is ever outstanding — accepted 1022 submits of 4 KiB and then failed
permanently with `pfdata: data region full`.

With the shipped `data_size: 268435456`, usable data space is ~255.75 MiB for the process
lifetime. That is ~65,000 4 KiB prompts, or ~31 maximum-size uploads. After that
`Submit` → `ErrRegionFull` → `ErrEvaluate` → every surface fails closed with a 502
**forever, until S0 restarts**.

Second cost: every submit touches fresh pages of a file on tmpfs, so RSS climbs
monotonically to the full region size and never returns. A long-lived S0 ends up holding
256 MiB of RAM regardless of load.

Related, same site: the `uint32` overflow guard at `:169-171` runs *after* `allocate` has
already advanced `dataOffset` and copied the bytes, so that error path leaks region space
that is never reclaimed. Move the guard above `:164`.

### C2 — extracted output is never deleted, into a tmpfs that is already oversubscribed **[read]**

`Interception/transport/shm_status.go:162-165`, `Text-extraction/s2/src/output_writer.cpp`

Nothing unlinks `<id>.txt`. `grep os.Remove` across `transport/` finds only the stale
socket. On the S2 side the only `std::filesystem::remove` calls are `.part` cleanup on
failure. S1 is the only reader and the only party that knows the file has been consumed;
`extractOne` is the natural unlink point and does not do it.

The budget it consumes:

| Occupant | Size | Source |
|---|---|---|
| `tmpfs.size` | 400 MB | `s2-pfdemo.yaml:45` |
| input region | 256 MiB (grows to fully resident, C1) | `:57` |
| status region | 256 KB | `:61` |
| xberg temp | 64 MB budgeted | `:46` |
| **left for output** | **~78 MB** | — |

Against that, one request is permitted to emit 100 MB (`max_content_size`, `:88`) and four
run concurrently (`workers: 4`). When the tmpfs fills, `fwrite` in
`json_unescape_to_file` fails → `partial = true` → `stop_te` set. From that point
**every** document is silently reported truncated. A capacity miscalculation becomes a
permanent DLP degradation on clean traffic.

`config.cpp:validate()` checks `max_input_bytes <= input_shm.size` but never checks
`workers × max_content_size` — or even `input_shm.size + status_shm.size` — against
`tmpfs.size`. A few lines there would turn this into a startup error instead of a runtime
`stop_te` storm.

There is also a DLP angle: the full plaintext of every document ever inspected sits in RAM
for the host's uptime. `use_cache: false` is enforced specifically to keep decrypted text
off disk; this undoes that for the output side.

### C3 — extraction output is not admission-controlled, and is held twice **[read]**

`Interception/transport/shm_status.go:164`, `transport/shm_server.go:241,275`

`readOutput` is a bare `os.ReadFile` with no cap. The Go side applies none, and neither
`max_body_bytes` nor the inflight limiter covers extraction output — it enters the process
after admission. S2's own cap is 100 MB, and `max_compression_ratio: 1000` is explicitly
allowed.

The bytes are then live twice: once in `results[i].body` and once in `ir.Body` after the
append at `:275`. `results` is not released until `attachExtracted` returns, so peak is
**2 × total extracted bytes**.

One admitted ~5.9 MiB DOCX expanding 1000:1 → S2 caps at 100 MB → Go holds 200 MiB from a
single request. × 16 concurrent captures = 3.2 GiB, against a documented 128 MiB.

### C4 — `statusHub.pending` has a cap but no eviction **[read]**

`Interception/transport/shm_status.go:120-122,134-137`

Entries are removed only by a matching `wait(id)`. A completion nobody ever waits for stays
forever. Once `len(pending) == 1024`, the guard at `:120` silently **drops every future
early arrival** — and early arrival is the documented normal case (`:29-33`: S2 can finish
before S1 has read the submit off the socket).

Entries strand whenever a batch times out: `attachExtracted` runs N concurrent waits and on
`ctx` expiry the siblings' completions land in `pending` with no future claimant. 512
timed-out 2-file batches is enough. Once poisoned, every request S2 answered in 5 ms blocks
the full `call_timeout_ms: 30000` and then fails closed.

Two adjacent issues at the same site:

- `wait`'s `unregister()` (`:143-147`) races `drain`'s already-completed handoff: a waiter
  that times out just as its completion was delivered to the now-orphaned buffered channel
  loses it, and leaks the corresponding `.txt`.
- `Close` closes the waiter channels at `:177`. A receive from a closed channel yields
  `Completion{}` with a **nil error**, and `Status == 0 == StatusPassed` — so `extractOne`
  proceeds to `readOutput` and only fails closed by accident, because the file read errors.
  One `ok` check from being correct.

### C5 — `strictJSON` allocates 5× the body and can burn 222 ms before the request is refused **[measured]**

`Interception/normalize/normalize.go:172,296,332`

`strictJSON` runs unconditionally for known providers, using `json.Decoder.Token()` per
token. For a string *value*, `Token` falls into `dec.Decode(&any)`, which buffers the whole
value and does an unconditional `string(s)` copy.

Measured on this host:

| 8 MiB body | `strictJSON` alone | full `Normalize` | allocs | allocated |
|---|---|---|---|---|
| one ~5.9 MiB base64 attachment | **52.6 ms** | 58.1 ms | 126 | **42.0 MiB** |
| ~171k small message objects | **221.6 ms** | 252.3 ms | **3,613,602** | 69.2 MiB |

So the guard whose comment (`:283-286`) advertises it as *avoiding* a redundant full pass
costs ~5× the pass it replaced and allocates 5× the body.

**Correction to note:** this is GC churn, not retained memory. I measured live-heap delta
across the call at **+5 KiB** — the 42 MiB is collectible immediately. An earlier draft of
this review claimed a +32 MiB live spike and 512 MiB of RSS; that is wrong. The cost is
allocator and GC throughput plus 52 ms of latency, not footprint.

The second row is the sharper problem: 8 MiB in, **222 ms of single-core CPU out, and then
the request is rejected anyway** with `too many text spans`. `strictJSON` runs at `:172`;
the span ceiling is consulted at `:187`. The ceiling protects nothing against this input.
16 concurrent such requests is ~3.5 s of CPU with every other capture queued behind it.

---

## Important

### I1 — 4 KB streaming buffer with no `setvbuf`: one `write(2)` per 4 KB **[read]**

`Text-extraction/s2/src/xberg_processor.cpp:279`, `src/output_writer.cpp:98`

`kBufSize = 4096`, and `open_content` uses plain `fopen`. `grep setvbuf` across `src/`,
`include/`, `libte-log/`, `libte-detect/` → **zero hits**, so glibc sizes the stdio buffer
to `st_blksize` (4096 on tmpfs). A 4096-byte `fwrite` into a 4096-byte buffer neither
coalesces nor batches: every flush becomes one kernel entry, *and* the stdio buffer still
costs a full `memcpy` — so the 4 KB buffer buys an extra copy and no batching.

12 MB of text → 3,072 `write` calls. 100 MB → 25,600. Two lines fix it: `setvbuf` with a
per-worker 1 MB buffer, and `kBufSize` at 64–256 KB.

### I2 — the `.meta.json` path is dead **[read]**

`Text-extraction/s2/src/output_writer.cpp:86,130`, `src/xberg_processor.cpp:411`

`grep -rn 'meta\.json|\.meta' --include=*.go Interception/` → **zero hits**. `shm_status.go`
reads only `<id>.txt`. Per successful request S2 pays, for a file with no consumer: one
heap allocation for `metadata_json`, ~7 path-string allocations, and **4 syscalls**
(`open`, `write`, `close`, `rename`) — half of the 8 fixed syscalls per request. It also
puts a second file per request into the tmpfs from C2.

### I3 — `queue.capacity: 4096` against 4 workers is a tail-latency generator **[read]**

`s2-pfdemo.yaml:20`, `src/shm_reader.cpp:157-174`

The reader admits descriptors until `try_enqueue` fails, i.e. up to 4096 in flight. At a
realistic 200 ms/PDF the 4096th waits `4096/4 × 200 ms ≈ 205 s` — S1's wait is bounded by
`call_timeout_ms: 30000` and gave up long ago. S2 then extracts a result nobody reads and
writes an output file nobody deletes (C2). The 4096 admitted descriptors also pin their
payloads in the input region, so S0 cannot reclaim there either.

The backpressure *mechanism* is right (`:159-172` holds the descriptor in the ring rather
than dropping it, and says why). Only the depth is wrong; `2 × workers` puts the
backpressure where the design intends.

### I4 — byte-at-a-time unescape loop **[read]**

`src/xberg_processor.cpp:293-297,316-349`

`emit()` is three conditionals and a single-byte store per output byte, called for every
non-escape character. Extracted text is overwhelmingly long runs with no backslash, so the
common case is a scalar loop where `memchr` + bulk `memcpy` would do. The `buf_pos`
dependency and the `error` load prevent vectorization. `detail::json_unescape` (`:173-209`)
has the same shape on the non-streaming path.

### I5 — implicit `strlen` over the results JSON, then a second pass to parse it **[read]**

`src/xberg_processor.cpp:500,582`

`parse_first_result_to_file(results, …)` takes `std::string_view`; `results` is a `char*`,
so the conversion calls `char_traits::length` — a full pass over a buffer that can be
hundreds of MB, to recover a length xberg already knew. The parser then walks it again. The
cost lands inside the `t4→t5` "parse+stream" bracket the timing log reports, so it is
currently misattributed to parsing.

There is no length-returning variant in the ABI, so it cannot be removed outright — but
`scan_string`/`skip_value` only need "is there a NUL here", so a `const char*` parser would
make one pass instead of two.

### I6 — the logger takes a refcount per call, blocks workers, and always writes to stderr **[read]**

`Text-extraction/libte-log/include/te/log.h:94-99`, `libte-log/src/log.cpp:38,57,66`

Four compounding issues, at ~3 log lines per request on the hot path:

1. `get()` returns `std::shared_ptr<spdlog::logger>` **by value**, so every `TE_LOG_*` —
   including a `TE_LOG_DEBUG` at a filtered-out level — does an atomic increment and
   decrement on one shared control block, from every worker, on the same cache line.
   Returning `const&` or a raw pointer removes it entirely.
2. `async_overflow_policy::block` routes through `mpmc_blocking_queue::enqueue`, which
   takes a global `std::mutex` plus a CV wait for every line — so a worker holding no lock
   of its own still blocks behind I/O done by the background thread. **[relayed]** for the
   spdlog internals; the policy choice is verified in `log.cpp:57`.
3. "Always add stderr with color" (`:38`) is unconditional, so the file sink is never the
   only sink. `ansicolor_sink::sink_it_` ends in an `fflush` and, with color, issues
   several `fwrite_bytes` to unbuffered stderr. **[relayed]**
4. `flush_on(spdlog::level::warn)` (`:66`) adds a sink flush per warning — so an error
   storm is exactly when logging gets most expensive.

Failure mode worth stating: stderr redirected to a pipe with a slow reader → background
thread blocks in `write` → queue fills → **all** extraction threads block in `enqueue`.
Throughput goes to zero waiting on a log line.

### I7 — the inflight slot is released while the body is still live **[executed]**

`surfaces/gateway/gateway.go:309,326-330`, `surfaces/mitm/proxy/proxy.go:210,235`

The comment at `gateway.go:326-328` asserts: *"The request body is no longer referenced by
anything we own once Do returns."* **That is false.** Three links, each verified:

1. `http.NewRequestWithContext(..., bytes.NewReader(body))` at `:309` →
   `net/http/request.go:932-938`: for a `*bytes.Reader` the constructor stores
   `snapshot := *v` in a `req.GetBody` closure. The snapshot is a copy of the *struct*,
   whose `s []byte` field still points at our `body`. So `out.GetBody` retains the body.
2. `net/http/transport.go:715`: `resp.Request = origReq`, and `origReq := req` at `:619`
   is the caller's request — our `out`.
3. `forward` holds `resp` until `streamBody(w, resp.Body)` returns at `:360`.

So `body` is reachable as `resp` → `resp.Request` → `GetBody` closure → `snapshot.s`, for
the entire response stream. Note the body is *not* kept alive by `forward`'s own frame:
Go's precise stack liveness drops the `body` local after its last use at `:313`, so this
retention path is the only one — and it is enough.

Reproduced directly (8 MiB body, response held open, every local we own dropped):

```text
resp.Request.GetBody() replayed 8388608 bytes AFTER Do returned
heap with resp live = 8736 KiB; after dropping resp = 533 KiB; delta = 8203 KiB
```

The body is not merely reachable — it is intact and fully replayable, and the heap delta on
dropping `resp` matches the body exactly.

The slot *is* released, so admission proceeds; the memory is not. The real bound becomes
`(open upstream streams) × max_body_bytes`, limited only by `max_conns: 1024` → 8 GiB,
which is the exact failure the limiter exists to prevent. The intent behind the early
release is sound (a streamed completion can hold a slot for minutes); it just does not
achieve what the comment claims.

`proxy.go` has the same shape and is more direct about it: `defer release()` fires when
`DoFunc` returns, but the body handed to goproxy at `:235` is used by a round trip that
happens afterwards. **[read]** — not separately reproduced, but the mechanism is the same.

Setting `out.GetBody = nil` after `Do` returns breaks link 1 and is a one-liner; it is safe
because `GetBody` exists for redirect and retry replay, both already finished by then.

### I8 — one unbounded goroutine per attachment **[read]**

`transport/shm_server.go:243-250`

No worker cap; `requestIDs` is bounded only by `maxSubmitBatch = 1024`. A single body with
1024 inline attachments (legal — `normalize.maxAttachments` is 1024) spawns 1024
goroutines, 1024 concurrent `os.ReadFile` calls, and 1024 unbounded allocations (C3), × 16
concurrent captures. `wg.Wait()` keeps all of it plus `results` alive until the slowest
finishes — up to the full 30 s timeout, long after the client gave up. Bounding this to
S2's own `workers` count would cap it without losing parallelism.

### I9 — `ir.Body` append is not pre-sized, though the total is already computed **[read]**

`transport/shm_server.go:253-269`

`append` doubling means `O(log N)` reallocations and up to 2× the final size memmoved, on
top of the `os.ReadFile` copy — so ~3× total extracted bytes copied. `total` is computed in
the loop at `:266-269`, one pass too late to use. Summing first and doing
`make([]byte, 0, total)` removes every realloc.

### I10 — 100 µs idle poll burns CPU at zero load **[read]**

`src/shm_reader.cpp:18,93`

`sleep_for(100us)` is a `clock_nanosleep` plus hrtimer arm plus reschedule per iteration,
~6–10k wakeups/s forever. It also pulls `ring_header`'s first cache line from S0's core
every 100 µs. It buys ~50 µs mean admission latency against extractions measured in
hundreds of ms. `request_queue.h:28-31` claims an idle S2 consumes no CPU; this is the one
thing contradicting it. Adaptive backoff (tight poll briefly after activity, 1–2 ms when
idle) keeps the latency and removes the idle cost.

### I11 — WITHDRAWN: the xberg enrichment flags are already off by default **[executed]**

This finding was raised as "the yaml leaves `images`, `pages`, `chunking`,
`include_document_structure`, `enable_quality_processing`, `language_detection` and
`keywords` unset, so xberg populates them into a results JSON S2 discards — and `images`
could make the JSON exceed the input document." **The premise is wrong.** It does not
survive checking the actual defaults.

Two facts make it checkable rather than a guess. `xberg_config` (`include/s2/config.h:71-76`)
renders the yaml `xberg:` block verbatim to JSON, so anything unset takes xberg's own
default. And the ABI exposes both `xberg_extraction_config_default()` (`xberg.h:12158`) and
`xberg_extraction_config_to_json()` (`:11481`), so the defaults can simply be dumped. Doing
that:

| Flag | Default | Settable via the yaml? |
|---|---|---|
| `images` | **null** (off) | yes |
| `pages` | **null** (off) | yes |
| `chunking` | **null** (off) | yes |
| `keywords` | **null** (off) | yes |
| `language_detection` | **null** (off) | yes |
| `include_document_structure` | **false** | yes |
| `table_anchors` | **false** | yes |
| `enable_quality_processing` | **true** | yes |

Six of the seven are already off, and `table_anchors` too. The alarming part of the original
finding — base64 image payloads bloating the JSON — is **false**: `images` is null, so
nothing is emitted. The "60+ MB JSON" scenario cannot occur from defaults.

What survives is small and honest: **`enable_quality_processing` is the one flag on by
default.** The ABI documents nothing about it beyond the getter, so its cost is unknown — it
is a candidate to A/B against a real corpus the same way `extract_tables: false` was, not a
finding. Measure before changing it.

**`extract_tables: false` is verified load-bearing — leave it alone.** `pdf_options` itself
defaults to null, so the relevant default is inside `PdfConfig`, where
`xberg_pdf_config_default()` reports **`extract_tables: true`**. The explicit `false` is
therefore a real change, which is consistent with the 2.5x speedup measured through the
daemon (21.9s -> 8.9s on the same corpus, byte-identical content).

Supplying a partial `pdf_options` also does not disturb its siblings. Rendering the real
`s2-pfdemo.yaml` block through `from_json` -> `to_json` resolves to the default `PdfConfig`
with exactly one field changed:

| PdfConfig field | Default | Ours |
|---|---|---|
| `extract_tables` | true | **false** |
| `extract_images`, `extract_annotations`, `allow_single_column_tables`, `ocr_inline_images`, `reading_order` | false | false |
| `extract_metadata`, `extract_form_fields` | true | true |
| `passwords`, `hierarchy`, `top_margin_fraction`, `bottom_margin_fraction` | null | null |
| `backend` | "native" | "native" |

The same pattern holds for the other partial blocks: `security_limits` keeps the five values
we set and takes `max_entity_length`, `max_iterations`, `max_xml_depth`,
`max_table_cells: 100000` and `max_pages: null` from defaults; `concurrency` takes
`max_concurrent_ocr: null`. So partial blocks are safe here — serde fills the rest from the
struct's own defaults rather than zeroing them.

Two incidental notes from the same dump, neither a defect:

- `use_cache` defaults to **true**. That is exactly why `config.cpp:144` hard-rejects a
  truthy value rather than relying on the default. The guard is load-bearing, not
  belt-and-braces.
- The default config carries a large `url` block (a crawler with `download_documents: true`,
  `allow_local_file_inputs: true`, `allow_file_uris: true`). It is inert on our path: it
  governs `xberg_extract_input_from_uri`, and S2 only ever calls
  `xberg_extract_input_from_bytes` (`xberg_processor.cpp:544`). Worth knowing it is there if
  URI input is ever added.

**Lesson for the rest of this review:** every remaining `[relayed]` item is a claim whose
mechanism is plausible and whose *magnitude* is unverified. I11 is what that looks like when
it is wrong — a real settability observation wrapped around a false assumption about
defaults, with a vivid scenario attached. Treat the `[relayed]` tags as "check this next",
not as findings.

### I12 — base64 `RawStdEncoding` fallback allocates a second full-size buffer **[read]**

`transport/shm_payload.go:83-96`

On the unpadded path the buffer from `:83` — already partially written by the failed
`Decode` — is dropped and a fresh one allocated at `:89`. ~6 MiB of immediate garbage plus a
wasted decode pass, on a path the comment at `:70-72` says is expected. A `len(enc)%4`
check up front picks the encoding without the double pass; both `DecodedLen` values are
within 2 bytes, so one buffer serves either.

### I13 — REDACT rewrite buffer starts at zero capacity **[relayed]**

`surfaces/gateway/gateway.go:264`, `surfaces/mitm/proxy/proxy.go:286`

`var buf bytes.Buffer` with no `Grow`, then one `Write` per gap. Final size is known to
within `len(redactions) × len(marker)`. With `engine.maxRedactions = 4096` spans that is
~14 reallocations and ~2× the body in memmove. One `buf.Grow` call removes it.

---

## Minor

| # | Site | Issue |
|---|---|---|
| M1 | `xberg_processor.cpp:579,404` **[read]** | `mime_out` is allocated and unescaped per request, and never read — `extraction_result` has no MIME field at all. Pure waste, one malloc/free per request. |
| M2 | `output_writer.cpp:32-51,98-130` **[relayed]** | ~20 small heap allocations per request purely to build path strings. A per-worker `char[PATH_MAX]` + `snprintf` makes it zero — which is what `worker_pool.h:7` already claims. |
| M3 | `xberg_processor.cpp:287-290` **[read]** | `total += buf_pos` sits outside the success branch, so on a short write `output_size` reports bytes that are not on disk. `stop_te` is still set correctly, so it is a reporting bug, not a safety hole. |
| M4 | `transport/control.go:185-209` **[read]** | The verdict costs 5 `write(2)` + 5 `read(2)` for a message that fits in one 64-byte frame. `writeSubmit` already does the right thing — one buffer, one write. ~20–50 µs/request, mostly scheduler latency. |
| M5 | `worker_pool.h:66-68` **[relayed]** | `running_`/`processed_`/`failed_` unpadded and adjacent: one cache line RMW'd by every worker per request. `request.h` gets this exactly right for the cross-process structures and then the process-local hot counters do not. |
| M6 | `shm_status.go:74-86` **[read]** | `reader()` holds `h.mu` across `pfstatus.Open` (open + stat + mmap). Once S2 is up this is one-shot; while S2 is down it is a failing syscall under the mutex every 2 ms. |
| M7 | `pfstatus/reader.go:100` **[read]** | `var out []Completion` grown by `append` when `wp-rp` is already known at `:96`. ~12 reallocations on a full-ring burst. |
| M8 | `gateway.go:147`, `proxy.go:198`, `checksvc.go:111` **[relayed]** | `uuid.NewString()` with no `uuid.EnableRandPool()`: a `crypto/rand` read + 36-byte string per request. On the gateway it happens before admission, so even 503'd requests pay it. |
| M9 | `shm_server.go:188` **[read]** | `fmt.Sprintf("pf-%d", …)` — reflection plus 2 allocs where `"pf-" + strconv.FormatUint` is 1. |
| M10 | `output_writer.cpp:57,107` **[read]** | `fflush` immediately before `fclose` is redundant, though it does let the flush error be distinguished. No syscall cost. Noted only because `fflush` was asked about. |

---

## Copy count

### S2: worker pickup → text on disk

Document bytes: **one copy**. Extracted text: **four**, two of them removable by S2 alone.

| | Site | What moves |
|---|---|---|
| — | `worker_pool.cpp:98-99` | **no copy** — `std::span` over the mmap |
| — | `worker_pool.cpp:104` → `detect.cpp:25-27` | **no copy** — pointer forwarded to `slice::from_raw_parts` |
| C1 | `xberg_processor.cpp:544` `xberg_extract_input_from_bytes` | full document into a Rust-owned `Vec<u8>` — **ABI-forced** |
| C2 | `xberg_processor.cpp:567` `xberg_extraction_result_results` | full extracted text, serde-serialized and JSON-escaped into one heap `String` — **ABI-forced**, shrinkable via I11 |
| — | `xberg_processor.cpp:582` | no copy, but a full `strlen` read pass (I5) |
| C3 | `xberg_processor.cpp:293-297` `emit()` | text, byte-at-a-time, into the 4 KB stack buffer — **removable** |
| C4 | `xberg_processor.cpp:287` `fwrite` | text, `memcpy` into glibc's 4 KB stdio buffer — **removable** |
| C5 | kernel `write(2)` | text, `copy_from_user` into tmpfs pages |
| — | `output_writer.cpp:120` `rename` | no data movement |

C1 and C2 are forced: `xberg.h` offers only `_from_bytes` (which takes ownership) and
`_from_uri` (unusable — the payload is a byte range inside one large shm file), and the only
exits from an `ExtractionResult` are `_results()` and `_to_json()`, both full JSON strings.
`xberg_extracted_document_content`, which would return raw unescaped text and eliminate C2
and C3 entirely, is unreachable from an extraction. **[relayed]** — worth re-confirming
against the ABI header before accepting it as a hard limit.

Metadata adds 3 more copies on top, all of them waste (I2).

### Go: one 8 MiB request body carrying a ~5.9 MiB PDF

Note the framing: `max_body_bytes: 8388608` applies to the JSON envelope, and base64
inflates 4/3, so the effective inline-file ceiling is **~5.9 MiB**. An 8 MiB PDF produces a
10.67 MiB body and is refused.

| # | Site | Bytes | Verdict |
|---|---|---|---|
| 1 | `internal/httpx/readbody.go:51-52` | 8 MiB | Unavoidable, and **well done** — `Content-Length`-clamped pre-sizing, one allocation, no `io.ReadAll` doubling |
| 2 | `normalize.go:296` decoder buffer growth | ~16 MiB of memmove | Avoidable — C5 |
| 3 | `normalize.go:332` `unquote` → `string` | 8 MiB | Avoidable — C5 |
| 4 | span recording | **0** | **Zero-copy and correct** |
| 5 | `shm_payload.go:83-84` base64 decode | 5.9 MiB | Unavoidable in principle. **[measured]** 17.2 ms, 486 MB/s, 1 alloc |
| 6 | `pfdata/ring.go:159` → mmap | 5.9 MiB | **Optimal** — one memmove, no temporary |
| 7 | `shm_status.go:164` `os.ReadFile` | extracted text, unbounded | Avoidable — C3 |
| 8 | `shm_server.go:275` append | extracted text again | Avoidable — C3, I9 |

**~6 full copies of the payload for one request, of which 3 (#2, #3, #8) are pure waste.**
`submitPayloads(ir)` / `Evaluate(ctx, ir)` pass `InterceptRequest` by value, but that is
~120 bytes of header, not the body — correct.

---

## Is peak RSS bounded as documented?

No. The documented bound is `max_inflight × max_body_bytes = 16 × 8 MiB = 128 MiB`.
Four of the largest consumers are outside the limiter's scope entirely:

| Component | Worst case | In the documented bound? |
|---|---|---|
| Admitted body buffers | 16 × 8 MiB = 128 MiB | Yes — the only term counted |
| `strictJSON` allocation churn | 42 MiB/request, GC-collectible **[measured]** | No — but **not** retained; a throughput cost, not footprint |
| base64 decoded payloads | 16 × 5.9 MiB ≈ 94 MiB | No |
| Extracted text (`results` + `ir.Body`, 2×) | 16 × 2 × 100 MB = **3.2 GiB** | No — C3 |
| Ring data region (dirty tmpfs pages, never reclaimed) | **256 MiB, permanent** | No — C1 |
| Output `.txt` files on tmpfs, never unlinked | grows to the tmpfs limit | No — C2 |
| Bodies pinned past slot release | up to `max_conns × max_body_bytes` = 8 GiB **[executed]** | No — I7 |
| Extraction goroutine stacks | 16 × 1024 × 8 KiB = 128 MiB | No — I8 |

The limiter itself is correct and well written — the fast path allocates no timer, and
admission is placed before the body read on all three surfaces. The bug is not the limiter;
it is what sits outside it.

---

## Latency: the 2 ms status poll

A completion posted at a uniform point in the tick waits `U(0, 2ms)`: mean +1.0 ms,
p99 +1.98 ms. For a PDF this is noise. For a small text file extracting in ~1 ms it
**doubles** end-to-end latency, so the comment at `shm_status.go:42-43` ("well under the
millisecond-scale noise of an extraction") holds for documents but not for small payloads.

**It does not compound across an N-file batch** — `attachExtracted` runs all N waits
concurrently and `drain` delivers every unread slot in one pass, so batch latency is `max`
over files, not `sum`. That part is correctly designed.

---

## What is genuinely well done

Checked adversarially, and these hold:

- **`ring.Submit` is a single memmove into the mapping** with correct release-publish
  ordering, correct alignment for the `unsafe.Pointer` casts, and **no `msync`** — right,
  since coherence on one host comes free through the page cache. **[measured]** 513 µs for
  8 MiB, i.e. memory-bandwidth-bound. Go has no release-only store so the publish compiles
  to a full barrier, but that is ~25 cycles against a 513 µs memcpy — leave it.
- **S2 never constructs a container from mapped bytes.** `std::span` in `worker_pool`,
  `string_view` for the filename, pointer forwarded into the Rust detector.
  `grep 'std::vector<uint8_t>|std::string(reinterpret_cast|std::string(base'` → zero
  matches. The only copy out of the mapping is the 64-byte descriptor at
  `shm_reader.cpp:117`, which is a deliberate and correct TOCTOU defence with a comment
  saying so.
- **`normalize` is truly zero-copy for spans.** `ir.Body = body` aliases, `jsonparser.Get`
  aliases, `subsliceOffset` is pointer arithmetic with a fail-loud invariant check. The
  `Span` contract in `model/model.go:59-79` is the clearest documentation in the repo.
- **`request.h`'s cache-line discipline.** `ring_header` is three explicitly padded lines
  with `write_pos` and `read_pos` separated; `request_descriptor` and `completion_status`
  are `alignas(64)`, exactly 64 bytes, `static_assert`ed so they stay that way. There is
  even a `static_assert(is_always_lock_free)` so the atomics cannot degrade to a lock table.
- **No lock is held across I/O, an extraction, or an allocation anywhere in S2.**
  `status_writer::post` holds its mutex for a 64-byte copy and two atomics, with a comment
  explaining why publication must be serialized.
- **The results JSON is parsed by a hand-rolled single-pass streaming scanner**, not a DOM
  parser — correct choice; simdjson would need the whole document plus a ~2× tape.
- **One `xberg_session` per worker**, built once, with a comment recording that this
  replaced per-request config JSON parsing. `create_directories` hoisted to the constructor.
  Stack buffers for MIME and filename instead of a `std::string` per request.
- **No `fsync`/`fdatasync` anywhere in S2** — right for tmpfs, and the single most
  expensive syscall this code could have made.
- **`httpx.ReadBody`'s `Content-Length`-clamped pre-sizing** — avoids `io.ReadAll`'s
  reallocations *and* refuses to let `Content-Length` inflate the allocation past the cap.
  Both halves matter and both are right.
- **Batch waits are concurrent, not serialized** (`shm_server.go:243-249`).
- **`roundTrip`'s watchdog-ownership handoff** (`shm_client.go:300-317`) correctly solves
  late-deadline-poke-on-a-recycled-connection.
- **`engine/stub.go:95-97`** — someone already found and removed a full-body `bytes.ToLower`
  on this exact axis, and left the reasoning behind.
- **The signal handler sets a flag and nothing else** (`server.cpp:28-34`), with a comment
  recording that the previous `notify_all()` version was async-signal-unsafe.

---

## Suggested order, if these get fixed

1. **C1** — reclaim the ring data region against `read_pos`. The process currently bricks
   itself, and holds 256 MiB permanently.
2. **C2** — unlink the output after reading, and cross-check
   `workers × max_content_size + regions` against `tmpfs.size` in `config.cpp:validate()`.
   Turns a silent `stop_te` storm into a startup error.
3. **C3 + I9** — cap `readOutput`, pre-size `ir.Body` from the known total. Removes the
   3.2 GiB term.
4. **C5** — replace `strictJSON`'s `Decoder.Token` walk with a non-materializing scanner,
   or at minimum move the span-ceiling check ahead of it so the cheap rejection happens
   first.
5. **I1** — `setvbuf` + a 256 KB `kBufSize`. Two lines, removes 99.6% of the write syscalls
   on large outputs.
6. **C4** — evict from `pending` on a TTL, and add the `ok` check on the waiter-channel
   receive.
7. **I2** — delete the `.meta.json` path. Nothing reads it; M1 goes away with it.
8. **I3, I6, I4** — queue depth, logger, `memchr` unescape.
9. **I7** — `out.GetBody = nil` after `Do` returns. One line, and it restores the memory
   bound the early slot release was written to protect.

**I11 is withdrawn** — the flags it named are already off by xberg's defaults. See its
section for what that says about the other `[relayed]` items.
