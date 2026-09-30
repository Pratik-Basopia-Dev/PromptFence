# PromptFence — Architecture & Design

**Status:** Design (validated)
**Date:** 2026-09-04
**Scope:** local-first DLP for AI and data-aware applications
**This is the single source of truth.** It covers the goals, the service topology, the
detection design (with worked examples), the model choices, and the open items.

---

## 1. What PromptFence is

PromptFence sits between applications and external AI/model services, inspecting data
before it leaves the device and enforcing configurable DLP policies to prevent sensitive
information — **secrets, source code / IP, PII, PCI, PHI, and other protected data** —
from being transmitted. It is not limited to AI coding tools: any AI or data-aware
application (chat clients, MCP tools, local-model apps, native desktop apps) is in scope.

Two hard product commitments drive every decision:

1. **Local-first.** Sensitive content is inspected and enforced **on the customer's
   machine**. Raw prompt/document bytes never transit our SaaS. No per-request cloud call.
2. **Never silent.** Every enforcement action (ALLOW / WARN / REDACT / BLOCK) is visible to
   the user. Slow scans say so — "scanning", without a completion fraction, since no stage
   reports one to S1 — and they never freeze the workflow unexplained.

**Target buyer:** CTO / CISO at 20–200-developer teams. **Fail-closed for secrets.**

**Goals:** intercept AI-bound traffic across four capture surfaces (browser
extension, MCP redirect, local base-URL / reverse-proxy, and a scoped HTTPS MITM
for native apps); detect secrets/PCI/PII/PHI +
source/IP; enforce ALLOW/WARN/REDACT/BLOCK locally; SaaS control plane for
policy, signed rule-packs, dashboard, billing.

**Non-goals:** no cloud inspection of raw content; no network-gateway deployment
(endpoint-local only); no custom model training (we consume off-the-shelf models + ported
rule data).

---

## 2. Service map

The local data plane is a small set of cooperating services. Go owns control and
enforcement; C++ owns the heavy native detection work.

| # | Service | Language | Responsibility | Timing |
|---|---|---|---|---|
| **S0** | Interception & Enforcement | **Go** (+ JS/TS clients) | four capture surfaces (browser · MCP · base-URL · scoped MITM); apply ALLOW/WARN/REDACT/BLOCK on the outbound request | inline |
| **S1** | Main Core | **Go** | API, orchestration, routing, policy engine, findings+score → decision, dashboard, config, policy cache | — |
| **S2** | Text Extraction + OCR | **C++** | xberg/Kreuzberg wrapper; extract text from files/documents | on demand |
| **S3** | Deterministic Engine | **C++** | Vectorscan (structured PII/PCI/PHI) + Kingfisher (secrets) + validators | **synchronous (~5 ms)** |
| **S4** | NER Engine | **C++** | ONNX Runtime + **GLiNER2-PII** model; fuzzy PII/PHI | **async** |

**Transport between services:** **shared memory / mmap** for payloads (zero-copy),
**UDS** for control messages (§9).

---

## 3. Topology

```mermaid
flowchart TB
    subgraph EDGE["S0 — Interception & Enforcement (Go)"]
        BROWSER["Browser extension<br/>(web AI apps)"]
        MCP["MCP client redirect<br/>(mcp.json)"]
        BASEURL["Base-URL / reverse-proxy<br/>(Ollama, LM Studio, config-URL apps)"]
        PROXY["Scoped HTTPS MITM proxy<br/>(elazarl/goproxy) — native apps, no other path"]
        ENF["Enforcer<br/>ALLOW / WARN / REDACT / BLOCK"]
    end

    subgraph GO["S1 — Main Core (Go)"]
        ROUTER["Router<br/>(plain text → skip extraction)"]
        POLICY["Policy engine"]
        DECISION["Findings + score → Decision"]
        CFG["Config / policy cache"]
    end

    subgraph NATIVE["Native detection services (C++)"]
        S2["S2 — Text Extraction + OCR"]
        S3["S3 — Deterministic Engine<br/>Vectorscan + Kingfisher + validators"]
        S4["S4 — NER Engine<br/>ONNX Runtime + GLiNER2-PII"]
    end

    BROWSER --> ROUTER
    MCP --> ROUTER
    BASEURL --> ROUTER
    PROXY --> ROUTER

    ROUTER -- "file / document" --> S2
    S2 -- "te_status only" --> ROUTER
    S2 -- "one content.txt + per-part metadata<br/>(files under /output/&lt;request_id&gt;/)" --> S3
    ROUTER -- "SYNC" --> S3
    ROUTER -- "ASYNC job" --> S4
    S3 -- "fast result (~5 ms)" --> DECISION
    S4 -- "streamed findings" --> DECISION
    DECISION --> POLICY --> ENF
    CFG --> POLICY
```

> **Implementation status (S0 capture surfaces).** S0 exposes **four capture
> surfaces**, all config-driven (`capture.*` in `promptfence.yaml`), all
> default-on, all bound to loopback, and all sharing one fail-closed verdict
> pipeline (`normalize → S1 Evaluate → enforce`). The unified host
> `cmd/pfcapture` starts only the enabled surfaces. Three surfaces are
> **certificate-free**; only the MITM surface terminates TLS and needs a trusted
> CA.
>
> | Surface | Mechanism | Config key | Default | CA? |
> |---|---|---|---|---|
> | **Web AI** (ChatGPT, Claude.ai, Gemini, Copilot, Perplexity, any site) | Browser extension → cert-free ingest endpoint (`checksvc`) | `capture.browser.enabled` | on | No |
> | **MCP clients** (Claude Desktop, Cursor, …) | `mcp.json` stdio redirect → cert-free ingest | `capture.mcp.enabled` | on | No |
> | **Local model servers** (Ollama, LM Studio) + config-URL apps | Base-URL redirect → reverse-proxy gateway (`gateway`) | `capture.base_url.enabled` | on | No |
> | **Native chat apps** (ChatGPT / Claude desktop, and similar) | Scoped HTTPS MITM (`surfaces/mitm/proxy` + local CA in `surfaces/mitm/ca`) + MDM-pushed CA | `capture.mitm.enabled` | on | **Yes** |
>
> The certificate-free surfaces (browser and MCP) POST plaintext to a single
> shared loopback **ingest endpoint** (`checksvc`, `capture.ingest_listen`) and
> enforce the returned verdict client-side; each self-identifies via the
> `X-PromptFence-Source` header and is gated per-surface. The base-URL surface
> reuses the reverse-proxy gateway; the MITM surface decrypts only known
> provider hosts and tunnels all other TLS opaquely. Client artifacts live under
> [Interception/surfaces/](../Interception/surfaces/). See
> [Interception/docs/core-architecture.md](../Interception/docs/core-architecture.md)
> and [Interception/docs/native-chat-apps-interception.md](../Interception/docs/native-chat-apps-interception.md).

- Traffic is captured by **S0** and handed to **S1 Core**.
- **Core routes:** plain-text prompts go straight to detection; only files/documents detour
  through **S2** extraction/OCR. S2 returns only `{request_id, te_status}` to S1 and writes the
  extracted text — **one combined UTF-8 file per request** — its per-part metadata, and a
  `response.json` manifest as files under `/output/<request_id>/` on tmpfs, which **S3 reads directly**
  ([TE §3.1](../Text-extraction/doc/2026-09-14-te-architecture.md)).
- Detection is **two-phase**: **S3** runs synchronously (instant block); **S4** runs async,
  streaming findings.
- **S1** scores findings + applies policy; the decision is enforced by **S0** on the
  outbound request.

---

## 4. Detection design — two stages on two cost axes

This is the single most important idea. Detection runs in **two stages** whose costs scale
on **different axes**:

| | Stage 1 = **S3** deterministic | Stage 2 = **S4** NER |
|---|---|---|
| Finds | *structured* signals: cards, SSN, IBAN, API keys, JWTs, MRN | *fuzzy* signals: names, addresses, orgs, free-text conditions |
| Cost scales with | **# of patterns** (≈ flat) | **document size** (token count) |
| Latency | **~5 ms for 4 MB** | seconds → minutes for MB docs |
| Timing | **synchronous** — can block instantly | **async** — streamed |

```mermaid
flowchart TB
    IN["Extracted text"]

    subgraph S1["STAGE 1 — S3 Deterministic (sync, ~5 ms)"]
        VS["Vectorscan multi-pattern scan<br/>(locate: pattern-id + end offset)"]
        VAL["Validators<br/>Luhn / IBAN / Verhoeff / MRN / entropy / context"]
        KF["Kingfisher secrets<br/>+ entropy"]
        VS --> VAL --> KF
    end

    GATE{"secret / blocking PCI?"}
    BLK["BLOCK NOW (fail-closed)<br/>— before NER even starts"]

    subgraph S2box["STAGE 2 — S4 NER (async)"]
        MASK["Mask Stage-1 hits<br/>(shrink text the model sees)"]
        CHUNK["Chunk: ~384-word windows, ~15% overlap"]
        MODEL["ONNX Runtime + GLiNER2-PII<br/>names / addresses / free-text PHI"]
        MERGE["Dedupe / merge overlap spans"]
        MASK --> CHUNK --> MODEL --> MERGE
    end

    POL["Policy decision<br/>ALLOW / WARN / REDACT / BLOCK"]

    IN --> VS
    KF --> GATE
    GATE -- "yes" --> BLK
    GATE -- "proceed" --> MASK
    MERGE --> POL
    KF --> POL
    BLK -. "still completes NER for audit" .-> MASK
```

**Why two stages, concretely:**
- **S3** finds structured signals in ~5 ms regardless of document size → lets us
  **fail-closed on secrets instantly**, even for a multi-MB document.
- **S4** finds fuzzy signals no regex can match; it also only sees text **after S3 masks its
  own hits**, shrinking the slow model's workload.

### Why Vectorscan is the deterministic engine (benchmarked)

We benchmarked Vectorscan against Go stdlib `regexp` on this machine, identical patterns and
corpora:

| | Vectorscan | Go `regexp` (seq) |
|---|---|---|
| Throughput | **~750 MB/s, flat as #patterns grows** | collapses to **< 1 MB/s** at scale |
| 4 MB doc @ 1,000 patterns | ~5 ms | multiple seconds (≈ 15,000× slower) |
| Cost vs #patterns | ~constant (single-pass multi-match) | linear in #patterns |
| DB memory | ~5 KB/pattern (~25 MB @ 5,000) | comparable |
| Compile @ 5,000 patterns | ~12 s (cacheable, serialized) | fast |

Vectorscan wins everywhere and its cost is flat in pattern count — decisive. It has **no
capture groups** (returns pattern-id + end offset only), which is why S3 uses a
*locate-then-validate* two-step: Vectorscan locates, then a validator re-extracts the span
and confirms it (Luhn, checksum, context). The compiled DB is cached (recompiled only on
rule-pack change).

---

## 5. Worked example — Presidio data for PCI / PII / PHI

We **do not hand-write PII regexes.** We seed the deterministic rule pack from **Microsoft
Presidio's predefined recognizers** (MIT), plus libphonenumber and standard checksums.

### 5.1 How a Presidio recognizer decomposes

| Presidio part | PromptFence home | Notes |
|---|---|---|
| **Regex patterns** | S3 — Vectorscan | Ported as *data* (rule pack), in the RE2/Hyperscan common subset |
| **Context words** ("ssn", "card") | S3 — validator scoring | Nearby-token check adjusts confidence |
| **Checksum / validator** (Luhn…) | S3 — validator | Turns a candidate into a confirmed hit |
| **NER entities** (PERSON, LOCATION, MEDICAL) | S4 — GLiNER2-PII | ML, not regex — lives in NER |

> Porting caveat: RE2/Hyperscan have **no lookaround/backreferences**. Presidio patterns
> using them are rewritten to equivalent forms during the port, gated by the labeled-corpus
> CI (§12). Anything unportable becomes a validator-side check.

### 5.2 A credit-card number in a document (PCI)

Input: `Patient billing card on file: 4111 1111 1111 1111, exp 09/27.`

```mermaid
sequenceDiagram
    participant Doc as Extracted text
    participant VS as Vectorscan (S3)
    participant V as Validator (S3)
    participant Pol as Policy (S1)

    Doc->>VS: scan
    VS-->>V: candidate: CC pattern, end offset (id=CREDIT_CARD)
    Note over V: re-extract span → "4111111111111111"
    V->>V: Luhn PASS + context "card"/"billing"
    V-->>Pol: CONFIRMED PCI (0.99)
    Pol-->>Pol: PCI in doc → BLOCK (fail-closed)
```

Vectorscan **locates** (no capture groups); the validator **re-extracts + runs Luhn +
checks context**, all in S3 — milliseconds regardless of document size.

### 5.3 PHI in a clinical free-text note

Input: `Pt. John A. Meyer, MRN 4457821, seen at Cedar Valley Clinic for Type 2 diabetes. DEA# BM1234563.`

```mermaid
flowchart TB
    IN["free-text note"]
    subgraph ST1["S3 (deterministic)"]
        MRN["MRN regex → validator confirms"]
        DEA["DEA# regex → DEA check-digit PASS"]
    end
    subgraph ST2["S4 (NER, GLiNER2-PII)"]
        PER["PERSON → 'John A. Meyer'"]
        ORG["FACILITY → 'Cedar Valley Clinic'"]
        MED["CONDITION → 'Type 2 diabetes'"]
    end
    POL["Policy: PHI → REDACT names+condition, BLOCK identifiers"]
    IN --> MRN --> POL
    IN --> DEA --> POL
    IN --> PER --> POL
    IN --> ORG --> POL
    IN --> MED --> POL
```

MRN / DEA# are structured → S3 regex + checksum. The name, clinic, and condition have **no
fixed format → only NER (S4) catches them.** This is exactly why the NER stage is
unavoidable.

**Rule pack** = ported Presidio regexes + context words + validator bindings, shipped as a
**versioned, signed data bundle** from the control plane (§11). Adding coverage = shipping a
new rule pack, **not** a new agent build.

---

## 6. Full end-to-end example — one input through every detector

Answers *"when is NER called, and what does each detector catch?"* One input, followed
through the whole pipeline, then tallied.

**The input** (a paralegal pasting a client file into an AI assistant):

```
From: paralegal@harlow-legal.com
Client: Sarah Jennings, DOB 03/14/1981, living at 4471 Oakmont Drive, Austin, TX 78745.
SSN 502-44-1897. Card on file 4111 1111 1111 1111 exp 09/27.
Medical history: treated at Cedar Valley Clinic by Dr. Ramesh Patel for Type 2 diabetes
and hypertension. MRN 4457821.
Backend access: AWS key AKIAIOSFODNN7EXAMPLE, GitHub token
ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.
Call the client at +1 (512) 555-0184.
```

### Order of operations

```mermaid
flowchart TB
    IN["Input text"]
    A["① Vectorscan (~5 ms)<br/>locate structured candidates"]
    B["② Validators<br/>Luhn / MRN / DEA / context"]
    C["③ Kingfisher secrets<br/>keys / tokens + entropy"]
    GATE{"④ secret or blocking PCI?"}
    BLK["BLOCK NOW (fail-closed)<br/>— before NER"]
    MASK["⑤ Mask Stage-1 hits"]
    NER["⑥ NER (GLiNER2-PII) on RESIDUAL text only"]
    POL["⑦ Policy on union of all hits"]
    IN --> A --> B --> C --> GATE
    GATE -- "yes" --> BLK
    GATE -- "classify rest" --> MASK --> NER --> POL
    BLK -. "NER still runs for full audit" .-> MASK
```

**Key ordering fact:** S3 (steps ①–③) runs first and **blocks instantly** (the AWS key +
card trip fail-closed in ~5 ms). **NER (⑥) is called only after S3**, and **only on the
residual text with Stage-1 hits masked** — it never re-scans what regex already found. NER
exists for the things with no fixed format: the name, address, clinic, doctor, conditions.

### What each detector catches

**S3 — Vectorscan + validators (structured):**

| Match | Category |
|---|---|
| `4111 1111 1111 1111` (Luhn ✓, context "card") | **PCI** |
| `502-44-1897` (SSN) | **PII** |
| `paralegal@harlow-legal.com` (email) | **PII** |
| `+1 (512) 555-0184` (phone) | **PII** |
| `03/14/1981` (DOB, context) | **PII** |
| `MRN 4457821` (MRN + context) | **PHI** |

→ **6 hits** — 1 PCI, 4 PII, 1 PHI.

**S3 — Kingfisher (secrets):**

| Match | Category |
|---|---|
| `AKIAIOSFODNN7EXAMPLE` (AWS key) | **Secret** |
| `ghp_ABCDEFG…6789` (GitHub PAT + entropy) | **Secret** |

→ **2 hits**. *These alone trigger BLOCK (fail-closed), instantly, before NER.*

**S4 — NER / GLiNER2-PII (fuzzy — no regex can match these):**

| Match | Entity | Category |
|---|---|---|
| `Sarah Jennings` | PERSON | **PII** |
| `4471 Oakmont Drive, Austin, TX 78745` | ADDRESS | **PII** |
| `Cedar Valley Clinic` | facility | **PHI** |
| `Dr. Ramesh Patel` | provider | **PHI** |
| `Type 2 diabetes` | condition | **PHI** |
| `hypertension` | condition | **PHI** |

→ **6 hits** — 2 PII, 4 PHI.

### Totals for this one input

| Detector | When | PCI | PII | PHI | Secret | Total |
|---|---|---|---|---|---|---|
| Vectorscan + validators (S3) | sync, always, ~5 ms | 1 | 4 | 1 | 0 | **6** |
| Kingfisher (S3) | sync, always, ~5 ms | 0 | 0 | 0 | 2 | **2** |
| **NER GLiNER2-PII (S4)** | **async, after S3, masked residual** | 0 | 2 | 4 | 0 | **6** |
| **Total** | | **1** | **6** | **5** | **2** | **14** |

**Reading it:** S3 catches everything with a fixed shape (8 of 14 hits) in ~5 ms — enough to
**BLOCK immediately** (2 secrets + card). NER catches the other 6 fuzzy things (name,
address, clinic, doctor, 2 conditions) that **no regex could find**. **NER never gives the
instant block** — that is always S3; NER adds the fuzzy PII/PHI needed for correct
**redaction** and a **complete audit record**, streamed in as the async job progresses.

---

## 7. NER stage — how it works and its performance

NER = *Named Entity Recognition*: find spans that are "a person / address / condition" even
though they have **no fixed format**. The only way is a **model** that learned it — that is
the NER stage (S4).

### 7.1 What runs inside S4

```mermaid
flowchart LR
    A["masked residual text +<br/>label list from policy"] --> B["① chunk<br/>~384-word windows, ~15% overlap"]
    B --> C["② tokenize (SentencePiece)"]
    C --> D["③ forward pass<br/>ONNX Runtime + GLiNER2-PII"]
    D --> E["④ score spans vs each label"]
    E --> F["⑤ threshold (e.g. 0.5)"]
    F --> G["⑥ merge/dedupe overlap spans<br/>→ offsets in original text"]
```

- **Label set comes from policy** — you tell the model which entity types to find per scan.
  Fewer labels = faster; only run what the active policy needs.
- **Chunk** ~384-word windows with ~15% overlap on sentence boundaries so entities on a
  boundary land whole in at least one window; dedupe overlaps (keep highest score).

### 7.2 Throughput basis (verified for the GLiNER family)

Reference numbers from the Rust/ONNX GLiNER benchmark (same ONNX Runtime engine we use in
C++), which establish the **scaling and order of magnitude**:

| Setup | Hardware | Throughput |
|---|---|---|
| GLiNER (Rust/ONNX, fp32) | i9, 8-core | **6.67 seq/s** (~2,560 words/s) |
| GLiNER (Python/PyTorch) | same i9 | 1.61 seq/s |
| GLiNER (CUDA) | RTX 4080 | **248.75 seq/s** (~95k words/s) |

A "sequence" = one ~384-word window = one forward pass.

| Input | CPU 8-core (large, fp32) | + INT8 + smaller model | GPU |
|---|---|---|---|
| **4 KB prompt** (~2–3 windows) | ~0.3–0.6 s | ~0.1–0.25 s | ~10–15 ms |
| **4 MB document** (~2,600 windows) | **~6–7 min** | **~1–2 min** | ~10 s |

> GLiNER2-PII (our chosen model) uses a DeBERTa backbone; **GLiNER2.5-small is only ~74M
> params** (faster than the large reference). Exact figures on the chosen model + target CPU
> are an **open item** (§12) — the table shows the shape, not a guarantee.

### 7.3 CPU levers (stacked)

INT8 dynamic quantization (~2–3×, needs AVX-512/VNNI — verify per CPU) × smaller model
(~2–4×) × chunk-parallel worker pool (near-linear to core count). Stacked, a 4 MB doc drops
from ~6–7 min toward **~1–2 min** on a no-GPU laptop. GPU (if present) → seconds, but is
**not required**.

### 7.4 Model selection

| Model | License | Commercial? | Arch | Fit |
|---|---|---|---|---|
| **GLiNER2-PII** (chosen) | Apache-2.0 code; **weights TBV** | pending weight check | GLiNER2 schema | needs custom C++ decode glue |
| GLiNER-Multi-PII (v1) | Apache-2.0 | ✅ | GLiNER v1, zero-shot | fallback if GLiNER2 blocked |
| PIIRANHA | **cc-by-nc-nd-4.0** | ❌ **excluded** | fixed-label | — |

**Decision:** GLiNER2-PII, pending verification of the model-weight license. GLiNER-Multi-PII
(v1, Apache-2.0) is the fallback. PIIRANHA is excluded on license.

---

## 8. Data flow

### 8.1 Prompt path (sync)

```mermaid
sequenceDiagram
    participant S0 as S0 Interception (Go)
    participant S1 as S1 Core (Go)
    participant S3 as S3 Deterministic (C++)
    participant S4 as S4 NER (C++)
    participant ENF as S0 Enforcer (Go)

    S0->>S1: outbound prompt (plain text)
    Note over S1: text → skip S2 extraction
    S1->>S3: scan (sync, ~5 ms)
    S3-->>S1: structured hits
    alt secret / block
        S1-->>ENF: BLOCK (visible reason)
    else proceed
        S1->>S4: NER inline (~0.1–0.6 s)
        S4-->>S1: fuzzy PII/PHI spans
        S1-->>ENF: ALLOW / REDACT
    end
```

### 8.2 Document path (async)

```mermaid
sequenceDiagram
    participant S0 as S0 Interception (Go)
    participant S1 as S1 Core (Go)
    participant S2 as S2 Extraction (C++)
    participant S3 as S3 Deterministic (C++)
    participant S4 as S4 NER (C++)
    participant ENF as S0 Enforcer (Go)

    S0->>S1: attach document
    S1->>S2: extract (request_id + shared-memory input)
    S2->>S2: write /output/&lt;request_id&gt;/ — one content.txt, per-part metadata,<br/>then response.json renamed last as the completion signal
    S2-->>S1: { request_id, te_status: PASSED }
    Note over S2,S3: S3 waits for response.json, then mmaps the one content file read-only;<br/>publication is a single atomic rename, not an incremental feed;<br/>extracted text never passes through S1
    S1->>S3: scan (sync, ~5 ms)
    S3-->>S1: structured hits
    alt secret / PCI present
        S1-->>ENF: BLOCK immediately (fail-closed)
    else proceed
        S1-->>S0: "Scanning large document…" (no percentage — S1 has no fraction)
        S1->>S4: async NER job (masked, chunked)
        loop per chunk
            S4-->>S1: chunk findings
            S1-->>S0: streamed hits
        end
        S4-->>S1: complete
        S1-->>ENF: REDACT / BLOCK / ALLOW
    end
```

Two properties of the S2 hop that an earlier draft of this section got wrong:

- **S2's output is published once, not incrementally.** S2 produces **exactly one** UTF-8
  content file per request; a container, archive or email with attachments has every supported
  member extracted through Xberg and its text **concatenated into that one file**. Metadata stays
  per-part, so provenance for each member survives. Each file is written to a `.part` name,
  `fsync`ed and `renameat`ed into place, with `response.json` renamed **last** as the completion
  signal. S3 therefore begins when `response.json` appears and cannot begin earlier. The earlier
  design of per-window content files let S3 scan window 1 while S2 wrote window 2; that
  pipelining is **gone**, and it is a real cost of the one-file contract rather than an oversight.
  S2 still extracts in bounded page windows, but purely to bound peak RSS: each window's text is
  appended to the single open file and its buffers freed before the next
  ([TE §8.1](../Text-extraction/doc/2026-09-14-te-architecture.md)).
- **S1 gets a status, never data, and never a fraction.** The whole reply is
  `{request_id, te_status}`, plus an `error` string on failure — no text, no metadata, no file
  lists, not even the file paths. There are no interim progress records: S1 knows an extraction is
  outstanding because it dispatched it, so it says "scanning" with no number. Window progress
  exists only in S2's per-part metadata and its own metrics, and S1 must not read S2's output
  files, so there is no side channel either.

---

## 9. Transport — shared memory + UDS

**S0↔S1 (implemented):** S0 and S1 run in **separate processes**, communicating over
shared-memory transport:

- **`shared_memory`** (default) — local-only. Raw attachment bytes live in `pf_data`, a
  file-backed mmap ring created by S0 and read in place by S2 (zero-copy). A
  Unix-domain-socket (UDS) control channel carries only fixed control frames:
  version handshake (Hello/Ack), submit notifications (request_id only), and
  verdict responses (action + reason). Sub-millisecond latency; no payload copy
  across the socket.

Fail-closed: any transport failure (dial, timeout, decode, oversized frame) → gateway 502.
See [Interception/docs/core-architecture.md](../Interception/docs/core-architecture.md) §4.

**S0→S2 zero-copy data path:** S0 writes raw attachment bytes directly into `pf_data` (a
file-backed mmap region). S2 reads the same region in place — zero copies between S0 and S2.
S1 is control-only: it watches the `pf_status` completion ring and returns verdicts over UDS.
S2 writes extracted text as one content file under the output directory on tmpfs and replies
with `{request_id, te_status}` only — never content, never metadata.

```yaml
transport:
  mode: shared_memory
  shared_memory:
    control_socket: "unix:///run/promptfence/s1-control.sock"
    data_path: "/run/promptfence/pf-data"      # S0 writes, S2 reads
    data_size: 268435456                        # 256 MiB
    status_path: "/run/promptfence/pf-status"   # S2 writes, S1 reads
```

- **Payload** (attachment bytes) → `pf_data` shared-memory ring (zero-copy read by S2).
- **Control** (request_id, verdict) → UDS (< 100 bytes per request).
- **Output** (extracted text) → files on tmpfs, read directly by S3.

### 9.1 RAM-backed storage (tmpfs) — cross-platform path resolution

All shared-memory regions, extracted output, and xberg temp files live under a
single RAM-backed mount point configured in `s2.yaml` (e.g. `/promptfence-tmp`).
The mount mechanism and path resolution differ per platform; the application code
uses the configured path unchanged on all three.

| | Linux | macOS | Windows |
|---|---|---|---|
| **Mechanism** | `mount -t tmpfs` | `hdiutil` RAM disk + HFS+ format | Page-file-backed VHDX via `CreateVirtualDisk` |
| **Privilege** | `CAP_SYS_ADMIN` (root) | User-level (no root) | Administrator |
| **Mount target** | Directly on the configured path | `/Volumes/PF_<pid>` | Free drive letter (e.g. `R:\`) |
| **Path mapping** | Config path = mount point (direct) | Symlink: config path → `/Volumes/PF_<pid>` | Symlink: config path → `R:\` |
| **Resulting I/O** | `/promptfence-tmp/output/1.txt` → tmpfs | `/promptfence-tmp/output/1.txt` → symlink → `/Volumes/PF_123/output/1.txt` (RAM disk) | `C:\promptfence-tmp\output\1.txt` → symlink → `R:\output\1.txt` (VHD) |
| **Fallback (no privilege)** | `create_directories` on regular disk + WARN log | Same | Same |
| **Teardown** | `umount` | `hdiutil detach` | `DetachVirtualDisk` |
| **Marker file** | `.pf_ramdisk` written after mount; `is_tmpfs` checks `statfs` TMPFS_MAGIC **or** marker | Marker only (RAM disks report as HFS, not tmpfs) | Marker only (VHD reports `DRIVE_FIXED`) |

**Key points:**

- The symlink approach (macOS/Windows) means all config paths, shared-memory
  file names, and output directories remain Unix-style in the yaml — the platform
  layer resolves them transparently.
- On Windows, `/promptfence-tmp` resolves to `C:\promptfence-tmp` (drive-root-relative).
  The symlink points this to the RAM drive letter.
- `boost::interprocess::file_mapping` (used for `pf_input.shm` and `pf_status.shm`)
  follows symlinks, so shared-memory files also land on the RAM drive.
- If the mount fails (no privileges, CI runners), all paths fall back to regular
  disk with a WARN log. Performance relies on page cache; security guarantee
  (decrypted text never on physical media) is lost.

---

## 10. Enforcement (S0)

| Action | Meaning | Default trigger |
|---|---|---|
| **ALLOW** | forward unchanged | no hits |
| **WARN** | forward + visible warning | low severity/confidence |
| **REDACT** | replace spans, forward | PII/PHI where policy permits |
| **BLOCK** | refuse to forward, visible reason | secrets (fail-closed), PCI, policy-blocked |

- Enforcement lives in **S0 (Go)** and acts on the **outbound request** captured by any
  of the four surfaces (browser / MCP / base-URL / MITM). The
  certificate-free surfaces enforce client-side on the verdict S0 returns; the
  base-URL and MITM surfaces enforce inline before forwarding.
- **Fail-closed for secrets:** any confirmed secret → BLOCK, even offline, even while an
  async NER job is still running.
- **Always visible:** every action carries a user-facing reason.

---

## 11. Rule-pack & policy lifecycle (control plane)

```mermaid
flowchart LR
    subgraph CP["Control plane (SaaS, no raw content)"]
        SRC["Sources: Presidio recognizers,<br/>libphonenumber, checksums, Kingfisher rules"]
        BUILD["Build rule pack<br/>(port → RE2/HS subset)"]
        CI["Labeled-corpus CI<br/>precision/recall gate"]
        SIGN["Version + sign"]
        REG["Rule-pack registry"]
        SRC --> BUILD --> CI --> SIGN --> REG
    end
    subgraph DP["Data plane (agent)"]
        PULL["Pull signed pack"]
        VERIFY["Verify signature"]
        COMPILE["Compile Vectorscan DB<br/>(cache serialized)"]
        LKG["Last-known-good cache"]
        PULL --> VERIFY --> COMPILE --> LKG
    end
    REG --> PULL
```

- Rule packs + policies ride the **same signed channel**. **CI gate** measures every change
  against a labeled corpus (precision/recall) before it ships.
- **Offline safety:** the agent runs on the **last-known-good** cached pack + policy if the
  control plane is unreachable. Fail-closed for secrets is preserved.
- The Vectorscan DB compiles **once per pack version**; the serialized DB is cached.

---

## 12. Technology stack & licenses

| Concern | Choice | License | Notes |
|---|---|---|---|
| Interception + enforcement (S0) | Go + `elazarl/goproxy` (MITM surface only) | BSD | Martian/gomitmproxy rejected |
| Browser extension | Vanilla JS (Manifest V3) | — | cert-free; posts to the loopback ingest endpoint |
| MCP redirect | Node stdio wrapper | — | cert-free; `mcp.json` |
| Core / orchestration / policy (S1) | Go | BSD | |
| Text extraction (S2) | C++ wrapper of xberg/Kreuzberg | check + pin | pin version |
| Deterministic engine (S3) | **C++** + Vectorscan | Vectorscan BSD-3 (5.4 fork) | Hyperscan 5.5+ is closed |
| Validators | C++ (Luhn/IBAN/Verhoeff/MRN/DEA/entropy) | — | in-house |
| Secrets (S3) | **Kingfisher** (Rust) — vendored subset via FFI | check per-repo | take only needed rules/code; gitleaks & TruffleHog (AGPL) not used |
| NER engine (S4) | **C++** + ONNX Runtime + **GLiNER2-PII** | ORT MIT; model **TBV** | verify weight license |
| Tokenizer (S4) | Google `sentencepiece` (C++) | Apache-2.0 | DeBERTa backbone |
| PII/PCI/PHI rule data | **Presidio** recognizers (ported as data) | MIT | + libphonenumber |

**Rejected:** TruffleHog (AGPL-3.0), gitleaks (superseded by Kingfisher), Martian (archived
Feb 2026), gomitmproxy (deprecated + GPL), PIIRANHA (CC-BY-NC-ND), piiranha, PyMuPDF (AGPL).

---

## 13. Implementation notes (integration realities)

Facts to schedule work around, given the C++ engine choice — **not** re-openings of the
language decision:

1. **Kingfisher is Rust.** To run inside the C++ S3 it must be exposed over a C ABI
   (FFI-wrapped Rust static lib) or its rules + detection logic ported. Vendor only the
   needed subset; pin the upstream commit.
2. **GLiNER2-PII decode glue is custom in C++.** GLiNER2's schema/multi-task output is not
   decodable by GLiNER-v1 tooling and has no C++ reference — treat the tokenize → prompt →
   decode path as **correctness-critical**, with its own test corpus (silent mis-decodes =
   missed PII).
3. **GLiNER2-PII weight license must be verified** before shipping.
4. **S4 resource isolation:** the model is RAM/CPU heavy and can OOM; its own service means
   an NER crash never takes down the instant-block path (S3). Warm at startup; chunk-parallel
   worker pool for documents.
5. **Hostile-input hardening:** S2/S3/S4 parse untrusted content in C++ — budget for fuzzing,
   bounds checks, and sandboxing/least-privilege on these processes.

---

## 14. Performance budget

| Path | S3 (deterministic) | S4 (NER) | UX |
|---|---|---|---|
| Prompt (4 KB) | ~5 ms | ~0.1–0.6 s CPU | inline, sub-second |
| Document (4 MB) | ~5 ms (blocks secrets instantly) | ~1–2 min CPU (INT8+small+parallel) | async + "scanning" (no fraction) + streamed hits |

The regex-engine choice saves *milliseconds*; the **NER path is where the seconds-to-minutes
live** — that is where async-UX, chunking, parallelism, and quantization go.

---

## 15. Open items

1. **Text Extraction (S2):** confirm xberg/Kreuzberg C++ wrapping + license/version pin; OCR
   engine choice (image-heavy docs are another async case).
2. **GLiNER2-PII:** verify weight license; build + test the C++ decode glue; benchmark on the
   target CPU class (mirror the Vectorscan-vs-`regexp` benchmark methodology used for S3).
3. **Kingfisher subset:** identify + FFI-wrap/port only the needed rules + detection code;
   pin commit; document exactly what was taken.
4. **Vectorscan:** use the BSD-3 5.4 fork (not closed Hyperscan 5.5+); cache the compiled DB.
5. **Source-code / IP leakage detector:** a stated product goal, approach not yet designed
   (structural/similarity vs. classifier) — needs its own mini-design.
6. **Transport:** benchmark the zero-copy shared-memory pipeline under sustained load to
   validate latency targets.
7. **Control plane detail:** policy authoring, dashboard, billing schemas (this doc focuses on
   the data plane + rule-pack channel).
