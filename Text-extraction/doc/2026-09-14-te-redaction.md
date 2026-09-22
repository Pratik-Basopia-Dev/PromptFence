# TE — Redaction: Architecture & Design

**Status:** Design (pending review)
**Date:** 2026-09-14
**Scope:** `libte-redact` — the format-preserving write library S3 links to rewrite the user's
attachment, its format coverage, its writer libraries, and the research that produced both
**Tree:** [Text-extraction/](../) — `redact/` and `include/te/redact.h`
**Companion:** [TE — Text Extraction: Architecture & Design](2026-09-14-te-architecture.md) — the
three artifacts, the arena and output-tree topology, and `pfextractd`'s complete internal design

> **The rule that decides everything below.** Either we redact a format correctly, or we detect that
> we cannot and block. There is no third outcome and no best-effort mode. A partially redacted file
> is a leak with a reassuring UI, which is worse than a blocked upload.
>
> **The two facts that make redaction possible at all.** Metadata change is accepted, so whole-part
> deletion replaces impossible surgical preservation (§1.4). And S3 already holds the literal matched
> string, so the writer needs no offset mapping — it searches for a needle it was handed (§2.2).

---

## 1. What redaction is here

### 1.1 The operation

`libte-redact` takes the **original attachment bytes** and a list of **literal strings to remove**,
and produces a new file of the same format with those strings gone. It is a static C++ library with
one entry point (§7), linked into S3.

It is not a detector, not a policy engine, and not an extractor. It never asks "what is sensitive
here?" — that question was answered upstream. It answers the closed question "can these N specific
strings be removed from this specific file, and were they?"

### 1.2 Redaction runs in S3

`libte-redact` is linked into S3, not into `pfextractd` and not into a process of its own. Three
consequences, all of them good:

| Consequence | Why it matters |
| --- | --- |
| **The finding strings never leave S3's address space** | No channel exists to carry discovered secrets to another process, so none can leak or be intercepted. Compare the alternative: sending the secrets *back* to the least-trusted, hostile-input-parsing process |
| **`pfextractd` never learns a finding exists** | Its verdict-free invariant survives intact ([TE §1.4](2026-09-14-te-architecture.md)) |
| **The AGPL boundary argument disappears** | As a separate process a writer could arguably link an AGPL engine. As a statically linked library it cannot — its dependency licences are S3's. That is what forces §4's library choices, and it is a feature: it keeps a copyleft dependency out of the product by construction rather than by policy |

S3 maps `pf-input` read-only to read the original and writes the result into `pf-redacted`
([TE §3.1](2026-09-14-te-architecture.md)). The findings it redacts come from the extracted text
`pfextractd` wrote under `/output/<request_id>/content/`, which S3 `mmap`s read-only for itself — the
text never travels through S1. And S3 receives the `pf-input` mapping only after `pfextractd` reports
`te_status: PASSED` ([TE §3.3](2026-09-14-te-architecture.md)), so a file nobody could read is never a
file S3 holds.

### 1.3 The pipeline runs exactly once

| Stage | Component | Invocations |
| --- | --- | --- |
| Extract (OCR, layout, format→text, markdown rendering) | `pfextractd` / Xberg | **once** |
| Detect | S3 | **once** |
| Redact | `libte-redact` inside S3, on raw bytes | once |
| Verify | `libte-redact`, in memory | once |

Xberg is never called a second time. Detection never runs a second time. This is the constraint that
shaped the whole design: redaction operates on the **raw file only**, from bytes S3 already has.

`libte-redact` does parse the container a second time — you cannot write bytes into a zip without
reading its structure. That is not a second extraction, and the difference is the entire cost
argument:

| | `pfextractd` pass | `libte-redact` pass |
| --- | --- | --- |
| OCR | yes | **no** |
| Layout detection | yes | no |
| Format→text conversion | yes | no |
| Markdown/djot rendering | yes | no |
| Container parse (zip inflate, XML DOM) | yes | yes |
| Typical cost | 100s of ms – seconds | single-digit to tens of ms |

The expensive stages run once. The ~100× cost is not repeated. §5.4 gives the measured budget the
implementation must hold to.

### 1.4 What PromptFence never claims

**Byte-preserving redaction does not exist**, for us or for anyone (§8.1). The original constraint was
"do not change the user's file other than the sensitive data"; no product in any category meets it,
for structural reasons. Metadata change is therefore **accepted**, and that acceptance is what makes
this design possible: it converts "edit twenty hiding places without disturbing them" into "edit the
one text part and delete the rest" (§3.4).

Three commitments follow, and they are product commitments, not implementation details:

1. **Never claim byte-preservation** in UI, docs, or marketing.
2. **Retain the pristine original.** The industry and multiple signed court orders require it (§8.1).
   Where and for how long is S1/Product's decision (§10).
3. **Disclose that the file was modified.** The user must be able to tell that what reached the LLM is
   not what they attached.

---

## 2. How location works

### 2.1 Xberg gives locality, never identity

Xberg exposes **no** character-offset → glyph, `<w:t>` node, or cell mapping. Verified across all
2,939 exported functions in `xberg.h`. What it does expose is *locality*:

| Granularity | API | Formats | Exactness |
| --- | --- | --- | --- |
| Page / slide / sheet | `PageContent{content, page_number, sheet_name, section_name, hierarchy, layout_regions, speaker_notes, tables, ocr_confidence}` — each page's text handed over separately | all paginated formats + XLSX sheets | exact |
| Text offset → page | `PageBoundary{byte_start, byte_end, page_number}` via `PageStructure{total_count, unit_type, boundaries, pages}`; `unit_type` distinguishes PDF page from PPTX slide from Excel sheet | PPTX surfaced directly; general case covered by per-page content | exact |
| Block + bbox | `HierarchicalBlock{text, bbox, font_size, level}` | PDF with `pdf_config.hierarchy` enabled | exact, block-level |
| Table cell | `GridCell{row, col, bbox, content, row_span, col_span, is_header, style_name, heading_level}` | tables including XLSX | numeric row/col — **no A1 reference, no sheet-origin anchor** |
| OCR word / symbol | `OcrElement{text, geometry, confidence, level, rotation, page_number, parent_id}` | OCR and images only | exact — the tightest map available |
| Element | `ElementMetadata{coordinates, page_number, element_index, filename}` | structured extraction | element-level |
| char → glyph / XML node / cell | — | — | **does not exist** |

**Xberg gives locality, never identity.** It can say "page 4", "Sheet2", "this bbox". It can never
say "byte 918 of `word/document.xml`" or "content-stream operator #37". No configuration changes
this; it is a property of what the library was built to do, which is read.

This was the blocker that stopped the earlier design, and it is dissolved rather than solved.

### 2.2 Locate by string match, not by offset

`libte-redact` does not need an offset, because **S3 already holds the literal matched string.** The
writer searches for that string in the parts Xberg pointed at, and edits what it finds.

| Format | Locality hint used | Writer action |
| --- | --- | --- |
| XLSX / ODS | `sheet_name` | Open `xl/worksheets/sheetN.xml`, resolve `sharedStrings`, match within that sheet |
| DOCX / PPTX / ODT / ODP | page/slide/section — **weak**, because pagination is not in the file | Flatten the whole text part, match, split runs, edit `<w:t>` / `<a:t>` / `<text:span>`. Search **all** text parts; they are small |
| Plain text / code / JSON | none needed | Byte-level replace |
| Lossless raster | OCR word geometry | The word bbox *is* the mask rectangle — geometry is mandatory here, not a hint |

Two rules govern how the hint is used, and they pull in opposite directions on purpose:

**Redaction is a superset operation.** Every occurrence of the needle anywhere in the file is removed,
not only the occurrence the hint points at. A second copy of a secret in a part the hint did not name
is still a leak, and OOXML has many such places — headers, footers, footnotes, comments, text boxes,
chart labels, alt text. The hint narrows *nothing* for text-node formats; it is used for verification
and for ordering the search, never to skip a part.

**For raster masking the hint is load-bearing.** There is no text to search in a PNG. Without
`OcrElement.geometry` there is no mask rectangle and therefore no redaction, which is why
`hierarchy_config.include_bbox` and OCR are mandatory rather than tunable in `pfextractd`
([TE §3.7](2026-09-14-te-architecture.md)). A raster finding with no geometry is an `Unverified`
outcome, which S3 escalates to BLOCK (§7).

### 2.3 Normalization is the real risk, not offsets

Xberg emits markdown/djot, not verbatim file text. The literal string S3 reports may therefore not
exist byte-for-byte in the file. This — not positional plumbing — is the gating engineering problem
of the whole redaction path.

| Breaker | Mitigation |
| --- | --- |
| Markdown escaping (`\_`, `\*`, `\#`) injected by the renderer | Set `escape_markdown: false` in the extraction config. Non-negotiable |
| Table pipes and cell padding injected by `table_markdown` | Match against `GridCell.content`, never the rendered markdown |
| Whitespace collapse and newline normalisation | Match on a whitespace-insensitive normalized form |
| XML entity encoding in the file (`&amp;`, `&#39;`) | Match against pugixml's **decoded** node text, not the raw part bytes |
| Soft hyphens, zero-width joiners, non-breaking spaces in the file | Strip format-category code points from both sides before matching |
| Unicode normalisation form differences (NFC vs NFD) | Normalize both sides to NFC before matching |
| Run splitting in OOXML — one word spread over several `<w:t>` nodes | Flatten the paragraph before matching (§5.2); never match per node |
| JSON string escapes (`\"`, `é`) standing between the bytes and the text | Match against the **decoded** string value and splice the re-encoded result back (§5.1) |

`libte-redact`'s matcher must be **normalization-tolerant by design**. A naive `memmem` over raw part
bytes will miss real findings, and a missed finding on the REDACT path is a leak. The matcher
therefore works on a normalized projection of the flattened text, with an index back to the source
nodes and character positions — which is a mapping the writer builds itself, from data it parsed
itself, and is a different thing entirely from asking Xberg for an offset.

The last three rows are Unicode operations, and both the naive answer (compare bytes) and the
industrial answer (link ICU) are wrong for us — the first is incorrect, the second is a system
dependency the size of the rest of the library combined. **utf8proc** (§4.2) does exactly and only
these: NFC normalisation, case folding, `Cf`-category stripping, and code-point counting for the
step-2 pad. One `.c` file, MIT, no dependency. Both sides of every comparison in this document — the
needle from S3 and the flattened text from the file — pass through the same utf8proc pipeline in the
same order, because two normalisation paths that differ anywhere are a silent miss.

### 2.4 Findings with no location

Xberg extracts from places that carry **neither page nor bbox**: `revisions` (tracked deletions),
`annotations`, `speaker_notes`, `form_fields`, `uris`, `metadata`, and embedded files. A finding in
any of these has no geometry and no page.

These are handled by **whole-part deletion** rather than editing: the part is dropped outright
(§3.4). This is only permissible because metadata change is accepted (§1.4), and it is strictly safer
than editing — a deleted `customXml/` part cannot retain a secret that a clever edit missed.

Where whole-part deletion is not possible because the finding is in content that must survive —
a tracked revision inside `document.xml`, for instance — the revision markup is accepted and
flattened: `w:ins` content is kept as plain text, `w:del` content is removed entirely, and the
`w:rsid*` attributes go with it (§3.4). **This flattening must happen before matching, not after**
(§5.2 step 4); the reverse order lets a needle interrupted by a revision element escape the match and
then be reassembled into contiguous text by the unwrap.

### 2.5 Verification

After writing, and before returning, `libte-redact` re-checks its own result:

| Check | Applies to | Method |
| --- | --- | --- |
| Needle absence | every text-node and text format | Aho-Corasick over the **re-flattened, re-normalized** text of the file it just produced, for all N needles |
| Geometric containment | raster masks | mask rectangle ⊇ finding bbox, for every raster finding |
| Structural validity | zip-container formats | re-open the produced archive, re-parse every XML part it edited, assert well-formedness |

This is not a second detection pass. Detection asked "what sensitive data is here?" — an open
question needing pattern engines and models. Verification asks "are these N specific strings absent
from this buffer?" — a closed one, answered by a string matcher over data the writer already holds in
memory. It costs microseconds and it is the only thing standing between a subtle writer bug and a
silent leak.

**Verification failure is not recoverable and must not be retried.** `unverified > 0` is reported to
S3, which escalates to BLOCK (§7). There is no partial-success path.

**The matcher is ours, and it is Aho-Corasick rather than N passes of `memmem` for a reason.** N is
usually in the tens but the buffer can be 64 MiB (§5.2 step 1); fifty single-pattern scans over that
is hundreds of megabytes of scanning and blows §5.4's 2 ms verification budget by two orders of
magnitude. One pass, all needles, is not an optimisation here — it is what makes verification cheap
enough to be unconditional.

Writing it ourselves is a deliberate choice against both alternatives (§4.4 rejects a third-party
header and rejects Vectorscan). The safeguard is not care, it is a **differential test**: the same
inputs run through the automaton and through a naive per-needle scan, and any disagreement fails the
build. Combined with §9's negative tests — deliberately break the writer, assert verification catches
it — that pins the one component whose silent failure mode is a leak.

---

## 3. Format coverage

### 3.1 The test

A format is in the confident set only if **every** one of these holds:

1. The file contains the finding as recoverable text or as maskable pixels — not as an encoded form
   that must be interpreted through a font, codec, or proprietary table.
2. Editing it does not require re-encoding content that would change on re-encode.
3. The result can be verified by re-reading the produced bytes.
4. A permissive-licence writer exists that needs no system dependency (§4).
5. Failure is detectable *before* writing, so the alternative is a clean block rather than a corrupt
   file.

Anything that fails one of the five is a **block**, not a best-effort attempt.

### 3.2 The confident set — roughly 71 extensions

| Family | Count | Extensions | Why it is certain |
| --- | --- | --- | --- |
| **Plain and structured text** | ~17 | txt, md, markdown, csv, tsv, json, jsonl, ndjson, yaml, yml, toml, ini, cfg, log, rst, adoc, tex | The needle **is** the file bytes. Replace with `X` of equal character length; nothing else in the file can change |
| **Standalone markup** | 3 | xml, html, htm | Entity-aware: the needle must be matched against *decoded* text (§2.3), because a needle containing `&` appears in the file as `&amp;`. Routed to the pugixml path, **not** the raw-byte path |
| **Source code** | ~28 | py, pyi, js, mjs, cjs, ts, tsx, jsx, java, c, h, cpp, cc, hpp, cs, go, rs, rb, php, swift, kt, kts, scala, sh, bash, sql, pl, lua, r | Identical to the above. `tree-sitter` awareness is not needed to delete a literal |
| **Notebooks** | 1 | ipynb | It is JSON. Edit the string value, keep the structure |
| **OOXML** | 12 | docx, docm, dotx, dotm, xlsx, xlsm, xltx, xltm, pptx, pptm, potx, ppsx | Zip of XML. Flatten paragraph → match → split runs → edit `<w:t>` / `<a:t>` / cell value. **Gated** by §3.3 |
| **OpenDocument** | 7 | odt, ods, odp, odg, ott, ots, otp | The **same** zip+XML writer against `content.xml` |
| **EPUB / XHTML** | 2 | epub, xhtml | The same writer again — a zip of XHTML |
| **Lossless raster** | 4 | png, bmp, tiff, tif | Paint the OCR word bbox. No lossy re-encode, so nothing outside the mask changes |

**Standalone markup was split out of the plain-text family** because the two rules this section and
§2.3 stated together could not both hold: `.xml` / `.html` / `.htm` cannot simultaneously be matched
as raw file bytes and as decoded text. The raw-byte path would miss any needle containing `&`, `<`,
or `>`, and a missed needle on the REDACT path is a leak, so these three route through the
entity-aware writer. `libte-detect` reports them as `Format::Markup`, which makes the routing a
compile-time distinction rather than an extension check in `libte-redact`.

**One zip+XML writer covers 21 of these extensions** across three families. It is by far the
highest-leverage component in `libte-redact` and §5.2 specifies it in full.

Counts are per-extension and include the template variants Xberg lists separately. The exact table is
runtime data behind `xberg_list_supported_formats` / `_len` and must be enumerated against a real
build before this section is treated as final (§10) — but enumeration can only *remove* extensions
from this list, never add a format family, because the five tests are about file structure rather
than about what Xberg happens to support.

WebP is deliberately excluded even though lossless WebP would qualify: distinguishing lossless from
lossy WebP requires reading the VP8L/VP8 chunk type, and getting that discrimination wrong means a
lossy re-encode of the whole image. It is a candidate for later, gated on that check being
implemented and tested, and it is a block today.

### 3.3 The OOXML gate

OOXML is in the confident set **only** behind a refusal check that runs before any write. If any
condition holds, the outcome is a refusal and S3 blocks:

| Condition | Detection | Why refuse |
| --- | --- | --- |
| **CFB magic `d0cf11e0a1b11ae1`** | first 8 bytes | Encrypted or legacy binary. Not a zip at all (§6) |
| **`.xlsb`** | `libte-detect` | Binary worksheet parts. No text nodes to edit |
| **OPC signature part present** | `_xmlsignatures/` or a `digital-signature/origin` relationship | Editing a signed part breaks the signature permanently and it cannot be re-signed (§6) |
| **`vbaProject.bin` present** | zip entry name | A macro can hold a copy of the string, and it is compiled binary we cannot read or edit |
| **`oleObject*.bin` present** | zip entry name under `word/embeddings/`, `xl/embeddings/`, `ppt/embeddings/` | An embedded OLE object is an opaque container that may hold the finding |
| **Any part fails XML parse** | pugixml result | We do not write into a structure we could not read |
| **A needle survives verification** | §2.5 | The write did not achieve its purpose |

The `vbaProject.bin` and `oleObject*.bin` refusals are the ones most likely to be argued away later.
They should not be: both are places a copy of the finding can live where we cannot see it, and
"probably fine" is not the standard this document holds.

### 3.4 Parts deleted rather than edited

For every OOXML/ODF file that passes the gate, these are removed unconditionally — not only when a
finding is in them. Deleting a part we cannot fully audit is cheaper and safer than proving it clean,
and metadata change is accepted (§1.4).

| Deleted | Holds |
| --- | --- |
| `docProps/thumbnail.jpeg` | A rendered picture of the first page, including the redacted text |
| `customXml/` (all parts and rels) | Arbitrary application data, commonly a copy of form content |
| `word/glossary/` | Building blocks / AutoText, a copy of document content |
| `xl/pivotCache/` (all parts) | ISO/IEC 29500-1: the PivotCacheRecords part *"stores the underlying source data that the PivotTable aggregates"* — a full second copy of the source rows (§6) |
| `xl/calcChain.xml` | A stale calculation order that Excel rejects once cell types change. Excel regenerates it |
| `xl/connections.xml`, `xl/queryTables/` | External data connections and cached query results |
| `docProps/custom.xml` document-variable values | Frequently a copy of merged field content |
| Tracked revisions (`w:ins` unwrapped, `w:del` removed) | Deleted text that is still in the file |
| `w:rsid*` attributes and `word/settings.xml` `w:rsids` | Editing-session fingerprints, and the reason runs are split arbitrarily |
| `w:lastRenderedPageBreak` | A stale pagination hint that no longer matches the content |
| `ppt/notesSlides/` when a finding is in speaker notes | Notes are content, but a note with a finding has no geometry (§2.4) |

Formulas are **replaced with their computed values** in any sheet where a cell was redacted, because a
formula can reconstruct the redacted value from cells that remain. This is exactly what the
industry-standard native XLSX redaction does and openly documents (§8.1), and it is a visible change
to the user's file that the §1.4 disclosure must cover.

### 3.5 The block list, and why PDF is on it

| Format family | Verdict | Reason |
| --- | --- | --- |
| **PDF** | **block** | Fails test 1 and test 3. Bytes are not characters: text is stored as glyph codes interpreted through a font's encoding and possibly a CMap, so the needle S3 holds may correspond to no byte sequence in the content stream. Ligatures (`ﬁ`, `ﬀ`) and hyphenation across line breaks mean the extracted string routinely does not exist in the file even in principle. And even a successful edit leaks: glyph-position information survives content-stream redaction (§8.4). This is roughly 45% of real attachment volume and it cannot be called certain |
| **JPEG** | block | Lossy. Masking a region requires decoding and re-encoding the whole image, changing every pixel outside the mask. Fails test 2 |
| **GIF, JP2, PNM** | block | Palette/codec handling that stb does not cover safely; low volume; not worth the risk budget |
| **WebP** | block for now | See §3.2 |
| **RTF** | block | Text-based but control-word structured, with `\u` escapes, destination groups, and `\bin` binary runs. Editing text without breaking group nesting is real work with no library to lean on |
| **Legacy binary Office** — doc, xls, ppt, xlsb | block | Compound File Binary Format. No permissive writer exists |
| **Email** — msg, pst | block | OLE compound binary |
| **Email** — eml, mbox | block for now | Text-ish and plausibly addable later, but MIME part boundaries, transfer encodings, and per-part charsets make "edit the text" a real parser. Not certain today |
| **Columnar / binary data** — parquet, orc, avro, arrow, feather, hdf5, sqlite | block | Each needs a full format writer, with its own footers, dictionaries, statistics, and page indexes. Redacting a value without rewriting statistics leaves the value recoverable |
| **Archives** — zip, tar, gz, 7z, rar, bz2, xz | block | A generic archive is a container of arbitrary members. Recursive redaction is possible in principle and out of scope here |
| **Ebooks** — mobi, azw, azw3, fb2 | block | Proprietary binary |
| **iWork** — pages, numbers, key | block | Zip of Snappy-framed protobuf (IWA) with no public schema |
| **Audio / video** | block | The media itself cannot be redacted; only a transcript could be, and that is not the file |
| **WordPerfect** — wpd | block | libwpd is read-only |
| **HWP / HWPX** | block | HWPX is a zip of XML and is a plausible later addition; HWP is binary. Neither is validated |
| **SVG** | block for now | It is XML and looks easy, but text can be in `<text>`, in `<tspan>`, in a `<style>` block, in a font-path outline, or in an embedded base64 raster. The outline case is unfixable by string match |

PDF being on this list is the most consequential decision in this document. It is deliberate and it
is not a soft "later": a PDF writer needs font-encoding awareness, CMap handling, content-stream
tokenisation, and the §8.4 glyph-geometry mitigation, and until all four exist there is no honest
claim of correctness. Blocking a PDF is a good outcome. Silently half-redacting one is not.

The consequence to accept: on the REDACT path, PDF behaves exactly as it does for every competitor in
§8.2 — allow, warn, or block. Detection depth is unaffected; `pfextractd` still reads inside the PDF,
including its hidden regions.

### 3.6 What the confident set is worth

Extension count is the wrong metric. Weighted by what users actually attach to a chat service
(estimate, to be replaced with telemetry):

| Format | Share of real attachments | In the confident set? |
| --- | --- | --- |
| PDF | ~45% | **no** — block |
| DOCX | ~15% | yes |
| XLSX / CSV | ~15% | yes |
| Images and screenshots | ~10% | png/bmp/tiff yes; jpeg no |
| TXT / MD / code / JSON | ~10% | yes |
| PPTX | ~3% | yes |
| Everything else | ~2% | no |

So roughly **half of extensions and something like half of attachment volume** can be redacted with
certainty today, with PDF alone accounting for most of the remainder. That is the honest number.
Anyone quoting a higher one is counting PDF, and PDF is a block.

This also frames the scoping question in §10: block/warn on everything already matches or beats every
competitor surveyed in §8.2, because none of them redact attachments at all. Redaction of the
confident set is upside on top of a position that already wins.

---

## 4. Writer libraries

### 4.1 The three constraints

Set as hard requirements, not preferences:

1. **No re-extraction.** The writer must make its changes on the raw file, before and independently
   of any extraction. It may parse the container's structure — that is unavoidable — but it must not
   run OCR, layout analysis, format→text conversion, or markdown rendering (§1.3).
2. **Platform independent.** The same sources must build for linux-x86_64, linux-aarch64, macos-arm64,
   macos-x86_64, and windows-x86_64 with no per-target code and no system package.
3. **Usable in a commercial closed-source product.** Permissive licence only. No GPL, LGPL, AGPL, or
   dual-licence-or-pay in the dependency closure, and no separately licensed component.

### 4.2 The chosen set

| Library | Licence | Files | Covers | Re-extracts? |
| --- | --- | --- | --- | --- |
| **miniz** | MIT | `miniz.c` + `miniz.h` | zip read/write for OOXML, ODF, EPUB | No — raw archive I/O. **Bundles its own DEFLATE, so there is no zlib dependency** |
| **pugixml** | MIT | `pugixml.cpp` + `pugixml.hpp` + `pugiconfig.hpp` | XML DOM edit of `document.xml`, `sheetN.xml`, `sharedStrings.xml`, `content.xml`, slide parts | No — DOM parse and serialise, never converts to text |
| **stb_image** + **stb_image_write** | public domain / MIT | 2 headers | png / bmp / tiff decode, png / bmp encode | No — pixel codec, no OCR |
| **utf8proc** | MIT | `utf8proc.c` + `utf8proc.h` | §2.3 normalization: NFC/NFD, case folding, format-control stripping, and codepoint counting for the pad | No — it operates on UTF-8 byte spans, nothing else |
| **simdjson** | Apache-2.0 | `simdjson.cpp` + `simdjson.h` | validated parse and **source-span location** of string values in `json`, `jsonl`, `ipynb` | No — parse only; the rewrite is a splice into the original bytes |
| *(nothing)* | — | — | text, code, CSV, and the multi-pattern verifier (§2.5) | `memmem` + `memcpy`, and our own Aho-Corasick |
| **libtiff** *(only if TIFF output is required)* | BSD-style | real build | tiff encode | No |

**Total third-party footprint: five vendored libraries, eleven files.** No CMake `find_package`, no
`pkg-config`, no system library, no build-time download. This is what §4.1's constraint 2 costs when it
is taken seriously, and it is the reason `libte-redact` is a trivial build on every target
([TE §9.5](2026-09-14-te-architecture.md)) while `pfextractd` is a hard one.

Two of the five carry a large generated data table (utf8proc's Unicode property tables, simdjson's
per-architecture kernels). That is binary size, not build complexity: still one translation unit each,
still no dependency to probe for. simdjson is the only Apache-2.0 component in the closure; that is
fine for a closed-source product, and it is the only reason this document no longer claims MIT-only.

libtiff is listed conditionally and deliberately: stb decodes TIFF but does not encode it. If TIFF
output matters, libtiff is a real build with a real dependency story, and the alternative is to drop
`tif`/`tiff` from §3.2 to keep the closure at libraries that need no configure step.
**Recommendation: drop TIFF from v1** and revisit if telemetry shows it. Scanned TIFF is rare in chat
attachments.

### 4.3 What each library is not asked to do

Stating the boundaries, because the failure mode with header-only libraries is scope creep into code
paths nobody audited:

- **miniz** is used for inflate, deflate, and central-directory construction. Its higher-level
  convenience API is not used, because §5.2 needs byte-exact control over entry order, compression
  method, and the `version made by` field.
- **pugixml** is used for DOM parse and serialise with `parse_ws_pcdata` enabled (whitespace inside
  `<w:t>` is significant) and with entity decoding on. Its XPath support is not used; the parts are
  walked directly.

  Two escaping rules, because getting them wrong produces a file that fails our own parse gate on the
  verification pass (§2.5) — or worse, one that Word refuses to open:

  **Never set `format_no_escapes`.** pugixml decodes entities on parse and re-encodes `&`, `<`, `>`
  and `"` on save, which is exactly the behaviour we want: §2.3 matches against decoded text, and the
  serialiser puts the escaping back. Disabling it as an "optimisation" would emit raw `&` and `<` into
  PCDATA and corrupt every part it touched.

  **Never splice strings into serialized XML.** All writes go through `node.text().set()` or
  `attribute::set_value()`. The redaction replacement is `X` repeated, which needs no escaping at all,
  so today this rule costs nothing — it is written down because the first person to write anything
  other than `X` (a `[REDACTED]` label, a hash, a partial mask keeping the last four digits) will
  otherwise reach for raw string injection and reintroduce the hazard.
- **stb_image** is used to decode to RGBA8 and stb_image_write to re-encode PNG or BMP. No resizing,
  no colour conversion, no filtering. Masking is a rectangle fill in the decoded buffer.
- **utf8proc** is used for exactly four calls: normalise to NFC, case-fold, strip `Cf`-category code
  points, and count code points. Its locale, grapheme-cluster, and line-breaking APIs are not used. It
  is **not** used as a general string library, and no other component may reach for it to sanitise
  input — normalization here exists to make matching correct, not to clean data.
- **simdjson** is used to validate the document and to obtain, for each string value, both the decoded
  text and the byte span of its raw token in the input. That pair is the whole reason it is here. Its
  DOM is never serialised — see §5.1. It requires a padded copy of the input buffer, so the JSON path
  copies `original` into the output arena first and parses that; it never parses the read-only
  `pf-input` mapping in place.

### 4.4 Rejected, and why

The PDF engines, evaluated before PDF was moved to the block list (§3.5), and recorded because the
question will be asked again:

| PDF engine | Licence | Verdict |
| --- | --- | --- |
| **qpdf** | Apache-2.0, native C++ | The best candidate, and **still not adopted.** It gives structure and re-serialization; the content-stream filter, font-encoding handling, and §8.4 mitigation are all ours to write. With PDF out of the confident set there is nothing for it to do, and dropping it removes the only component in the closure that needs a configure step |
| MuPDF | AGPL-3.0 or Artifex commercial | No — AGPL infects S3 (§1.2) |
| iText pdfSweep | AGPL or commercial | No, or paid |
| Apryse | Commercial, redaction separately licensed | Paid, twice |
| pdfium | BSD-3 | Permissive, but has **no redaction API**. Editing content streams is still entirely ours |
| pdf-redactor | CC0 | Python, and *"Graphical elements, images, and other embedded resources are not touched"* |

Also rejected for the zip, XML, JSON, and matching roles:

| Alternative | Why not |
| --- | --- |
| **libzip** | The strongest rejection here, because the case for it is real. It offers a high-level API — open an archive, replace an entry's blob in memory, write a pristine result — against miniz's lower-level writer. Rejected for two reasons. **The build:** libzip requires zlib, a CMake-generated `zipconf.h`, and optional bzip2/liblzma/zstd probes; it is not droppable into a source tree the way one `.c` file is, and it breaks §4.1's constraint 2 and [TE §9.5](2026-09-14-te-architecture.md)'s "build requirement: a C++20 compiler." **The abstraction:** §5.2 step 9 needs byte-exact control over entry order, `version made by` OS byte, STORED-vs-DEFLATE per entry, and the absence of extra fields on `mimetype`. A high-level writer's job is to choose those for you; ours would be spent suppressing its choices. The premise that miniz means hand-building local headers and CRC32 is also not accurate — `mz_zip_writer_add_mem_ex_v2` writes both headers and computes the CRC, and miniz's default `version made by` OS byte is already 0, which is precisely the field 7-Zip gets wrong (§5.2 step 9) |
| **nlohmann/json** | Correct licence, correct footprint, wrong operation. Editing its DOM means re-serialising the whole document: default `json` reorders object keys alphabetically, and indentation and whitespace are regenerated. A one-word redaction would rewrite every line of a notebook. `ordered_json` fixes the key order and not the reformatting. §5.1 keeps the file byte-identical outside the edit, which rules out any round-trip through a DOM |
| **simdjson as the writer** | It is in the chosen set, but only as a parser — simdjson has no mutation or serialisation API, so "mutate a validated DOM" is not something it can do. The splice in §5.1 is ours |
| **A third-party Aho-Corasick header** | The principle is right — do not casually hand-roll a matcher when verification is the last thing standing between a bug and a silent leak. The remedy is wrong. The candidate single-header implementations are overwhelmingly unmaintained personal projects with no fuzzing and no test corpus; adopting one trades ~150 lines we can test exhaustively for the same lines written by a stranger and audited by nobody. Compare simdjson, which is accepted precisely *because* JSON's escape and number grammar has far more edge cases than a trie automaton and simdjson is continuously fuzzed and industrially deployed. The distinction is library maturity, not algorithmic difficulty. Our matcher is instead pinned by the differential test in §9 |
| **Vectorscan for verification** | Already linked into S3, so it would be free at the link step. Rejected on independence: if the detector that produced a finding and the verifier that confirms its removal share one engine, an engine bug hides itself. A verifier should fail differently from the thing it verifies. It would also make `libte-redact` non-standalone for the CI consumer in [TE §1.1](2026-09-14-te-architecture.md) |
| zlib + libxml2 | System dependencies where miniz and pugixml need none |
| RapidXML | Unmaintained, and its entity handling is a known hazard for exactly the content we edit |
| ICU | The obvious answer for §2.3 and far too large. utf8proc covers the four operations we actually need |
| Xberg's own `redaction` feature | Rewrites the extracted *string*, not the file ([TE §1.5](2026-09-14-te-architecture.md)). It is the already-rejected approach and the feature stays off |

### 4.5 Licence containment

Two rules, inherited from `pfextractd`'s build policy and now binding on S3 because `libte-redact` is
linked into it:

1. **Permissive licences only** — nothing copyleft anywhere in the dependency closure. The `heic` /
   libheif / **libx265 (GPL-2.0)** prohibition applies here identically.
2. **No network capability.** A document writer has no business opening a socket, and neither has a
   format detector.

Both are enforced in CI by the include-graph and link-closure check
([TE §13](2026-09-14-te-architecture.md)), not by review, because a transitive dependency added in
two years' time will not be caught by anyone remembering this paragraph.

---

## 5. Writer specifications

### 5.1 Text, code, JSON, CSV

The simplest case, and worth stating precisely because it is also the most common. Two paths, not one:
plain text is three steps, and the JSON family is those three plus four more.

1. Find every occurrence of the needle in the buffer, using the §2.3 normalization rules — the file is
   the text, so only Unicode normalisation and code-point stripping apply, not markdown or XML
   concerns.
2. Replace each occurrence with `X` repeated **once per character**, not per byte. The 2006 US Courts
   guide prescribes exactly this: *"replace the item with meaningless content of a size that retains
   the desired formatting… you can replace the text with a single character, such as all Xs"*.
3. Where the replacement's byte length differs from the original's (multi-byte characters), the file
   length changes. That is fine for these formats and it is the reason this rule is per character
   rather than per byte: character-count preservation is what keeps a CSV column aligned and a code
   file readable.
Steps 1–3 are the whole of it for `txt`, `md`, `csv`, and source code: `memmem` over the buffer,
`memcpy` out. **JSON, JSONL, and `.ipynb` are not that**, and treating them as text is a real hazard —
a needle spanning a `\"` or `é` escape is not the byte sequence the reader decodes, so a plain
byte replacement can miss it, and writing raw bytes back into a string literal can emit an unescaped
quote and destroy the document. So the JSON family gets its own four steps:

4. **Copy `original` into `out` first, padded**, and parse *that* with simdjson (§4.3 — it needs slack
   past the end of the buffer and `pf-input` is a read-only mapping we may not touch).
5. **Walk to every string value that can hold content, and get two things per value: the decoded text
   and the byte span of its raw token.** For `.json`/`.jsonl` that is every string value. For `.ipynb`
   it is `cells[].source` (an array of strings), `cells[].outputs[].text`, `cells[].outputs[].data`
   entries with a `text/*` key, and `cells[].attachments`. **Object keys are never redacted** — a key
   is schema, and blanking one produces a notebook that will not load; a needle matching a key is
   reported through `unverified` and S3 escalates to BLOCK (§7).
6. **Match against the decoded text**, per §2.3, and apply the step-2 replacement there.
7. **Re-encode only the edited string, and splice it over its raw token span**, working from the last
   span backwards so earlier offsets stay valid. Everything outside the edited spans is the original
   bytes, unchanged — key order, indentation, and trailing whitespace all survive, which is why §4.4
   rejects any route through a serialising DOM.

The gate is "does it parse" both before step 5 and again after the splice; a parse failure on the
second pass is `Outcome::WriteFailed`, never a written file.

### 5.2 The zip+XML writer — OOXML, ODF, EPUB

The highest-leverage component, covering 21 extensions. Ten steps, in order, and the order matters.

**1. Read the archive without writing anything, under a hard inflation quota.** Inflate every entry
with miniz into memory, keeping for each entry: name, uncompressed bytes, compression method, and its
**position in the central directory**. Nothing is written until step 9, so a gate failure at any point
costs nothing.

Inflation is where a hostile archive attacks us, and the daemon's limits do not protect us here:
`pfextractd` bounds its own consumption with Xberg's `security_limits`
([TE §8.2](2026-09-14-te-architecture.md)), which say nothing about what `libte-redact` later inflates
inside S3 — and `libte-redact` runs **synchronously on S3's thread**, so an unbounded inflate stalls
inspection for the whole request. The compressed input is already bounded by `max_input_bytes`
(32 MiB); the *uncompressed* total is not, and a 100 KB docx can inflate to gigabytes of XML.

| Quota | Default | Enforced |
| --- | --- | --- |
| Total uncompressed bytes across all entries | 64 MiB | Running total during inflate — abort mid-entry, do not inflate first and check after |
| Any single part | 16 MiB | Same |
| Compression ratio, per entry | 200:1 | Same |
| Entry count | 4,096 | From the central directory, before inflating anything |
| Nesting — an entry that is itself an archive | not inflated | We do not recurse; §3.5 blocks archives |

Breaching any quota returns `Outcome::Malformed` (§7) and writes nothing. The abort must be
incremental: a check performed after inflating is a check performed after the memory was already
committed, which is the whole attack.

**2. Run the §3.3 gate.** CFB magic, `.xlsb`, signature parts, `vbaProject.bin`, `oleObject*.bin`. On
any hit, return the refusal outcome and write no bytes.

**3. Parse every text-bearing part with pugixml.** For OOXML: `word/document.xml`, all
`word/header*.xml` / `footer*.xml`, `footnotes.xml`, `endnotes.xml`, `comments.xml`,
`xl/worksheets/sheet*.xml`, `xl/sharedStrings.xml`, `ppt/slides/slide*.xml`,
`ppt/notesSlides/notesSlide*.xml`, chart and drawing parts containing `<a:t>`. For ODF:
`content.xml`, `styles.xml`, `meta.xml`. For EPUB: every XHTML spine item. A parse failure on any of
them is a gate failure, not a skip.

**4. Normalize revision and wrapper markup — before any matching.** This step exists because the
order is a correctness requirement, not a convenience:

- **Flatten tracked revisions now.** Unwrap `<w:ins>` so its runs become ordinary runs; delete
  `<w:del>` elements entirely along with their `<w:delText>`; drop `w:rsid*` attributes and
  `w:lastRenderedPageBreak`. If this ran *after* matching (as §3.4's deletion list otherwise
  suggests), a needle interrupted by a revision element could be missed at match time and then
  silently reassembled into contiguous text by the unwrap — the worst possible ordering.
- **Never flatten `<w:delText>` into the searched string.** Deleted text is removed wholesale, so
  including it would fabricate a discontinuity in text that will be contiguous in the output.
- **Descend recursively, not one level.** Runs nest inside `<w:hyperlink>`, `<w:smartTag>`,
  `<w:sdt>`/`<w:sdtContent>`, `<w:fldSimple>`, and inside table cells. A walk over a paragraph's
  direct children misses every one of those, and "the finding was inside a hyperlink" is a leak.

**5. Flatten the whole part and match.** Walk every text node in the part in document order and build
one string plus an index of `(node, offset in node, length)`, inserting a single `\n` at each
paragraph boundary. Run the normalization-tolerant matcher (§2.3) over that string.

Two rules make this correct rather than merely convenient:

- **Flatten the part, not the paragraph.** A needle can span a paragraph boundary, a `<w:br/>`, or a
  table-cell boundary, and §2.3's whitespace-insensitive matching means it will legitimately match
  across one. Flattening per paragraph would create findings the matcher can see in the extracted text
  but the writer cannot find in the file — a silent miss, which on the REDACT path is a leak.
- **Whitespace runs collapse to one space, never to nothing.** This is what keeps the previous rule
  safe: a needle with no internal whitespace still cannot match across a line break, so we do not
  invent matches, while `"4111 1111"` matches text split across two paragraphs.

Flattening at all is mandatory: OOXML splits runs at arbitrary boundaries from editing-session rsids
and from any formatting shift, so a single word is routinely spread across several `<w:t>` nodes and a
per-node match would miss it entirely.

**6. Split runs and edit.** For each match, use the index to find the intersecting nodes — there will
often be several, and they may sit in different paragraphs. Where the match starts or ends mid-node,
split the containing run and **clone its `<w:rPr>` into both halves** so the surrounding formatting
does not collapse, leaving exactly one run per intersecting node whose text is the matched span.
Replace each such run's text with `X` × character count, and drop the `\n` positions from the
replacement — a paragraph boundary is structure, not text, and is left in place.

Write through pugixml's node setters (`node.text().set(…)`, `attr.set_value(…)`), never by splicing
strings into serialized XML. See §4.3 for why the serialiser's escaping must not be disabled.

**7. Handle the spreadsheet cases specially.** Three of them, and each is a real trap:

- **`sharedStrings.xml` is many-to-one.** ECMA-376's own example: *"Only one entry for 'World' would
  show in the table."* Editing an `<si>` in place changes **every** cell that points at that index.
  The writer must add a **new** `<si>`, bump `count` and `uniqueCount`, and repoint only the cells it
  meant to change. Where every referencing cell is being redacted, editing in place is permitted and
  is the cheaper path — but that must be a checked condition, not an assumption.
- **A numeric cell has no string to edit.** Redacting `<c r="B4"><v>4111111111111111</v></c>` means
  changing the cell to an inline string: set `t="inlineStr"`, replace `<v>` with `<is><t>XXXX…</t></is>`,
  and remove any `<f>` formula child.
- **Formulas reconstruct redacted values.** Any sheet containing a redacted cell has its remaining
  formulas replaced by their cached `<v>` values, and `xl/calcChain.xml` is deleted (§3.4).

**8. Delete the parts in §3.4**, and remove their entries from `[Content_Types].xml` and from every
`.rels` part that references them. A dangling relationship is a file Word refuses to open, so this
step is where most implementation bugs will be, and where the §2.5 structural-validity check earns
its cost.

**9. Rewrite the archive, byte-order-sensitively.** Six rules, all of them load-bearing:

| Rule | Why |
| --- | --- |
| **Preserve original entry order** exactly, minus deletions | libmagic inspects only the first ~6 local file headers. A docx whose first entries are `docProps/*` has been observed detected as `application/octet-stream`, which would make the file unopenable and would defeat `libte-detect` on a re-scan (§6) |
| **`mimetype` first, STORED, no extra field** — ODF and EPUB only | OCF and ODF both require it; a compressed or misplaced `mimetype` entry makes the file unrecognisable to readers |
| **DEFLATE or STORED only** | ECMA-376 Part 2 §7.3.6 permits no other method |
| **`version made by` OS byte = 0 (MS-DOS)** | 7-Zip writes `3` (Unix), and Excel rejects the result |
| **Emit no directory entries** | Some readers reject zero-length directory records in an OPC package |
| **No zip64, no data descriptors, no encryption** | None are needed at these sizes and all three are read inconsistently |

**10. Verify** per §2.5: re-open the produced archive, re-parse every part edited, re-flatten,
re-normalize, and run Aho-Corasick for all N needles. Any survivor is `unverified` and the whole
operation fails.

### 5.3 Lossless raster

1. Decode to RGBA8 with stb_image.
2. For each finding, fill the `OcrElement.geometry` rectangle with a solid colour, expanded by a
   small fixed margin to cover antialiasing and any OCR bbox tightness.
3. Re-encode with stb_image_write to the **same format** — PNG in, PNG out.
4. Verify by geometric containment (§2.5). There is no text to re-check.

Two rules that are not obvious:

- **Never re-run OCR to find the text.** The geometry came from `pfextractd`'s single pass; that is
  the whole point of §1.3. If geometry is absent, the outcome is a refusal, not an OCR call.
- **A finding with no geometry in a raster file is a block**, not a whole-image mask. Masking the
  entire image would technically remove the secret and would also destroy the user's file without
  telling them what happened.

### 5.4 Cost budget

The implementation must hold to these, and CI must measure them, because §1.3's cost argument is what
justifies redaction being on the synchronous path at all:

| Input | Budget |
| --- | --- |
| 100 KB text / code | < 1 ms |
| 1 MB ipynb, 10 findings | < 15 ms — two simdjson parses (the pre-splice walk and the post-splice gate) plus the splices |
| 500 KB docx, 20 findings | < 20 ms |
| 2 MB xlsx, 50 findings across 3 sheets | < 60 ms |
| 4 MB png, 10 masked words | < 40 ms |
| Verification pass, any of the above | < 2 ms |

If a measured number exceeds its budget by more than 2×, that is a design problem to fix, not a
budget to raise: the alternative for the user is a blocked upload, and a slow redaction is a
timeout that becomes a block anyway with extra latency spent first.

---

## 6. Blockers that metadata tolerance does not fix

Accepting metadata change (§1.4) unblocks most of the design. These are the cases it does not, each
with the handling that is actually correct.

| Issue | Handling |
| --- | --- |
| **Signed OOXML or PDF** | The signature breaks permanently — it cannot be re-signed without the key. ECMA-376 Part 2 §10.2: signatures are *"detached from the content to be signed"* and cover canonicalized part content, not the ZIP container. So re-zipping is safe, but editing a signed part is fatal. **Block or warn, never silently redact** |
| **IRM / password-encrypted OOXML** | Not a zip at all. [MS-OFFCRYPTO] §1.3.3.4: *"Encrypted ECMA-376 documents… contain the entire document as a single stream in an OLE compound file"*. Detect by CFB magic `d0cf11e0a1b11ae1` and reject. **Discriminate by magic bytes, not by label** — "password to modify" leaves a plain, freely editable zip, and treating the two the same either blocks a redactable file or attempts a write on an opaque one |
| **PDF glyph-position leak** | Redact the whole line and quantize the redaction-box width (§8.4). Moot in v1 because PDF is a block (§3.5), and recorded so that a future PDF writer cannot ship without it |
| **Reflow and pagination shift** | Pad with `X` of equal character count (§5.1). Layout still moves slightly where the glyph widths differ; that is accepted and is part of the §1.4 disclosure |
| **MIME re-sniffing after re-zip** | libmagic inspects only the first ~6 local file headers. Preserve original zip entry order byte-for-byte; DEFLATE or stored only; `version made by` OS byte 0; no directory entries (§5.2 step 9) |
| **`sharedStrings.xml` is many-to-one** | *"Only one entry for 'World' would show in the table."* Add a new `<si>` and repoint the single cell (§5.2 step 7) |
| **XLSX pivot caches hold a second copy** | ISO/IEC 29500-1: the PivotCacheRecords part *"stores the underlying source data that the PivotTable aggregates."* Deleting the source sheet does not remove it. Drop the `pivotCache` parts (§3.4) |
| **Formulas reconstruct redacted values** | Replace formulas with cached values in any sheet where a cell changed, and delete `calcChain.xml` (§3.4) |
| **Macros and embedded OLE hold copies we cannot read** | Refuse (§3.3). Neither is auditable by a string matcher |

---

## 7. The `libte-redact` API

```cpp
// include/te/redact.h
namespace te::redact {

struct BBox { float x0, y0, x1, y1; };

struct Finding {
  std::string_view needle;      // the literal matched string — S3 already holds it
  std::uint32_t    page;        // 0 = unknown
  std::string_view sheet_name;  // empty = unknown
  const BBox*      bbox;        // nullptr = unknown
};

enum class Outcome {
  Ok,                 // every needle removed and verified
  Unverified,         // a needle survived §2.5 — S3 must escalate to BLOCK
  UnsupportedFormat,  // not in the confident set (§3.5)
  Refused,            // gated: macro, OLE object, unparseable part (§3.3)
  Malformed,          // inflation quota or entry-count quota breached (§5.2 step 1)
  Signed,             // signature part present (§6)
  Encrypted,          // CFB magic (§6)
  MissingGeometry,    // raster finding with no bbox (§5.3)
  OutputTooSmall,     // `out` cannot hold the result
  WriteFailed         // structural failure while rewriting
};

struct Report {
  Outcome     outcome;
  std::size_t applied;        // needle occurrences replaced
  std::size_t unverified;     // needles still present after verification
  std::size_t bytes_written;  // valid only when outcome == Ok
  std::size_t parts_deleted;  // §3.4 — the caller may want to disclose this
};

Report apply(std::span<const std::byte> original,   // pf-input, read-only
             std::span<std::byte>       out,        // pf-redacted
             te::detect::Verdict        type,       // from libte-detect — never re-sniffed
             std::span<const Finding>   findings) noexcept;

// Answers §3's five tests without touching the content. S3 calls this to decide whether
// REDACT is even offerable for a given attachment, before any finding exists.
bool can_redact(te::detect::Verdict type) noexcept;

}  // namespace te::redact
```

Seven properties of this surface, each deliberate:

1. **`unverified > 0` is a redaction failure and S3 escalates to BLOCK.** A partially redacted file is
   a leak, and *never silent* is a product commitment. There is no caller-side judgement to make.
2. **Only `Outcome::Ok` means `out` may be used.** Every other outcome leaves `out`'s contents
   unspecified, and the caller must not forward a byte of it.
3. **`noexcept`, and no allocation from the caller's perspective.** Internal buffers are the library's
   own; `original` is never modified, and it is `const` at the type level because it is a read-only
   mapping in fact.
4. **The type comes from `libte-detect`, not from re-sniffing.** One detector, one answer
   ([TE §1.3](2026-09-14-te-architecture.md)). A writer that sniffed independently could disagree with
   the process that decided redaction was possible.
5. **`can_redact` is separate from `apply`** so S3 can decide whether to offer REDACT at all before
   any detection has happened, and so the UI never offers a verdict the writer will refuse.
6. **The outcome enum is not shared with `pfextractd`'s** ([TE §11](2026-09-14-te-architecture.md)).
   That one is about reading a file, this one about writing one; unifying them would create a vocabulary
   in which the extractor could express a redaction outcome, which is exactly the boundary §1.2 exists
   to keep.
7. **No filesystem, no sockets, no logging of content.** The library takes two spans and returns a
   struct. `parts_deleted` and the counts are the only things it says about what it saw.

---

## 8. What the industry actually does

Researched 2026-09-14 across four tracks: cloud DLP APIs, PDF redaction engines, OOXML redaction
products, and inline GenAI DLP vendors. Sources are vendor documentation, a peer-reviewed paper, and
signed federal court orders.

### 8.1 Byte-preserving redaction does not exist, for anyone

The original constraint was "do not change the user's file other than the sensitive data". No product
in any category meets it, and the reason is structural rather than a lack of effort:

- **PDF** — every real engine re-serializes the whole file, and must. A PDF incremental update
  *appends*, leaving the original bytes present. Adobe consequently lists *"hidden data from the
  previous document saves"* as something Sanitize has to remove. A byte-minimal edit is a leak.
- **XLSX** — Relativity documents the price of the industry-standard native redaction: *"All formulas
  are replaced with their calculated values. All pivot tables are replaced with their original
  calculated values. All change-history is removed. All hidden and very-hidden rows, columns, and
  sheets are unhidden. All merged cells are un-merged."* Done deliberately, *"to prevent information
  that is covered by markups from being restored by third parties."* §3.4 is the same list, arrived at
  independently.
- **The principle**, from twenty years of eDiscovery practice — Craig Ball, EDRM: *"The very nature
  of redaction is alteration of the document. No mechanism that you could use maintains an identical
  hash."*

**Accepted resolution:** metadata change is permitted. The industry norm is *redact, retain the
pristine original, and disclose that the file was modified* — a duty multiple signed court orders
impose (*"the Responding Party will keep a pristine original copy of the native document"*, N.D. Cal.
2026; *"an original, unmodified file should be retained"*, D. Md.).

### 8.2 No competing inline GenAI DLP product redacts an attachment

Twelve of fourteen surveyed vendors are allow / warn / block on the file path only.

| Vendor | Rewrites the uploaded file? | Own words |
| --- | --- | --- |
| Netskope | No | *"Redaction applies only to text-based prompts and responses. File content… [is] not supported in this release."* |
| Zscaler | No | *"Enabling redaction does not impact files, meaning that images, PDFs, or uploaded or downloaded file types still show sensitive data."* |
| Microsoft Purview | No — does not even read it | *"DLP can't scan the contents of files that you upload directly into prompts… DLP only checks the text you type into the prompt itself."* |
| Palo Alto | No | Redaction is a DOM-level typing guard, *"only compatible with basic HTML form fields"* — a file picker never touches one |
| Cisco / Lakera | No | Return PII type and character offsets; the caller redacts. Lakera's `ContentPartType` enum has exactly one member, `"text"` |
| Forcepoint | Whole-file substitution only | *"Block: Replaces all contents of a file with a block message."* |
| Strac | Not inline | A real file-redaction engine, but as a store-then-fetch vault API |
| **Prompt Security** | Partial — text-like only | `modify` on files is **rejected by default** because *"the returned content might be extracted text rather than a reconstructed file"* |

Prompt Security hit precisely the wall this document resolves, and retreated to allow-or-block for
PDF/DOCX/XLSX. Several vendors own both a working file-redaction engine and a working inline proxy
and have never connected them.

**Consequence for PromptFence:** in-place attachment redaction is a genuine differentiator, and
detection depth is already one. Purview does not open the attachment at all; `pfextractd` reads
inside 106 formats including hidden regions.

### 8.3 Format-preserving redaction exists, narrowly

| Product | Native-format output | Note |
| --- | --- | --- |
| **Private AI / Limina** | pdf, docx, xlsx, pptx, txt, csv, json, xml, images, audio | **Self-hosted container** — the only prior art compatible with a local-first product |
| **Azure AI Language** document PII (GA) | pdf, docx, txt — *"Preserved layout in output documents, including font, spacing, and color."* | Cloud API; violates local-first |
| **GroupDocs.Redaction** (.NET) | docx→docx, the sole shipping OOXML case | `Save()` defaults to `RasterizeToPDF = true`; original-format mode does not scrub metadata for you; its binary references no `PivotCache` type, so pivot caches are untouched — the §6 trap, unhandled, in a shipping product |
| Google SDP | **Refuses** — *"Content redaction is not supported for SVG, PDF, XLSX, PPTX, or DOCX files."* Google's own sample rasterizes | |
| AWS | Text/offsets only. Bedrock Guardrails: *"This filter evaluates text content only"* | |

Everyone else converts to PDF or TIFF. Litera — a company whose business is Word add-ins —
publishes that *"redaction should only ever be performed in PDF"*. LibreOffice's Redact button
exports to Draw and then to pixels. **Format conversion is not available to us**: it changes the
user's prompt, which is the one thing an inline interceptor must not do silently.

One correction worth recording, because it shaped an earlier version of this design: the hypothesis
that "PDF is the only format anyone truly redacts in place, which is why the industry converts to PDF
first" is **wrong**. Azure AI Language and Private AI both do format-preserving native redaction of
OOXML. The industry converts to PDF because PDF is what the legal-review workflow wants, not because
native redaction is impossible.

### 8.4 Content-stream redaction leaks glyph geometry

Bland, Iyer & Levchenko, *Story Beyond the Eye: Glyph Positions Break PDF Text Redaction* (PoPETs
2023, arXiv:2206.02285): *"many current redactions of PDF text are insecure due to non-redacted
character positioning information"*, and across 11 tools tested *"We found no non-rasterizing
redaction tools address these leaks."* 348 real OIG/FOIA redactions were broken. Adobe told the
authors they do not rasterize; the authors found empirically that they do.

**Mitigation any future PDF writer must implement:** redact the whole line, and quantize the
redaction-box width to a fixed value. These are the paper's own prescriptions. This is one of the four
reasons PDF is on the block list (§3.5), and it is the one that cannot be engineered away by better
parsing — it is a property of what a PDF stores.

---

## 9. Testing

| Layer | Content |
| --- | --- |
| **Unit** | normalization-tolerant matcher; run-splitting arithmetic; `sharedStrings` add-and-repoint; numeric-cell → inlineStr conversion; `X` padding by character count with multi-byte input; relationship and `[Content_Types].xml` pruning |
| **Gate** | one fixture per §3.3 condition — macro-enabled docm, docx with `oleObject1.bin`, signed docx, encrypted xlsx (CFB), xlsb, docx with a malformed part — each asserting refusal **and that zero bytes were written** |
| **Round-trip, real applications** | every produced file must reopen without a repair prompt in Word, Excel, PowerPoint, LibreOffice, and Apple Preview/Quick Look. This is the acceptance test that matters most and it cannot be faked with a library-only check |
| **Re-detection** | every produced file, fed back through `libte-detect` and through libmagic, must resolve to the **same** MIME type as the input. This is the §6 entry-order trap, tested rather than trusted |
| **Verification negative tests** | deliberately break the writer (skip a header part, skip `sharedStrings` repointing, mask 1 px short) and assert the §2.5 verification catches it and reports `Unverified`. A verification pass that has never failed in CI is a verification pass nobody should trust |
| **Multi-occurrence** | a needle present in `document.xml`, a header, a footnote, a comment, and a text box — assert **all five** are redacted (§2.2's superset rule) |
| **Fragmentation** | one needle split across several `<w:t>` runs by an rsid boundary, by a bold shift mid-number, across a `<w:br/>`, across a paragraph boundary, across a table-cell boundary, and interrupted by a `<w:ins>` and by a `<w:del>` — each must be found, and the surrounding character formatting must survive the run split unchanged |
| **Nested wrappers** | the same needle inside `<w:hyperlink>`, `<w:smartTag>`, `<w:sdtContent>`, and `<w:fldSimple>` — each must be found, which a non-recursive paragraph walk fails (§5.2 step 4) |
| **Inflation quota** | a docx and an ods that inflate past the total, per-part, and ratio quotas, plus one with 100,000 entries — each must return `Malformed`, write zero bytes, and hold RSS under the quota, **measured**, since a check that runs after inflating is not a check (§5.2 step 1) |
| **Normalization corpus** | needles containing ligatures, soft hyphens, NBSP, NFD sequences, XML-escaped characters, and markdown-significant characters; each must still be found and removed. Includes a needle given to us in NFC and stored in the file as NFD, and its reverse, since that pair is what proves both sides share one utf8proc pipeline (§2.3) |
| **Matcher differential** | every needle set in the corpus, plus fuzzer-generated sets, run through our Aho-Corasick and through a naive per-needle scan over the same buffer; **any disagreement in the match set fails the build** (§2.5). This is what substitutes for adopting a third-party matcher (§4.4), so it is not optional |
| **JSON structural** | needles inside a `\"`-escaped string, inside a `\uXXXX` escape, spanning an escape boundary, in a 40-deep nested object, and matching an object *key*; the first four must be redacted with the rest of the file byte-identical, and the key case must report `unverified` rather than blanking the key (§5.1) |
| **Idempotence** | redacting an already-redacted file changes nothing and returns `Ok` with `applied: 0` |
| **Fuzz** | libFuzzer over `apply` with mutated archives and mutated XML parts. The property under test is that **no input produces a written output that fails verification** — a crash is a bug, but a silent partial write is the bug that matters |
| **Budget** | §5.4's numbers, measured per commit, failing the build at 2× |
| **Licence closure** | assert the link closure of `libte-redact` contains only permissive licences and no socket or file-open symbol (§4.5) |

The re-detection and round-trip legs are the two that catch the failure mode this design is most
exposed to: a file that is correctly redacted and no longer openable. A blocked upload is a
recoverable user experience. A corrupted attachment that the user forwards onward is not.

---

## 10. What is not decided here

| Open item | Owner |
| --- | --- |
| Enumerate the real format table via `xberg_list_supported_formats` / `_len` against a real build, and reconcile §3.2's counts against it | TE |
| Whether TIFF stays in the confident set, or is dropped to keep the closure to libraries that need no configure step (§4.2) | TE |
| Whether `pf-redacted` is a fresh arena per request or a slot pool like `pf-input` | TE |
| Whether `eml` / `mbox` / `hwpx` / lossless `webp` graduate into the confident set, each behind its own validation | TE, later |
| Whether a PDF writer is ever built, and if so under what correctness bar (§3.5, §8.4) | TE, Product |
| User-facing disclosure copy for "this file was modified", including which §3.4 deletions are worth naming | Product / S0 |
| Where the pristine original is retained, for how long, and under what policy (§1.4) | Product / S1 |
| Whether REDACT is offered at all in v1, or whether v1 ships block/warn and redaction follows | Product |

The last row is the honest scoping question. §8.2 shows block/warn already matches or beats every
competitor, because detection depth is the differentiator that exists today. Redaction of the
confident set is the differentiator that no one has — and §3.6 says plainly that it covers about half
of real attachment volume, not all of it.

---

## 11. Changes to architecture.md

Redaction-specific, on top of the twelve changes in
[TE §15](2026-09-14-te-architecture.md):

1. **§2 — redaction happens in S3.** S3 links `libte-redact` and performs the rewrite; the finding
   strings never leave S3's address space (§1.2).
2. **§2 / §9 — `pf-redacted` is the third data object**, written by S3 and read by S1, populated only
   on a REDACT verdict and enforced by S0 on the outbound request.
3. **§10 — REDACT is not available for every format.** It is available for the §3.2 set, behind the
   §3.3 gate, and **PDF is a block** (§3.5). Any policy UI offering REDACT unconditionally is wrong;
   `te::redact::can_redact` is the authority.
4. **§10 — a failed redaction escalates to BLOCK.** `unverified > 0`, a gate refusal, and missing
   raster geometry all mean block, never a best-effort forward (§7).
5. **New — record that PromptFence never claims byte-preserving redaction** (§1.4), that the pristine
   original is retained, and that the modification is disclosed to the user.
6. **New — record the licence containment rule.** `libte-redact` is statically linked into S3, so its
   dependency licences are S3's. Permissive only; the writer stack is miniz + pugixml + stb, four
   source files, no system dependencies (§4).
7. **§12 — remove any implication that Xberg can write.** Xberg is read-only; its `redaction` feature
   rewrites the extracted string, not the file, and is disabled in the build
   ([TE §1.5](2026-09-14-te-architecture.md)).
