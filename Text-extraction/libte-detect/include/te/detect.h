// libte-detect — authoritative file-type resolution for PromptFence.
//
// Design contract (architecture doc §10.2), binding on every function here:
//   * noexcept, and no allocation on any path, including error paths.
//   * Every string_view returned points into this library's own static tables.
//     It never points into `head` or `filename_hint`, so a Verdict may outlive
//     the buffer it was derived from.
//   * No logging, no file descriptor, no socket. The library sees only the
//     buffer it is handed.
#ifndef TE_DETECT_H
#define TE_DETECT_H

#include <cstddef>
#include <cstdint>
#include <span>
#include <string_view>

namespace te::detect {

/// Structural classification: what a consumer must *do* with the bytes.
///
/// Deliberately coarser than the extension list. `Verdict::extension` and
/// `Verdict::mime` carry the specific type; `Format` carries the structure, so a
/// consumer dispatches on a value rather than string-matching a MIME type.
///
/// The grouping below comes from the redaction analysis in
/// `Text-extraction/doc/2026-09-14-te-redaction.md`: each group is a set of
/// types that a rewriter would have to handle the same way. **Redaction itself
/// is deferred** — no redaction code exists in this project — but the grouping
/// is a sound structural taxonomy and is kept, both for its own sake and as the
/// design record for whenever that work is picked up.
///
/// Values are not stable ABI and must not be serialised. Add new enumerators
/// immediately before kCount.
enum class Format : std::uint16_t {
  Unknown = 0,  ///< Not recognised. Never a guess — see identify().
  Binary,       ///< Recognised as *not* text, and nothing more specific.

  // --- Redactable by byte replacement (redaction doc §3.2, §5.1) -----------
  PlainText,    ///< txt, md, csv, tsv, yaml, toml, ini, log, rst, adoc, tex, and all source code.
  Markup,       ///< Standalone xml, html, xhtml. Entity-aware: see the header note above.

  // --- Redactable via a JSON DOM (redaction doc §5.1 steps 4-7) -----------
  Json,
  JsonLines,    ///< jsonl / ndjson: one independent JSON document per line.
  Notebook,     ///< ipynb. JSON with a schema whose keys must not be redacted.

  // --- Redactable via the zip+XML writer (redaction doc §5.2) -------------
  OoxmlWord,        ///< docx, docm, dotx, dotm
  OoxmlExcel,       ///< xlsx, xlsm, xltx, xltm
  OoxmlPowerPoint,  ///< pptx, pptm, potx, ppsx
  OdfText,          ///< odt, ott
  OdfSpreadsheet,   ///< ods, ots
  OdfPresentation,  ///< odp, otp
  OdfGraphics,      ///< odg
  Epub,             ///< epub: a zip of XHTML, same writer.

  // --- Redactable by painting pixels (redaction doc §5.3) -----------------
  RasterPng,
  RasterBmp,
  RasterTiff,

  // --- Identified but on the block list (redaction doc §3.5) --------------
  OoxmlBinary,  ///< xlsb. Binary worksheet parts: no text nodes to edit.
  Pdf,          ///< Blocked: bytes are not characters, and glyph geometry leaks.
  Jpeg,         ///< Blocked: lossy, so masking changes every pixel outside the mask.
  Gif,
  WebP,         ///< Blocked pending a VP8L-vs-VP8 chunk-type check.
  Svg,          ///< Blocked: text can be a font-path outline, unfixable by string match.
  Rtf,          ///< Blocked: control-word structured, \u escapes, \bin runs.
  OleCompound,  ///< doc, xls, ppt, msg, and encrypted OOXML. CFB; no permissive writer.
  Sqlite,
  Parquet,

  // --- Generic archives: is_container is true only for these --------------
  ArchiveZip,
  ArchiveTar,
  ArchiveGzip,
  ArchiveBzip2,
  ArchiveXz,
  Archive7z,
  ArchiveRar,

  kCount  ///< Past-the-end sentinel. Not a format.
};

/// The resolved type. Trivially copyable, 40 bytes, no owned storage.
struct Verdict {
  Format           format{Format::Unknown};
  std::string_view mime{};        ///< Resolved type, authoritative for all components.
  std::string_view extension{};   ///< Canonical extension, no leading dot, lowercase.
  bool             is_container{};  ///< Generic archive: the caller *may* recurse.
  bool             is_encrypted{};  ///< CFB magic, encrypted ZIP entry, or OOXML EncryptedPackage.
  bool             is_signed{};     ///< OPC signature part present.
};

/// Resolve `head` (optionally aided by `filename_hint`) to a Verdict.
///
/// @param head          A prefix of the file, or the whole file. Magic-byte
///                      families need only the first few bytes; ZIP-family
///                      discrimination needs the central directory, so callers
///                      that can pass the whole buffer should — in shm mode it
///                      is already mapped and therefore free.
/// @param filename_hint Extension with or without a leading dot, or a full
///                      filename, or empty. A **hint only**: content always
///                      wins. A file renamed ".txt" that is really a PDF
///                      resolves to PDF. The hint is consulted where the bytes
///                      genuinely cannot decide — which extension of a family a
///                      bare ZIP is — and never to override the bytes.
///
/// Unrecognised input yields Format::Unknown rather than a plausible guess.
/// Truncated input yields the most specific answer the prefix supports.
Verdict identify(std::span<const std::byte> head,
                 std::string_view           filename_hint) noexcept;

}  // namespace te::detect

#endif  // TE_DETECT_H
