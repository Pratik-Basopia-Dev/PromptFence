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
/// `Verdict::mime` carry the specific type; `Format` carries the structure, so
/// libte-redact dispatches on a value rather than string-matching a MIME type.
enum class Format : std::uint16_t {
  Unknown = 0,  ///< Not recognised. Never a guess — see identify().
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
