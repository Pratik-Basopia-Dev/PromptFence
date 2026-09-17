// Is this buffer text, and if so in what shape? Internal; not installed.
#ifndef TE_DETECT_TEXT_H
#define TE_DETECT_TEXT_H

#include <cstddef>
#include <cstdint>
#include <span>

namespace te::detect::internal {

/// Bytes examined at most. Bounds the cost for a 32 MiB input; a file whose
/// first 8 KiB are valid text is treated as text.
inline constexpr std::size_t kTextScanLimit = 8192;

enum class TextShape : std::uint8_t {
  Binary,  ///< Not text. Also the answer for an empty buffer.
  Utf8,    ///< Valid UTF-8, with or without a BOM. Plain ASCII lands here.
  Utf16,   ///< Carries a UTF-16 BOM. Text, but not byte-replaceable as UTF-8.
};

/// Classify the first kTextScanLimit bytes. Total, noexcept, non-allocating.
///
/// UTF-8 validation is strict: overlong encodings, surrogate halves, and code
/// points above U+10FFFF are all rejected. A lenient validator would accept
/// arbitrary Latin-1 as text and would let an overlong form through, which is a
/// known sanitiser bypass.
TextShape classify_text(std::span<const std::byte> head) noexcept;

}  // namespace te::detect::internal

#endif  // TE_DETECT_TEXT_H
