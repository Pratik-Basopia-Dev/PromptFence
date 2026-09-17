#include "text.h"

namespace te::detect::internal {
namespace {

/// Proportion of C0 control bytes above which a buffer is called binary even
/// though it is valid UTF-8. Real logs carry the occasional stray byte; a fifth
/// of the file being SOH is not text.
constexpr std::size_t kControlNumerator = 1;
constexpr std::size_t kControlDenominator = 10;

constexpr bool is_permitted_control(std::uint8_t b) noexcept {
  return b == 0x09 || b == 0x0A || b == 0x0B || b == 0x0C || b == 0x0D;
}

/// Expected total length of a multi-byte UTF-8 sequence from its lead byte, or 0
/// when the byte cannot begin one. 0xC0/0xC1 are rejected here: every sequence
/// they could introduce is an overlong encoding of an ASCII character.
///
/// Precondition: lead >= 0x80. The scan handles ASCII inline before reaching
/// here, so a `lead < 0x80` arm would be unreachable by any input.
constexpr std::size_t sequence_length(std::uint8_t lead) noexcept {
  if (lead < 0xC2) return 0;  // 0x80-0xBF bare continuation; 0xC0-0xC1 overlong
  if (lead < 0xE0) return 2;
  if (lead < 0xF0) return 3;
  if (lead < 0xF5) return 4;  // 0xF5-0xFF exceed U+10FFFF or are illegal
  return 0;
}

constexpr bool is_continuation(std::uint8_t b) noexcept { return (b & 0xC0U) == 0x80U; }

}  // namespace

// Scanning is a linear walk over a window whose length is established once, so
// every index below is in range by construction and no per-read failure check is
// needed. Reader exists for parsers that follow offsets out of the data itself
// (ZIP), where a length can point anywhere; a bounded sequential scan is not
// that case, and routing it through Reader would only add `ok` tests that no
// input can ever make false -- provably dead defensive code.
TextShape classify_text(std::span<const std::byte> head) noexcept {
  if (head.empty()) return TextShape::Binary;

  const std::size_t limit = head.size() < kTextScanLimit ? head.size() : kTextScanLimit;
  const std::span<const std::byte> w = head.first(limit);
  const auto at = [w](std::size_t i) noexcept { return static_cast<std::uint8_t>(w[i]); };

  // 1. UTF-16 BOM first: UTF-16 text is full of NULs, so rule 2 would
  //    otherwise misclassify it.
  if (limit >= 2) {
    const std::uint8_t b0 = at(0);
    const std::uint8_t b1 = at(1);
    if ((b0 == 0xFF && b1 == 0xFE) || (b0 == 0xFE && b1 == 0xFF)) {
      return TextShape::Utf16;
    }
  }

  std::size_t controls = 0;

  for (std::size_t i = 0; i < limit;) {
    const std::uint8_t b = at(i);

    // 2. An embedded NUL, with no UTF-16 BOM, is decisive.
    if (b == 0x00) return TextShape::Binary;

    if (b < 0x80) {
      if (b < 0x20 && !is_permitted_control(b)) ++controls;
      ++i;
      continue;
    }

    // 3. Strict UTF-8 structure.
    const std::size_t len = sequence_length(b);
    if (len == 0) return TextShape::Binary;

    if (i + len > limit) {
      // 5. The window cut a legal sequence in half. That is our truncation,
      //    not the file's defect, so stop scanning and accept what we saw.
      //    But if the buffer is shorter than the window, the truncation is
      //    the file's fault.
      if (limit < kTextScanLimit) return TextShape::Binary;
      break;
    }

    const std::uint8_t c1 = at(i + 1);
    if (!is_continuation(c1)) return TextShape::Binary;

    // Range checks that a continuation-count-only validator misses.
    if (len == 3) {
      // E0 80..9F is overlong; ED A0..BF is the surrogate range U+D800-U+DFFF.
      if (b == 0xE0 && c1 < 0xA0) return TextShape::Binary;
      if (b == 0xED && c1 >= 0xA0) return TextShape::Binary;
    } else if (len == 4) {
      // F0 80..8F is overlong; F4 90..BF exceeds U+10FFFF.
      if (b == 0xF0 && c1 < 0x90) return TextShape::Binary;
      if (b == 0xF4 && c1 >= 0x90) return TextShape::Binary;
    }

    for (std::size_t k = 2; k < len; ++k) {
      const std::uint8_t ck = at(i + k);
      if (!is_continuation(ck)) return TextShape::Binary;
    }
    i += len;
  }

  // 4. The backstop for a buffer that is valid UTF-8 by luck.
  if (controls * kControlDenominator > limit * kControlNumerator) {
    return TextShape::Binary;
  }
  return TextShape::Utf8;
}

}  // namespace te::detect::internal
