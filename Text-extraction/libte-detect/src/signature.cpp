#include "signature.h"

#include "reader.h"

#include <cstdint>

namespace te::detect::internal {
namespace {

constexpr std::size_t kMaxPattern = 16;
constexpr std::size_t kMaxPattern2 = 8;

/// One magic-byte rule. `length2 == 0` means the second fragment is unused.
/// Two fragments exist for RIFF-family containers, where the form type at
/// offset 8 is what distinguishes WebP from WAV or AVI.
struct Signature {
  Format        format;
  std::uint16_t offset;
  std::uint8_t  length;
  std::uint8_t  pattern[kMaxPattern];
  std::uint16_t offset2;
  std::uint8_t  length2;
  std::uint8_t  pattern2[kMaxPattern2];
};

// Order is precedence: the first match wins. Longer and more specific
// signatures come first so that a weak two-byte rule such as BMP's "BM" can
// never shadow a longer one. Sorting by descending length is the convention;
// the OrderIsMostSpecificFirst test pins the behaviour that depends on it.
constexpr Signature kSignatures[] = {
    // --- 16 bytes -------------------------------------------------------
    {Format::Sqlite, 0, 16,
     {'S', 'Q', 'L', 'i', 't', 'e', ' ', 'f', 'o', 'r', 'm', 'a', 't', ' ', '3', 0x00},
     0, 0, {}},
    // --- 8 bytes --------------------------------------------------------
    {Format::RasterPng, 0, 8, {0x89, 'P', 'N', 'G', 0x0D, 0x0A, 0x1A, 0x0A}, 0, 0, {}},
    {Format::OleCompound, 0, 8, {0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1}, 0, 0, {}},
    {Format::ArchiveRar, 0, 8, {'R', 'a', 'r', '!', 0x1A, 0x07, 0x01, 0x00}, 0, 0, {}},
    // --- 7 bytes --------------------------------------------------------
    {Format::ArchiveRar, 0, 7, {'R', 'a', 'r', '!', 0x1A, 0x07, 0x00}, 0, 0, {}},
    // --- 6 bytes --------------------------------------------------------
    {Format::Gif, 0, 6, {'G', 'I', 'F', '8', '7', 'a'}, 0, 0, {}},
    {Format::Gif, 0, 6, {'G', 'I', 'F', '8', '9', 'a'}, 0, 0, {}},
    {Format::ArchiveXz, 0, 6, {0xFD, '7', 'z', 'X', 'Z', 0x00}, 0, 0, {}},
    {Format::Archive7z, 0, 6, {0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C}, 0, 0, {}},
    // --- 5 bytes --------------------------------------------------------
    {Format::Pdf, 0, 5, {'%', 'P', 'D', 'F', '-'}, 0, 0, {}},
    {Format::Rtf, 0, 5, {'{', '\\', 'r', 't', 'f'}, 0, 0, {}},
    // tar: "ustar" at 257. Deliberately before the short archive rules so a
    // tar whose first bytes happen to look like filler is still a tar.
    {Format::ArchiveTar, 257, 5, {'u', 's', 't', 'a', 'r'}, 0, 0, {}},
    // --- two-fragment ---------------------------------------------------
    {Format::WebP, 0, 4, {'R', 'I', 'F', 'F'}, 8, 4, {'W', 'E', 'B', 'P'}},
    // --- 4 bytes --------------------------------------------------------
    {Format::ArchiveZip, 0, 4, {'P', 'K', 0x03, 0x04}, 0, 0, {}},
    {Format::ArchiveZip, 0, 4, {'P', 'K', 0x05, 0x06}, 0, 0, {}},
    {Format::ArchiveZip, 0, 4, {'P', 'K', 0x07, 0x08}, 0, 0, {}},
    {Format::RasterTiff, 0, 4, {0x49, 0x49, 0x2A, 0x00}, 0, 0, {}},
    {Format::RasterTiff, 0, 4, {0x4D, 0x4D, 0x00, 0x2A}, 0, 0, {}},
    {Format::Parquet, 0, 4, {'P', 'A', 'R', '1'}, 0, 0, {}},
    // --- 3 bytes --------------------------------------------------------
    {Format::Jpeg, 0, 3, {0xFF, 0xD8, 0xFF}, 0, 0, {}},
    {Format::ArchiveBzip2, 0, 3, {'B', 'Z', 'h'}, 0, 0, {}},
    // --- 2 bytes: the weakest rules, last ------------------------------
    {Format::ArchiveGzip, 0, 2, {0x1F, 0x8B}, 0, 0, {}},
    {Format::RasterBmp, 0, 2, {'B', 'M'}, 0, 0, {}},
};

constexpr bool patterns_fit() noexcept {
  for (const Signature& s : kSignatures) {
    if (s.length == 0 || s.length > kMaxPattern) return false;
    if (s.length2 > kMaxPattern2) return false;
  }
  return true;
}
static_assert(patterns_fit(), "every signature length must be in 1..kMaxPattern");

/// Descending primary length, so a short rule cannot shadow a longer one.
constexpr bool ordered_by_specificity() noexcept {
  for (std::size_t i = 1; i < std::size(kSignatures); ++i) {
    const auto& prev = kSignatures[i - 1];
    const auto& cur = kSignatures[i];
    // tar is the documented exception: its 5-byte pattern sits at offset 257,
    // so it is more specific than its length suggests and is placed by hand.
    if (cur.offset != 0 || prev.offset != 0) continue;
    if (cur.length > prev.length) return false;
  }
  return true;
}
static_assert(ordered_by_specificity(),
              "kSignatures must be ordered by descending pattern length for "
              "offset-0 rules; the first match wins, so a weak 2-byte rule "
              "placed early would shadow a longer, more specific one.");

bool fragment_matches(const Reader& r, std::uint16_t offset, std::uint8_t length,
                      const std::uint8_t* pattern) noexcept {
  if (!r.has(offset, length)) return false;
  for (std::uint8_t i = 0; i < length; ++i) {
    bool ok = true;
    if (r.u8(static_cast<std::size_t>(offset) + i, ok) != pattern[i] || !ok) {
      return false;
    }
  }
  return true;
}

}  // namespace

Format match_signature(std::span<const std::byte> head) noexcept {
  if (head.empty()) return Format::Unknown;
  const Reader r(head);
  for (const Signature& s : kSignatures) {
    if (!fragment_matches(r, s.offset, s.length, s.pattern)) continue;
    if (s.length2 != 0 && !fragment_matches(r, s.offset2, s.length2, s.pattern2)) {
      // First fragment matched but the form type did not, or the buffer stopped
      // short of it. Either way this rule does not apply; keep looking rather
      // than reporting a half-match.
      continue;
    }
    return s.format;
  }
  return Format::Unknown;
}

}  // namespace te::detect::internal
