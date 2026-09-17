// All of libte-detect's logic: filename-hint parsing, the binary-vs-text
// heuristic, the ZIP central-directory walk, and identify() itself.
//
// Responsibility: decide. The static data it decides from lives in tables.cpp;
// every buffer index goes through Reader. Nothing here opens a file, allocates,
// throws, or logs -- in particular ZIP entry names are document content and must
// never be logged or copied into a Verdict.
#include "detect_internal.h"

#include <cstddef>
#include <cstdint>

namespace te::detect::internal {

// ---------------------------------------------------------------------------
// Filename-hint parsing
// ---------------------------------------------------------------------------

std::string_view extension_from_hint(std::string_view hint,
                                     char (&scratch)[kMaxExtensionLen]) noexcept {
  // Trim to the filename component first, so "dir.d/file" has no extension.
  const std::size_t slash = hint.find_last_of("/\\");
  const bool had_separator = (slash != std::string_view::npos);
  if (had_separator) {
    hint.remove_prefix(slash + 1);
  }
  const std::size_t dot = hint.find_last_of('.');
  std::string_view candidate;
  if (dot == std::string_view::npos) {
    // No dot in the filename part.
    if (had_separator) {
      // A path like "dir/file" with no extension in the filename → reject.
      return {};
    }
    // No dot, no separator: treat the whole thing as a bare extension ("png").
    candidate = hint;
  } else if (dot == 0) {
    // ".png" is a bare dotted extension; ".gitignore" is a dotfile. They are
    // indistinguishable by shape, so accept the candidate and let the table
    // decide — "gitignore" is simply not in it.
    candidate = hint.substr(1);
  } else {
    candidate = hint.substr(dot + 1);
  }

  if (candidate.empty() || candidate.size() > kMaxExtensionLen) {
    return {};
  }
  for (std::size_t i = 0; i < candidate.size(); ++i) {
    const char ch = candidate[i];
    if (ch >= 'A' && ch <= 'Z') {
      scratch[i] = static_cast<char>(ch - 'A' + 'a');
    } else if ((ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9')) {
      scratch[i] = ch;
    } else {
      // Anything else — space, separator, punctuation, any non-ASCII byte — is
      // not an extension. Reject rather than sanitise: a mangled hint that
      // happens to match a table entry would be a silent misidentification.
      return {};
    }
  }
  return std::string_view(scratch, candidate.size());
}

// ---------------------------------------------------------------------------
// Binary-vs-text heuristic
// ---------------------------------------------------------------------------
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

// ---------------------------------------------------------------------------
// ZIP central directory
// ---------------------------------------------------------------------------
namespace {

// APPNOTE 6.3.10 record layouts. ZIP is defined little-endian, and Reader
// assembles values byte-by-byte, so none of this needs a host-endianness #ifdef.
constexpr std::byte kEocdSig[]{std::byte{'P'}, std::byte{'K'}, std::byte{0x05},
                               std::byte{0x06}};
constexpr std::byte kZip64LocatorSig[]{std::byte{'P'}, std::byte{'K'}, std::byte{0x06},
                                       std::byte{0x07}};
constexpr std::byte kZip64EocdSig[]{std::byte{'P'}, std::byte{'K'}, std::byte{0x06},
                                    std::byte{0x06}};
constexpr std::uint32_t kCentralHeaderSig = 0x02014B50U;

constexpr std::size_t kEocdFixedLen = 22;
constexpr std::size_t kZip64LocatorLen = 20;
constexpr std::size_t kZip64EocdMinLen = 56;
constexpr std::size_t kCentralHeaderFixedLen = 46;

/// A zip comment is a u16 length, so the record can start at most
/// 0xFFFF + kEocdFixedLen bytes before the end.
constexpr std::size_t kEocdSearchSpan = 0xFFFFU + kEocdFixedLen;

/// General-purpose bit flag bits that mean "the entry data is encrypted".
constexpr std::uint16_t kFlagEncrypted = 0x0001U;
constexpr std::uint16_t kFlagStrongEncryption = 0x0040U;

struct EndRecord {
  std::uint64_t entries = 0;
  std::uint64_t cd_size = 0;
  std::uint64_t cd_offset = 0;
};

/// Accept a candidate only when its comment-length field is consistent with the
/// end of the buffer. Without this a hostile file redirects the walk by
/// embedding PK\x05\x06 in entry data.
bool eocd_is_plausible(const Reader& r, std::size_t at) noexcept {
  bool ok = true;
  const std::uint16_t comment_len = r.u16(at + 20, ok);
  if (!ok) return false;
  return at + kEocdFixedLen + comment_len == r.size();
}

/// Highest plausible EOCD offset, or Reader::kNpos.
std::size_t find_eocd(std::span<const std::byte> buf) noexcept {
  if (buf.size() < kEocdFixedLen) return Reader::kNpos;
  std::size_t search_end = buf.size();
  for (int attempt = 0; attempt < kMaxEocdCandidates; ++attempt) {
    if (search_end < kEocdFixedLen) return Reader::kNpos;
    const Reader sub(buf.first(search_end));
    const std::size_t cand = sub.rfind(kEocdSig, kEocdSearchSpan);
    if (cand == Reader::kNpos) return Reader::kNpos;
    const Reader full(buf);
    if (eocd_is_plausible(full, cand)) return cand;
    // Shrink so a 4-byte match starting at `cand` can no longer be found, and
    // keep scanning backwards for an earlier candidate.
    search_end = cand + (sizeof(kEocdSig) - 1);
  }
  return Reader::kNpos;
}

/// Resolve the Zip64 records behind a saturated 32-bit EOCD. Returns false when
/// they are absent or inconsistent; the caller must then report Malformed
/// rather than using the saturated value, which would send the walk to offset
/// 0xFFFFFFFF.
bool read_zip64(const Reader& r, std::size_t eocd, EndRecord& out) noexcept {
  if (eocd < kZip64LocatorLen) return false;
  const std::size_t loc = eocd - kZip64LocatorLen;
  if (!r.matches(loc, kZip64LocatorSig)) return false;

  // eocd_is_plausible proved eocd + 22 <= size, so loc + 16 is within bounds.
  bool ok = true;
  const std::uint64_t z64 = r.u64(loc + 8, ok);
  // A u64 offset can exceed size_t on a 32-bit host; has() takes size_t, so the
  // narrowing must be checked before it, not after.
  if (z64 > static_cast<std::uint64_t>(r.size())) return false;
  const auto z64_at = static_cast<std::size_t>(z64);
  if (!r.has(z64_at, kZip64EocdMinLen)) return false;
  if (!r.matches(z64_at, kZip64EocdSig)) return false;

  out.entries = r.u64(z64_at + 32, ok);
  out.cd_size = r.u64(z64_at + 40, ok);
  out.cd_offset = r.u64(z64_at + 48, ok);
  return ok;
}

}  // namespace

ZipInfo walk_central_directory(std::span<const std::byte> buf, ZipEntryFn visit,
                               void* user) noexcept {
  ZipInfo info;
  const std::size_t eocd = find_eocd(buf);
  if (eocd == Reader::kNpos) {
    info.status = ZipStatus::NoEndRecord;
    return info;
  }

  const Reader r(buf);
  // find_eocd already validated the EOCD is in range, so these reads succeed.
  bool ok = true;
  EndRecord end;
  end.entries = r.u16(eocd + 10, ok);
  end.cd_size = r.u32(eocd + 12, ok);
  end.cd_offset = r.u32(eocd + 16, ok);
  // Invariant: ok is true here; find_eocd proved the fixed record fits.

  const bool saturated = end.entries == 0xFFFFU || end.cd_size == 0xFFFFFFFFU ||
                         end.cd_offset == 0xFFFFFFFFU;
  if (saturated && !read_zip64(r, eocd, end)) {
    info.status = ZipStatus::Malformed;
    return info;
  }

  info.declared_entries = end.entries;

  // Narrow both u64 fields before the range check, so a 64-bit value that does
  // not fit size_t is rejected rather than silently truncated.
  if (end.cd_offset > static_cast<std::uint64_t>(buf.size()) ||
      end.cd_size > static_cast<std::uint64_t>(buf.size())) {
    info.status = ZipStatus::Truncated;
    return info;
  }
  const auto cd_offset = static_cast<std::size_t>(end.cd_offset);
  const auto cd_size = static_cast<std::size_t>(end.cd_size);
  if (!r.has(cd_offset, cd_size)) {
    info.status = ZipStatus::Truncated;
    return info;
  }
  const std::size_t cd_end = cd_offset + cd_size;

  std::size_t at = cd_offset;
  while (info.visited_entries < end.entries) {
    if (info.visited_entries >= kMaxEntriesVisited) {
      // Capped by policy. The walk stops but nothing is wrong with the file, so
      // the caller sees Ok plus an explicit flag rather than a fake error.
      info.entry_limit_hit = true;
      info.status = ZipStatus::Ok;
      return info;
    }
    // The r.has(cd_offset, cd_size) check above proved cd_end <= size, so the first
    // operand alone is sufficient: at + 46 <= cd_end <= size means has(at, 46) is true.
    if (at + kCentralHeaderFixedLen > cd_end) {
      // Fewer entries present than the end record declared.
      info.status = ZipStatus::Truncated;
      return info;
    }

    // The bounds check above proved 46 bytes are available at `at`, so this
    // 4-byte read cannot fail.
    bool hdr_ok = true;
    if (r.u32(at, hdr_ok) != kCentralHeaderSig) {
      info.status = ZipStatus::Malformed;
      return info;
    }

    // The cd_end bounds check at the top of the loop body proved kCentralHeaderFixedLen
    // (46) bytes are available at `at`, so reads up to at+45 succeed. All fixed fields
    // fit in those 46 bytes.
    ZipEntry e;
    e.flags = r.u16(at + 8, hdr_ok);
    e.method = r.u16(at + 10, hdr_ok);
    e.compressed_size = r.u32(at + 20, hdr_ok);
    e.uncompressed_size = r.u32(at + 24, hdr_ok);
    const std::uint16_t name_len = r.u16(at + 28, hdr_ok);
    const std::uint16_t extra_len = r.u16(at + 30, hdr_ok);
    const std::uint16_t comment_len = r.u16(at + 32, hdr_ok);
    // Invariant: hdr_ok is true here; all reads are within the validated 46 bytes.

    const std::size_t name_at = at + kCentralHeaderFixedLen;
    // Written as a subtraction: name_at + name_len could wrap on a 32-bit host
    // when the header declares 0xFFFF and name_at is already near the top.
    // The first operand alone is sufficient: cd_end <= size, so when name_len <=
    // cd_end - name_at, has(name_at, name_len) is necessarily true.
    if (name_len > cd_end - name_at) {
      info.status = ZipStatus::Truncated;
      return info;
    }
    // Invariant: has() just confirmed the range is valid, so chars() succeeds.
    e.name = r.chars(name_at, name_len, hdr_ok);
    e.is_encrypted = (e.flags & (kFlagEncrypted | kFlagStrongEncryption)) != 0;
    if (e.is_encrypted) info.any_entry_encrypted = true;

    ++info.visited_entries;
    if (visit != nullptr && !visit(e, user)) {
      // The caller found what it needed. Not an error.
      info.status = ZipStatus::Ok;
      return info;
    }

    // Advance past this variable-length record, checking the sum against the
    // directory end rather than trusting it.
    const std::size_t variable = static_cast<std::size_t>(name_len) +
                                 static_cast<std::size_t>(extra_len) +
                                 static_cast<std::size_t>(comment_len);
    if (variable > cd_end - at - kCentralHeaderFixedLen) {
      info.status = ZipStatus::Truncated;
      return info;
    }
    at += kCentralHeaderFixedLen + variable;
  }

  info.status = ZipStatus::Ok;
  return info;
}

}  // namespace te::detect::internal

namespace te::detect {

Verdict identify(std::span<const std::byte> head,
                 std::string_view           filename_hint) noexcept {
  static_cast<void>(head);
  static_cast<void>(filename_hint);
  return Verdict{};
}

}  // namespace te::detect
