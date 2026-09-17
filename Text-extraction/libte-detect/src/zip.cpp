#include "zip.h"

#include "reader.h"

namespace te::detect::internal {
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
    // r.has(cd_offset, cd_size) at line 128 proved cd_end <= size, so the first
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
