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
  if (dot == std::string_view::npos) {
    // No dot in the filename part.
    if (had_separator) {
      // A path like "dir/file" with no extension in the filename → reject.
      return {};
    }
    // No dot, no separator: treat the whole thing as a bare extension ("png").
  } else {
    // `dot != npos` implies `dot < hint.size()`, so `dot + 1 <= size()` and this
    // can neither overrun nor wrap. remove_prefix is used rather than substr
    // because substr may throw std::out_of_range, which leaves libstdc++'s throw
    // helper in the link closure of a library that promises it cannot throw --
    // making that promise trusted rather than provable by check-no-syscalls.sh.
    //
    // ".png" (dot == 0) and "file.png" need no separate cases: both are
    // `remove_prefix(dot + 1)`. A dotfile such as ".gitignore" is
    // indistinguishable in shape from a bare dotted extension, so it is accepted
    // here and the table decides — "gitignore" is simply not in it.
    hint.remove_prefix(dot + 1);
  }
  const std::string_view candidate = hint;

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

  // A saturated field means "look in the Zip64 record", and no Zip64 record when
  // one is required is malformed. Note 0xFFFF is also a *legal* entry count for a
  // non-Zip64 archive holding exactly 65535 entries: such an archive is reported
  // Malformed here. That is a deliberate trade -- it is far above
  // kMaxEntriesVisited, so the walk would stop early on it in any case, and the
  // alternative is to distinguish the two by trusting the count we are trying to
  // validate.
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
    e.local_header_offset = r.u32(at + 42, hdr_ok);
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

// ---------------------------------------------------------------------------
// Container discrimination
// ---------------------------------------------------------------------------
namespace {

constexpr std::uint32_t kLocalHeaderSig = 0x04034B50U;
constexpr std::size_t kLocalHeaderFixedLen = 30;

/// What one pass over the part names learned. Bools only. Nothing here aliases
/// the buffer, which is how the ZipEntry::name lifetime rule is kept: names are
/// compared against literals during the walk and never retained.
struct Parts {
  bool word_main = false;
  bool xl_main = false;
  bool ppt_main = false;
  bool xlsb_main = false;
  bool opc_signature = false;
  bool odf_signature = false;
  bool mimetype_first = false;
  std::uint16_t mimetype_method = 0;
  /// The central directory's own +42 field for the mimetype entry, so the local
  /// header read can be proved to describe the same record.
  std::uint32_t mimetype_local_offset = 0;
  bool first_entry_seen = false;
};

/// Does `s` begin with `prefix`?
///
/// std::string_view::starts_with is not used: libstdc++ implements it through
/// compare() -> substr(), which references std::__throw_out_of_range_fmt. The
/// bound is provably satisfied here, but check-no-syscalls.sh can only see the
/// symbol and not the proof, so using it would force the gate to allowlist an
/// exception to this library's "cannot throw, cannot allocate" guarantee.
/// operator[] is unchecked, so this cannot throw and needs no allowlist entry.
constexpr bool has_prefix(std::string_view s, std::string_view prefix) noexcept {
  if (s.size() < prefix.size()) return false;
  for (std::size_t i = 0; i < prefix.size(); ++i) {
    if (s[i] != prefix[i]) return false;
  }
  return true;
}

bool visit_part(const ZipEntry& e, void* user) noexcept {
  auto* p = static_cast<Parts*>(user);
  const std::string_view n = e.name;

  if (!p->first_entry_seen) {
    p->first_entry_seen = true;
    // OCF (and EPUB 3 §4.3) require mimetype to be the FIRST entry. Recording
    // "first" rather than "present" is what makes a trailing mimetype not count.
    if (n == "mimetype") {
      p->mimetype_first = true;
      p->mimetype_method = e.method;
      p->mimetype_local_offset = e.local_header_offset;
    }
  }

  // Exact main part names, not directory prefixes: an archive that merely
  // contains a folder called "word" is not a Word document. [Content_Types].xml
  // is deliberately NOT consulted -- it proves only "some OPC package", and a
  // package whose main part we do not recognise is honestly a plain archive, so
  // reading it could not change any answer.
  if (n == "word/document.xml") {
    p->word_main = true;
  } else if (n == "xl/workbook.xml") {
    p->xl_main = true;
  } else if (n == "ppt/presentation.xml") {
    p->ppt_main = true;
  } else if (n == "xl/workbook.bin") {
    p->xlsb_main = true;
  } else if (n == "META-INF/documentsignatures.xml") {
    p->odf_signature = true;  // ODF signatures
  } else if (has_prefix(n, "_xmlsignatures/")) {
    p->opc_signature = true;  // ECMA-376 Part 2 signatures
  }

  return true;  // always walk the whole (capped) directory
}

/// An if-chain rather than a table: ten rules over string literals is clearer
/// read top-to-bottom than a table plus a search, and there is no invariant a
/// table could assert here that the compiler does not already check.
///
/// An unrecognised media type yields ArchiveZip -- a plain archive, never the
/// nearest ODF flavour.
Format format_for_media_type(std::string_view mt) noexcept {
  if (mt == "application/epub+zip") return Format::Epub;
  if (mt == "application/vnd.oasis.opendocument.text") return Format::OdfText;
  if (mt == "application/vnd.oasis.opendocument.spreadsheet") return Format::OdfSpreadsheet;
  if (mt == "application/vnd.oasis.opendocument.presentation") return Format::OdfPresentation;
  if (mt == "application/vnd.oasis.opendocument.graphics") return Format::OdfGraphics;
  return Format::ArchiveZip;
}

}  // namespace

// This is the only place entry content is examined, and it is safe because OCF
// requires the entry be uncompressed -- nothing is inflated.
//
// The central directory already told us this entry is first and STORED, but the
// local file header is a second, independent copy of that record and a hostile
// archive can make the two disagree. Each refusal below is one such disagreement,
// and each has a test.
std::string_view read_mimetype(std::span<const std::byte> buf,
                               std::uint32_t cd_local_header_offset) noexcept {
  // The central directory's +42 field says where this entry's local header is.
  // OCF puts it at 0; anything else means the record at offset 0 belongs to some
  // other entry, so a real .docx can prepend a decoy "mimetype" entry and steal
  // the answer. Refuse rather than follow it: OCF fixes the offset, so following
  // would be inventing a layout the format does not permit.
  if (cd_local_header_offset != 0) return {};

  const Reader r(buf);
  // A central-directory entry was walked, so the buffer holds at least a 46-byte
  // central header, its name, and a 22-byte end record. Every fixed local-header
  // field read here lies below offset 30 and is therefore in range, which is why
  // `ok` is not consulted until after the two variable-length reads.
  bool ok = true;
  if (r.u32(0, ok) != kLocalHeaderSig) return {};
  // The local header's OWN method field. The central directory's copy said
  // STORED, and "STORED, therefore these bytes are not compressed" is the whole
  // justification for reading them; that justification has to rest on the record
  // the bytes actually follow.
  if (r.u16(8, ok) != 0) return {};
  const std::uint32_t stored_len = r.u32(18, ok);  // compressed size
  const std::uint16_t name_len = r.u16(26, ok);
  const std::uint16_t extra_len = r.u16(28, ok);
  // A failed chars() returns an empty view, which is not "mimetype", so the name
  // comparison subsumes the range check on name_len.
  if (r.chars(kLocalHeaderFixedLen, name_len, ok) != "mimetype") return {};
  // The upper bound is what keeps an attacker-supplied 32-bit length from driving
  // the read; the zero test distinguishes "declared nothing" from a successful
  // read of an empty value, which is why the tests assert on data() == nullptr.
  if (stored_len == 0 || stored_len > kMaxMediaTypeLen) return {};
  const std::size_t at = kLocalHeaderFixedLen + name_len + extra_len;
  const std::string_view value = r.chars(at, stored_len, ok);
  if (!ok) return {};
  return value;
}

ContainerInfo classify_zip(std::span<const std::byte> buf) noexcept {
  ContainerInfo out;
  Parts parts;
  const ZipInfo zi = walk_central_directory(buf, &visit_part, &parts);
  if (zi.status != ZipStatus::Ok) {
    // The magic bytes said zip and the structure did not parse. Report both
    // facts and assert no flag we did not establish.
    out.walk_failed = true;
    out.structure_incomplete = true;
    return out;
  }

  // The walk succeeded but may have stopped at kMaxEntriesVisited, in which case
  // the flags below describe the entries we saw and nothing about the rest. An
  // encrypted entry can legally sit past the cap in a standards-conforming
  // archive, so reporting is_encrypted = false as a fact here would be reporting
  // absence of evidence as evidence of absence.
  out.structure_incomplete = zi.entry_limit_hit;
  out.is_encrypted = zi.any_entry_encrypted;
  out.is_signed = parts.opc_signature || parts.odf_signature;

  // Precedence: ODF/EPUB first, because a declared media type is the strongest
  // evidence available; then OOXML main parts; then a plain archive.
  if (parts.mimetype_first && parts.mimetype_method == 0) {
    const Format f = format_for_media_type(read_mimetype(buf, parts.mimetype_local_offset));
    if (f != Format::ArchiveZip) {
      out.format = f;
      return out;
    }
  }

  // xlsb before xlsx: a .xlsb carries xl/workbook.bin, and some producers ship
  // both parts. The binary one is the one a rewriter must refuse, so it wins.
  if (parts.word_main) {
    out.format = Format::OoxmlWord;
  } else if (parts.xlsb_main) {
    out.format = Format::OoxmlBinary;
  } else if (parts.xl_main) {
    out.format = Format::OoxmlExcel;
  } else if (parts.ppt_main) {
    out.format = Format::OoxmlPowerPoint;
  } else {
    out.format = Format::ArchiveZip;
  }
  return out;
}

bool cfb_has_encrypted_package(std::span<const std::byte> buf) noexcept {
  static constexpr std::byte kCfbMagic[]{std::byte{0xD0}, std::byte{0xCF}, std::byte{0x11},
                                         std::byte{0xE0}, std::byte{0xA1}, std::byte{0xB1},
                                         std::byte{0x1A}, std::byte{0xE1}};
  // "EncryptedPackage" as CFB stores directory names: UTF-16LE. Matching plain
  // ASCII would false-positive on any file that merely mentions the phrase.
  static constexpr std::byte kName[]{
      std::byte{'E'}, std::byte{0}, std::byte{'n'}, std::byte{0}, std::byte{'c'}, std::byte{0},
      std::byte{'r'}, std::byte{0}, std::byte{'y'}, std::byte{0}, std::byte{'p'}, std::byte{0},
      std::byte{'t'}, std::byte{0}, std::byte{'e'}, std::byte{0}, std::byte{'d'}, std::byte{0},
      std::byte{'P'}, std::byte{0}, std::byte{'a'}, std::byte{0}, std::byte{'c'}, std::byte{0},
      std::byte{'k'}, std::byte{0}, std::byte{'a'}, std::byte{0}, std::byte{'g'}, std::byte{0},
      std::byte{'e'}, std::byte{0}};

  // [MS-CFB] §2.2 and §2.6.1: the 512-byte header is followed by sectors, and a
  // directory entry is 128 bytes -- name at +0, its byte length at +64, the object
  // type at +66. Every sector size CFB permits (512 or 4096) is a multiple of 128,
  // so a directory entry always begins at a 128-byte boundary measured from the
  // end of the header. Only those offsets are candidates: matching the name bytes
  // anywhere would flag a .msg whose *subject* mentions an encrypted package.
  constexpr std::size_t kCfbHeaderLen = 512;
  constexpr std::size_t kDirEntryLen = 128;
  constexpr std::size_t kNameLenAt = 64;
  constexpr std::size_t kObjectTypeAt = 66;
  /// 16 UTF-16 code units plus the NUL terminator, in bytes. A longer name that
  /// merely starts with "EncryptedPackage" is a different stream.
  constexpr std::uint16_t kNameLenWithTerminator = 34;
  constexpr std::uint8_t kObjectTypeStream = 2;

  const Reader r(buf);
  if (!r.matches(0, kCfbMagic)) return false;

  const std::size_t window = buf.size() < kCfbScanLimit ? buf.size() : kCfbScanLimit;
  // Subtraction, not addition: window - kDirEntryLen would wrap for a buffer that
  // carries the magic but is shorter than one directory entry.
  if (window < kDirEntryLen) return false;
  const std::size_t last = window - kDirEntryLen;
  for (std::size_t at = kCfbHeaderLen; at <= last; at += kDirEntryLen) {
    if (!r.matches(at, kName)) continue;
    // Invariant: at <= last means at + 128 <= window <= size(), so both field
    // reads below are in range and `ok` cannot be cleared.
    bool ok = true;
    if (r.u16(at + kNameLenAt, ok) != kNameLenWithTerminator) continue;
    if (r.u8(at + kObjectTypeAt, ok) != kObjectTypeStream) continue;
    return true;
  }
  return false;
}

// ---------------------------------------------------------------------------
// Bounded content sniff for the text path
// ---------------------------------------------------------------------------
namespace {

constexpr bool is_ascii_space(std::uint8_t b) noexcept {
  return b == 0x20 || b == 0x09 || b == 0x0A || b == 0x0D;
}

constexpr std::uint8_t to_lower_ascii(std::uint8_t b) noexcept {
  return (b >= 'A' && b <= 'Z') ? static_cast<std::uint8_t>(b - 'A' + 'a') : b;
}

/// Does `head` carry `lower` at `at`, comparing ASCII letters case-insensitively?
/// `lower` must already be lowercase. Out of range is simply false.
bool matches_ci(std::span<const std::byte> head, std::size_t at,
                std::string_view lower) noexcept {
  const Reader r(head);
  if (!r.has(at, lower.size())) return false;
  for (std::size_t i = 0; i < lower.size(); ++i) {
    bool ok = true;
    if (to_lower_ascii(r.u8(at + i, ok)) != static_cast<std::uint8_t>(lower[i])) return false;
  }
  return true;
}

}  // namespace

Format sniff_markup(std::span<const std::byte> head) noexcept {
  const Reader r(head);
  std::size_t at = 0;
  // A UTF-8 BOM is legal before an XML declaration, and classify_text already
  // accepts it, so a document that carries one must not be missed here.
  static constexpr std::byte kUtf8Bom[]{std::byte{0xEF}, std::byte{0xBB}, std::byte{0xBF}};
  if (r.matches(0, kUtf8Bom)) at = std::size(kUtf8Bom);

  // Leading whitespace only, and bounded by the sniff window: a document that
  // opens with 512 spaces is not one this needs to chase.
  bool ok = true;
  while (at < kMarkupSniffLimit && is_ascii_space(r.u8(at, ok))) {
    ++at;
  }
  // A short buffer clears `ok` and yields 0, which is not whitespace, so the loop
  // stops at the end of the buffer without reading past it.

  if (matches_ci(head, at, "<svg")) return Format::Svg;
  if (matches_ci(head, at, "<?xml")) {
    // An SVG normally opens with the XML declaration, then optionally a DOCTYPE
    // or comments, then <svg. Look for the root element in a bounded window
    // rather than parsing: a hit is Svg, a miss is honest generic markup.
    const std::size_t limit = head.size() < kMarkupSniffLimit ? head.size() : kMarkupSniffLimit;
    for (std::size_t i = at; i < limit; ++i) {
      if (matches_ci(head, i, "<svg")) return Format::Svg;
    }
    return Format::Markup;
  }
  if (matches_ci(head, at, "<!doctype html")) return Format::Markup;
  if (matches_ci(head, at, "<html")) return Format::Markup;
  return Format::Unknown;
}

}  // namespace te::detect::internal

namespace te::detect {
namespace {

using internal::ContainerInfo;
using internal::ExtensionEntry;
using internal::TextShape;

/// Fill mime/extension/is_container from the format table, letting a hint entry
/// override with its more specific values when the hint is what chose `f`
/// (text/x-c for a .c file, where info_of(PlainText).mime is only text/plain).
///
/// Every view involved is static storage -- the format table or the extension
/// table -- so a Verdict may outlive `head` and `filename_hint` both.
Verdict finish(Verdict v, Format f, const ExtensionEntry* from_hint) noexcept {
  const internal::FormatInfo& fi = internal::info_of(f);
  v.format = f;
  v.mime = fi.mime;
  v.extension = fi.extension;
  v.is_container = fi.is_container;
  if (from_hint != nullptr && from_hint->format == f) {
    v.mime = from_hint->mime;
    v.extension = from_hint->extension;
  }
  return v;
}

}  // namespace

Verdict identify(std::span<const std::byte> head, std::string_view filename_hint) noexcept {
  Verdict v;

  // 1. No content is no evidence. A hint is a tiebreaker, never a source of
  //    truth, and Format is a routing decision -- routing an empty buffer
  //    anywhere is meaningless. It still goes through finish(), so mime and
  //    extension are populated from the Unknown row rather than left empty: a
  //    caller must never have to special-case an empty mime.
  if (head.empty()) return finish(v, Format::Unknown, nullptr);

  // The scratch buffer is a fixed-size stack array and the view into it dies
  // with this frame; only `hint`, which points into the static extension table,
  // may contribute to the result.
  char scratch[internal::kMaxExtensionLen] = {};
  const std::string_view ext = internal::extension_from_hint(filename_hint, scratch);
  const ExtensionEntry* hint = ext.empty() ? nullptr : internal::lookup_extension(ext);

  const Format sig = internal::match_signature(head);

  // 3. A zip's part names are stronger evidence than any filename.
  if (sig == Format::ArchiveZip) {
    const ContainerInfo ci = internal::classify_zip(head);
    v.is_encrypted = ci.is_encrypted;
    v.is_signed = ci.is_signed;
    // The one thing the walk knows that the old Verdict could not say. Hint
    // refinement below is unchanged and still correct -- a prefix of a .docx is
    // still most usefully reported as OoxmlWord -- but the caller now learns that
    // is_encrypted == false means "not observed", not "not encrypted". S0 gates
    // content access on that flag, so the distinction is the whole point.
    v.structure_incomplete = ci.structure_incomplete;
    // 5. Refinement only when the parts were inconclusive, and only inside the
    //    family the content already established.
    if (ci.format == Format::ArchiveZip && hint != nullptr &&
        internal::is_zip_family(hint->format)) {
      return finish(v, hint->format, hint);
    }
    return finish(v, ci.format, nullptr);
  }

  // 4. A CFB may be an encrypted OOXML package. That sets a flag; it does not
  //    change the format, because the file on disk really is a compound file.
  if (sig == Format::OleCompound) {
    v.is_encrypted = internal::cfb_has_encrypted_package(head);
    // `hint`, not nullptr: xls, ppt and msg all map to OleCompound in the
    // extension table, so finish()'s `from_hint->format == f` test refines the
    // mime and the canonical extension without crossing a family -- the same
    // mechanism jpeg/jpg uses. Passing nullptr reported every compound file as
    // application/x-ole-storage with extension "doc", including a workbook.
    return finish(v, Format::OleCompound, hint);
  }

  // 2. Any other magic-byte match wins outright: a file renamed .txt that is
  //    really a PDF resolves to PDF (§10.2).
  if (sig != Format::Unknown) return finish(v, sig, hint);

  switch (internal::classify_text(head)) {
    case TextShape::Utf8: {
      // 5a. Markup has no magic bytes, so without this sniff Svg and Markup were
      //     reachable only from the filename -- and Format::Svg is block-listed
      //     while PlainText is not, so renaming evil.svg to evil.txt evaded the
      //     block. Content beats the hint here as everywhere else.
      const Format markup = internal::sniff_markup(head);
      if (markup != Format::Unknown) return finish(v, markup, hint);
      // 5, 6. The hint may name a text-family format; otherwise PlainText. Json,
      //     JsonLines and Notebook stay hint-only: telling them apart, or from
      //     prose beginning with '{', means parsing, and their fallback
      //     (PlainText) is in the same redaction group. Documented in detect.h.
      if (hint != nullptr && internal::is_text_family(hint->format)) {
        return finish(v, hint->format, hint);
      }
      return finish(v, Format::PlainText, hint);
    }
    case TextShape::Utf16:
      // 7. Format is a structural routing decision, and PlainText would assert
      //    that the bytes are UTF-8 and byte-replaceable -- which for UTF-16 is
      //    false. Binary is the honest structural answer. If a UTF-16-aware
      //    consumer is ever added, this is the one branch that changes.
      return finish(v, Format::Binary, nullptr);
    default:
      // 8. TextShape::Binary. The hint may not override it: a blob named .png
      //    with no PNG magic is not a PNG.
      //
      //    `default` rather than `case TextShape::Binary`: a switch that names
      //    every enumerator still carries a no-match edge that no input can
      //    take, and an untakeable edge is exactly the dead code this library
      //    refuses to carry. Spelling the last arm `default` makes the edge the
      //    Binary path itself, which every binary blob exercises.
      return finish(v, Format::Binary, nullptr);
  }
}

}  // namespace te::detect
