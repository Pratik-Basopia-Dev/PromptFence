// Every internal declaration of libte-detect, in one header.
//
// Responsibility: the shared vocabulary of the two implementation files --
// Reader, the static-table row types and their lookups, and the declarations of
// the detection logic. It is deliberately NOT installed: ZipEntry::name aliases
// the caller's buffer rather than static storage, so nothing declared here may
// appear in a public Verdict.
//
// Before editing: the guarantees documented per section are the contract the
// tests pin. Read the comment above a declaration before changing it.
#ifndef TE_DETECT_INTERNAL_H
#define TE_DETECT_INTERNAL_H

#include <te/detect.h>

#include <cstddef>
#include <cstdint>
#include <span>
#include <string_view>

namespace te::detect::internal {

// ---------------------------------------------------------------------------
// Bounds-checked buffer access
// ---------------------------------------------------------------------------
// The one place in libte-detect that indexes a buffer.
//
// Every ZIP field read goes through Reader, which confines out-of-bounds reads
// to this header. Two properties are load-bearing:
//
//   * Range checks are overflow-safe. A hostile central-directory entry can
//     declare a name length of 2^32-1; `offset + count <= size()` wraps and
//     admits it. The check here subtracts instead, so it cannot wrap.
//
//   * `ok` is sticky. A failed read returns zero AND clears `ok`, and no later
//     read ever sets it back to true. A dozen adjacent header fields can
//     therefore be read with one check at the end, and a forgotten check
//     cannot turn a truncated header into a plausible answer.
//
// Integers are little-endian by construction: ZIP is defined little-endian
// (APPNOTE §4.4) irrespective of host byte order, and assembling values from
// individual bytes is correct on either endianness with no conditional code.

class Reader {
 public:
  static constexpr std::size_t kNpos = static_cast<std::size_t>(-1);

  explicit constexpr Reader(std::span<const std::byte> buf) noexcept : buf_(buf) {}

  [[nodiscard]] constexpr std::size_t size() const noexcept { return buf_.size(); }

  /// True when [offset, offset+count) lies within the buffer. Overflow-safe.
  [[nodiscard]] constexpr bool has(std::size_t offset, std::size_t count) const noexcept {
    // Written as a subtraction so that neither operand can wrap: offset alone is
    // compared first, then the remaining space is compared against count.
    return offset <= buf_.size() && count <= buf_.size() - offset;
  }

  [[nodiscard]] constexpr std::uint8_t u8(std::size_t offset, bool& ok) const noexcept {
    if (!has(offset, 1)) { ok = false; return 0; }
    return static_cast<std::uint8_t>(buf_[offset]);
  }

  [[nodiscard]] constexpr std::uint16_t u16(std::size_t offset, bool& ok) const noexcept {
    if (!has(offset, 2)) { ok = false; return 0; }
    return static_cast<std::uint16_t>(static_cast<unsigned>(raw(offset)) |
                                      (static_cast<unsigned>(raw(offset + 1)) << 8U));
  }

  [[nodiscard]] constexpr std::uint32_t u32(std::size_t offset, bool& ok) const noexcept {
    if (!has(offset, 4)) { ok = false; return 0; }
    std::uint32_t v = 0;
    for (std::size_t i = 0; i < 4; ++i) {
      v |= static_cast<std::uint32_t>(raw(offset + i)) << (8U * i);
    }
    return v;
  }

  [[nodiscard]] constexpr std::uint64_t u64(std::size_t offset, bool& ok) const noexcept {
    if (!has(offset, 8)) { ok = false; return 0; }
    std::uint64_t v = 0;
    for (std::size_t i = 0; i < 8; ++i) {
      v |= static_cast<std::uint64_t>(raw(offset + i)) << (8U * i);
    }
    return v;
  }

  [[nodiscard]] constexpr std::span<const std::byte> bytes(std::size_t offset,
                                                           std::size_t count,
                                                           bool& ok) const noexcept {
    if (!has(offset, count)) { ok = false; return {}; }
    return buf_.subspan(offset, count);
  }

  /// A view of `count` raw bytes as characters. Used for ZIP entry names, which
  /// APPNOTE defines as bytes; no transcoding is performed or implied.
  [[nodiscard]] std::string_view chars(std::size_t offset, std::size_t count,
                                       bool& ok) const noexcept {
    if (!has(offset, count)) { ok = false; return {}; }
    return {reinterpret_cast<const char*>(buf_.data()) + offset, count};
  }

  /// Byte-compare `pattern` at `offset`. Out of range is false, not a failure:
  /// callers use this to test candidates, and a short buffer simply does not match.
  [[nodiscard]] constexpr bool matches(std::size_t offset,
                                       std::span<const std::byte> pattern) const noexcept {
    if (!has(offset, pattern.size())) return false;
    for (std::size_t i = 0; i < pattern.size(); ++i) {
      if (buf_[offset + i] != pattern[i]) return false;
    }
    return true;
  }

  /// Last offset at which `pattern` occurs, searching only the final
  /// `search_limit` bytes of the buffer. kNpos when absent. An empty pattern is
  /// never found, so callers cannot accidentally "locate" a zero-length marker.
  [[nodiscard]] constexpr std::size_t rfind(std::span<const std::byte> pattern,
                                            std::size_t search_limit) const noexcept {
    if (pattern.empty() || pattern.size() > buf_.size() || search_limit == 0) {
      return kNpos;
    }
    // Last offset at which the pattern can still fit.
    const std::size_t highest = buf_.size() - pattern.size();
    // Clamp the window, taking care that buf_.size() - search_limit cannot wrap.
    const std::size_t lowest =
        search_limit >= buf_.size() ? 0 : buf_.size() - search_limit;
    for (std::size_t off = highest + 1; off-- > lowest;) {
      if (matches(off, pattern)) return off;
    }
    return kNpos;
  }

 private:
  [[nodiscard]] constexpr std::uint8_t raw(std::size_t i) const noexcept {
    return static_cast<std::uint8_t>(buf_[i]);
  }

  std::span<const std::byte> buf_;
};

// ---------------------------------------------------------------------------
// Format -> {mime, canonical extension, is_container}
// ---------------------------------------------------------------------------

struct FormatInfo {
  std::string_view mime;
  std::string_view extension;  ///< Canonical; empty only for Unknown.
  bool             is_container;
};

/// Total function: every Format has a row. An out-of-range value yields the
/// Unknown row rather than reading past the table.
const FormatInfo& info_of(Format f) noexcept;

// ---------------------------------------------------------------------------
// extension -> {Format, mime}
//
// The fine-grained half of the type system: Format says how to redact, this
// table says what the file is. Sorted by extension and searched with
// std::lower_bound, asserted sorted at compile time.
// ---------------------------------------------------------------------------

/// Longest extension the library will consider. The longest real entry is
/// "markdown" (8); the headroom is for future entries, not for arbitrary input.
inline constexpr std::size_t kMaxExtensionLen = 16;

struct ExtensionEntry {
  std::string_view extension;  ///< Lowercase, no leading dot.
  std::string_view mime;       ///< Static, NUL-terminated.
  Format           format;
};

/// Binary search. `lowercase_ext` must already be lowercase and dot-free;
/// use extension_from_hint() to produce it. Returns nullptr when absent.
const ExtensionEntry* lookup_extension(std::string_view lowercase_ext) noexcept;

/// The whole table, for invariant tests. Not part of the public surface.
std::span<const ExtensionEntry> all_extensions() noexcept;

/// Extract the final dot-separated component of `hint` — which may be a bare
/// extension, a ".ext", a filename, or a full path with either separator — and
/// lowercase it into `scratch`.
///
/// Returns a view into `scratch`, or {} when there is no usable extension:
/// no dot, an empty or over-long candidate, a dot that belongs to a directory
/// component, a dotfile such as ".gitignore", or a non-alphanumeric character
/// in the candidate.
///
/// Allocates nothing. The array-reference parameter makes the buffer size a
/// compile-time fact, so the function cannot be handed a short buffer.
std::string_view extension_from_hint(std::string_view hint,
                                     char (&scratch)[kMaxExtensionLen]) noexcept;

// ---------------------------------------------------------------------------
// Is this buffer text, and if so in what shape?
// ---------------------------------------------------------------------------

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

// ---------------------------------------------------------------------------
// Content-based identification from a byte prefix
// ---------------------------------------------------------------------------

/// The most specific format whose magic bytes `head` carries, or
/// Format::Unknown. A prefix of a signature never matches: an answer is
/// returned only when every pattern byte was present and equal.
///
/// ZIP local-file, empty-archive, and spanned-archive headers all report
/// Format::ArchiveZip. Discriminating a document from a bare archive requires
/// the central directory, which is walk_central_directory()'s job, not this
/// function's.
Format match_signature(std::span<const std::byte> head) noexcept;

// ---------------------------------------------------------------------------
// Allocation-free ZIP central-directory enumeration
// ---------------------------------------------------------------------------

/// Upper bound on entries visited in one walk. A header may declare four
/// billion; visiting them all to answer "is this a docx" is a denial-of-service
/// vector, and the answer never needs more than the first few dozen names.
inline constexpr std::uint64_t kMaxEntriesVisited = 4096;

/// Backwards-scan candidates for the end-of-central-directory record. The four
/// bytes PK\x05\x06 occur inside compressed data by chance, so more than one
/// candidate may need rejecting before the real record is found.
inline constexpr int kMaxEocdCandidates = 8;

enum class ZipStatus : std::uint8_t {
  Ok,           ///< A consistent end record and central directory were walked.
  NoEndRecord,  ///< No valid EOCD. Not a zip, or the buffer is a prefix (§10.2).
  Truncated,    ///< Structure points outside the buffer, or entries ran out early.
  Malformed,    ///< Structure is internally inconsistent (bad signature, bad Zip64).
};

/// One central-directory entry.
///
/// LIFETIME: `name` aliases the buffer passed to walk_central_directory. It is
/// NOT static storage. Nothing derived from it may reach a public `Verdict`,
/// whose views must outlive `head` (Global Constraints). Callers compare `name`
/// against literals during the walk and keep only bools and enums. This is why
/// this header is internal and never installed.
struct ZipEntry {
  std::string_view name{};
  std::uint16_t    flags{};
  std::uint16_t    method{};  ///< 0 = STORED, 8 = DEFLATE.
  std::uint64_t    compressed_size{};
  std::uint64_t    uncompressed_size{};
  /// Central-directory field at +42: where this entry's local file header sits.
  /// Read so that a caller which examines a local header can prove it is looking
  /// at the record the central directory described, rather than assuming an
  /// offset. Never resolved into a pointer here.
  std::uint32_t    local_header_offset{};
  bool             is_encrypted{};  ///< General-purpose bit 0 or bit 6.
};

/// Outcome of a walk. `declared_entries` and `visited_entries` are both
/// reported on purpose: a disagreement is the truncation signal, and collapsing
/// them into one number would make it undetectable.
struct ZipInfo {
  ZipStatus     status{ZipStatus::NoEndRecord};
  std::uint64_t declared_entries{};
  std::uint64_t visited_entries{};
  bool          any_entry_encrypted{};
  bool          entry_limit_hit{};  ///< kMaxEntriesVisited reached; status stays Ok.
};

/// Visitor. Return false to stop the walk; stopping is not an error. Declared
/// noexcept so no exception can cross the walker and leave the loop half-done.
/// A capture-free lambda converts to this type implicitly.
using ZipEntryFn = bool (*)(const ZipEntry& entry, void* user) noexcept;

/// Locate the end record, then walk the central directory, calling `visit` for
/// each entry. `visit` may be nullptr when only the counts are wanted.
///
/// `buf` must span the end of the file. A prefix yields ZipStatus::NoEndRecord;
/// the function never falls back to guessing from local file headers, because a
/// guess and a fact are indistinguishable to the caller.
///
/// Allocates nothing. Never reads outside `buf`.
ZipInfo walk_central_directory(std::span<const std::byte> buf, ZipEntryFn visit,
                               void* user) noexcept;

// ---------------------------------------------------------------------------
// Container discrimination: which document a ZIP or a compound file actually is
// ---------------------------------------------------------------------------

/// Bytes scanned when looking for a CFB stream name. A directory sector can be
/// anywhere in the file, and an unbounded scan over 32 MiB is a latency hazard;
/// 1 MiB covers the directory of every real encrypted Office document. A miss is a
/// missed flag, never a false one.
///
/// Cost note: within that window the scan tests one candidate per 128-byte
/// directory-entry slot, not one per byte, so a compound file costs ~1/128th of the
/// comparisons it did when the name was searched for anywhere. It is still the most
/// expensive path in the library by a wide margin, and in an -O0 coverage or Debug
/// build it is slower again by more than an order of magnitude -- benchmark Release.
inline constexpr std::size_t kCfbScanLimit = 1U << 20;

struct ContainerInfo {
  /// The most specific format the part names support, or Format::ArchiveZip.
  /// Never a near miss: an ODF-shaped archive whose flavour is unknowable stays
  /// ArchiveZip so that identify() can fall back to the filename hint.
  Format format{Format::ArchiveZip};
  bool   is_encrypted{};
  bool   is_signed{};
  /// The zip structure could not be read. Flags are then left false, because
  /// asserting them from a failed walk would be asserting a fact we do not have.
  bool   walk_failed{};
  /// The central directory was not enumerated to its end, so is_encrypted and
  /// is_signed are lower bounds. Set for every incomplete walk: a failed one
  /// (walk_failed, including the legitimate-prefix NoEndRecord case) and a walk
  /// capped at kMaxEntriesVisited, which reports ZipStatus::Ok. The second is the
  /// dangerous one -- nothing else in the result hints that the answer is partial.
  ///
  /// `format` is a lower bound in the same sense: a document whose recognisable
  /// main part sits past the cap stays ArchiveZip (and so is_container true), which
  /// is why a caller weighing recursion must read this flag as well.
  bool   structure_incomplete{};
};

/// Discriminate a zip from its central-directory part names. `buf` must span the
/// end of the file (architecture doc §10.2).
///
/// Allocates nothing and inflates nothing. The single entry whose *content* is
/// examined is `mimetype`, which OCF requires to be STORED, so reading it is a
/// bounded copy-free look at uncompressed bytes rather than a decompression. Both
/// copies of that record are cross-checked before the read -- see read_mimetype.
///
/// Nothing derived from a ZipEntry::name reaches the result: only the enums and
/// bools below, so no view into `buf` can escape through a Verdict.
ContainerInfo classify_zip(std::span<const std::byte> buf) noexcept;

/// Longest media type the `mimetype` entry may declare. A longer one is not a
/// type we know, and the bound is what keeps an attacker-supplied 32-bit length
/// from driving the content read.
inline constexpr std::size_t kMaxMediaTypeLen = 96;

/// Media type declared by the STORED `mimetype` entry whose local file header OCF
/// places at offset 0. Empty when it cannot be read or must not be trusted.
///
/// `cd_local_header_offset` is the central directory's own +42 field for that
/// entry: OCF puts the record at 0, and a value other than 0 means the central
/// directory is describing a different record than the one at offset 0, so the
/// content read is refused rather than performed against unproven bytes.
///
/// LIFETIME: the returned view aliases `buf`. It is consumed immediately by
/// format_for_media_type() and must never reach a Verdict.
std::string_view read_mimetype(std::span<const std::byte> buf,
                               std::uint32_t cd_local_header_offset) noexcept;

/// True when `buf` is an OLE compound file carrying an "EncryptedPackage"
/// *directory entry*: [MS-OFFCRYPTO] §1.3.3.4's representation of an encrypted
/// OOXML document, which is not a zip at all.
///
/// The match must sit at a 128-byte-aligned directory-entry offset inside the
/// sector area and carry that entry's own name length and stream object type.
/// Matching the UTF-16LE bytes anywhere in the file would false-positive on any
/// compound file whose *content* mentions the phrase -- a `.msg` about encrypted
/// packages is not an encrypted document. Bounded by kCfbScanLimit.
bool cfb_has_encrypted_package(std::span<const std::byte> buf) noexcept;

// ---------------------------------------------------------------------------
// Bounded content sniff for the text path
// ---------------------------------------------------------------------------

/// Bytes examined when looking for `<svg` inside a document that opens with an
/// XML declaration. Small on purpose: a real SVG names its root element in the
/// first line or two, and this is a prefix test, not a parser.
inline constexpr std::size_t kMarkupSniffLimit = 512;

/// Format::Svg or Format::Markup when `head` opens as markup, else
/// Format::Unknown. Called only on the text path, after match_signature() has
/// already declined -- markup has no magic bytes, so it is otherwise reachable
/// only from a filename, and Format::Svg is block-listed while the PlainText it
/// would fall back to is not.
///
/// Recognises, after an optional UTF-8 BOM and leading whitespace: `<svg`,
/// `<?xml` (then `<svg` within kMarkupSniffLimit bytes, else Markup),
/// `<!doctype html` and `<html`, the tag names case-insensitively. It is
/// deliberately not an XML parser: no entity handling, no well-formedness check.
Format sniff_markup(std::span<const std::byte> head) noexcept;

// ---------------------------------------------------------------------------
// Which formats a filename hint is allowed to refine to
// ---------------------------------------------------------------------------
//
// A hint may only move the answer *within* the family the content already
// established. Keeping the two families as explicit lists rather than a
// scattering of comparisons is what makes the disjointness testable, and the
// test that proves it also pins the reason ArchiveZip is in neither: otherwise a
// ".zip" hint could "refine" an inconclusive zip back to itself and, worse, mark
// a document as a recursable container.

/// Formats whose files are zip archives. A hint may refine an inconclusive zip
/// only to one of these; a .png hint on a zip does not make it a PNG.
constexpr bool is_zip_family(Format f) noexcept {
  switch (f) {
    case Format::OoxmlWord:
    case Format::OoxmlExcel:
    case Format::OoxmlPowerPoint:
    case Format::OoxmlBinary:
    case Format::OdfText:
    case Format::OdfSpreadsheet:
    case Format::OdfPresentation:
    case Format::OdfGraphics:
    case Format::Epub:
      return true;
    default:
      return false;
  }
}

/// Formats whose files are text with no magic bytes. A hint may refine
/// signature-less valid UTF-8 only to one of these.
constexpr bool is_text_family(Format f) noexcept {
  switch (f) {
    case Format::PlainText:
    case Format::Markup:
    case Format::Svg:
    case Format::Json:
    case Format::JsonLines:
    case Format::Notebook:
      return true;
    default:
      return false;
  }
}

}  // namespace te::detect::internal

#endif  // TE_DETECT_INTERNAL_H
