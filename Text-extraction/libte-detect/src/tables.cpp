// The library's static data: the Format metadata table, the extension table, and
// the magic-signature table, each with the lookup that is inseparable from it.
//
// Responsibility: hold the tables and the compile-time assertions that keep them
// well-formed. Three invariants are enforced by static_assert and must not be
// relaxed -- one metadata row per Format in enum order, kExtensions sorted with
// no duplicates (std::lower_bound silently misses entries otherwise), and
// kSignatures ordered most-specific-first (the first match wins, so a weak
// 2-byte rule placed early permanently shadows a longer one).
//
// Adding a row is the normal edit here. Reordering one is not.
#include "detect_internal.h"

#include <algorithm>
#include <cstddef>
#include <cstdint>

namespace te::detect::internal {

// ---------------------------------------------------------------------------
// Format metadata
// ---------------------------------------------------------------------------
namespace {

// Indexed by Format. Order MUST match the enum exactly; the static_assert below
// catches a missing row, and FormatTable.CanonicalExtensionsAreUnique catches a
// copy-paste of the wrong one.
constexpr FormatInfo kTable[] = {
    /* Unknown        */ {"application/octet-stream", "", false},
    /* Binary         */ {"application/octet-stream", "bin", false},

    /* PlainText      */ {"text/plain", "txt", false},
    /* Markup         */ {"text/xml", "xml", false},

    /* Json           */ {"application/json", "json", false},
    /* JsonLines      */ {"application/x-ndjson", "jsonl", false},
    /* Notebook       */ {"application/x-ipynb+json", "ipynb", false},

    /* OoxmlWord      */
    {"application/vnd.openxmlformats-officedocument.wordprocessingml.document", "docx", false},
    /* OoxmlExcel     */
    {"application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", "xlsx", false},
    /* OoxmlPowerPoint*/
    {"application/vnd.openxmlformats-officedocument.presentationml.presentation", "pptx", false},
    /* OdfText        */ {"application/vnd.oasis.opendocument.text", "odt", false},
    /* OdfSpreadsheet */ {"application/vnd.oasis.opendocument.spreadsheet", "ods", false},
    /* OdfPresentation*/ {"application/vnd.oasis.opendocument.presentation", "odp", false},
    /* OdfGraphics    */ {"application/vnd.oasis.opendocument.graphics", "odg", false},
    /* Epub           */ {"application/epub+zip", "epub", false},

    /* RasterPng      */ {"image/png", "png", false},
    /* RasterBmp      */ {"image/bmp", "bmp", false},
    /* RasterTiff     */ {"image/tiff", "tiff", false},

    /* OoxmlBinary    */ {"application/vnd.ms-excel.sheet.binary.macroenabled.12", "xlsb", false},
    /* Pdf            */ {"application/pdf", "pdf", false},
    /* Jpeg           */ {"image/jpeg", "jpg", false},
    /* Gif            */ {"image/gif", "gif", false},
    /* WebP           */ {"image/webp", "webp", false},
    /* Svg            */ {"image/svg+xml", "svg", false},
    /* Rtf            */ {"application/rtf", "rtf", false},
    /* OleCompound    */ {"application/x-ole-storage", "doc", false},
    /* Sqlite         */ {"application/vnd.sqlite3", "sqlite", false},
    /* Parquet        */ {"application/vnd.apache.parquet", "parquet", false},

    /* ArchiveZip     */ {"application/zip", "zip", true},
    /* ArchiveTar     */ {"application/x-tar", "tar", true},
    /* ArchiveGzip    */ {"application/gzip", "gz", true},
    /* ArchiveBzip2   */ {"application/x-bzip2", "bz2", true},
    /* ArchiveXz      */ {"application/x-xz", "xz", true},
    /* Archive7z      */ {"application/x-7z-compressed", "7z", true},
    /* ArchiveRar     */ {"application/vnd.rar", "rar", true},
};

static_assert(std::size(kTable) == static_cast<std::size_t>(Format::kCount),
              "kTable has one row per Format, in enum order. A row was added to "
              "the enum without a matching row here, or vice versa.");

}  // namespace

const FormatInfo& info_of(Format f) noexcept {
  const auto i = static_cast<std::size_t>(f);
  if (i >= std::size(kTable)) {
    return kTable[static_cast<std::size_t>(Format::Unknown)];
  }
  return kTable[i];
}

// ---------------------------------------------------------------------------
// Extension table
// ---------------------------------------------------------------------------
namespace {

// Sorted by extension. The static_assert below enforces it; without sorting,
// lower_bound silently fails to find entries that are present.
constexpr ExtensionEntry kExtensions[] = {
    {"7z",       "application/x-7z-compressed",                 Format::Archive7z},
    {"adoc",     "text/asciidoc",                               Format::PlainText},
    {"bash",     "text/x-shellscript",                          Format::PlainText},
    {"bmp",      "image/bmp",                                   Format::RasterBmp},
    {"bz2",      "application/x-bzip2",                         Format::ArchiveBzip2},
    {"c",        "text/x-c",                                    Format::PlainText},
    {"cc",       "text/x-c++",                                  Format::PlainText},
    {"cfg",      "text/plain",                                  Format::PlainText},
    {"cjs",      "text/javascript",                             Format::PlainText},
    {"cpp",      "text/x-c++",                                  Format::PlainText},
    {"cs",       "text/x-csharp",                               Format::PlainText},
    {"csv",      "text/csv",                                    Format::PlainText},
    // NOTE: "db" added beyond the design doc's explicit list. Common SQLite
    // extension; maps to the same Format as "sqlite", so it is a safe addition.
    {"db",       "application/vnd.sqlite3",                     Format::Sqlite},
    {"doc",      "application/msword",                          Format::OleCompound},
    {"docm",     "application/vnd.ms-word.document.macroenabled.12",   Format::OoxmlWord},
    {"docx",     "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
                                                                Format::OoxmlWord},
    {"dotm",     "application/vnd.ms-word.template.macroenabled.12",   Format::OoxmlWord},
    {"dotx",     "application/vnd.openxmlformats-officedocument.wordprocessingml.template",
                                                                Format::OoxmlWord},
    {"epub",     "application/epub+zip",                        Format::Epub},
    {"gif",      "image/gif",                                   Format::Gif},
    {"go",       "text/x-go",                                   Format::PlainText},
    {"gz",       "application/gzip",                            Format::ArchiveGzip},
    {"h",        "text/x-c",                                    Format::PlainText},
    {"hpp",      "text/x-c++",                                  Format::PlainText},
    {"htm",      "text/html",                                   Format::Markup},
    {"html",     "text/html",                                   Format::Markup},
    {"ini",      "text/plain",                                  Format::PlainText},
    {"ipynb",    "application/x-ipynb+json",                    Format::Notebook},
    {"java",     "text/x-java",                                 Format::PlainText},
    {"jpeg",     "image/jpeg",                                  Format::Jpeg},
    {"jpg",      "image/jpeg",                                  Format::Jpeg},
    {"js",       "text/javascript",                             Format::PlainText},
    {"json",     "application/json",                            Format::Json},
    {"jsonl",    "application/x-ndjson",                        Format::JsonLines},
    {"jsx",      "text/jsx",                                    Format::PlainText},
    {"kt",       "text/x-kotlin",                               Format::PlainText},
    {"kts",      "text/x-kotlin",                               Format::PlainText},
    {"log",      "text/plain",                                  Format::PlainText},
    {"lua",      "text/x-lua",                                  Format::PlainText},
    {"markdown", "text/markdown",                               Format::PlainText},
    {"md",       "text/markdown",                               Format::PlainText},
    {"mjs",      "text/javascript",                             Format::PlainText},
    {"msg",      "application/vnd.ms-outlook",                  Format::OleCompound},
    {"ndjson",   "application/x-ndjson",                        Format::JsonLines},
    {"odg",      "application/vnd.oasis.opendocument.graphics", Format::OdfGraphics},
    {"odp",      "application/vnd.oasis.opendocument.presentation", Format::OdfPresentation},
    {"ods",      "application/vnd.oasis.opendocument.spreadsheet",  Format::OdfSpreadsheet},
    {"odt",      "application/vnd.oasis.opendocument.text",     Format::OdfText},
    {"otp",      "application/vnd.oasis.opendocument.presentation-template",
                                                                Format::OdfPresentation},
    {"ots",      "application/vnd.oasis.opendocument.spreadsheet-template",
                                                                Format::OdfSpreadsheet},
    {"ott",      "application/vnd.oasis.opendocument.text-template", Format::OdfText},
    {"parquet",  "application/vnd.apache.parquet",              Format::Parquet},
    {"pdf",      "application/pdf",                             Format::Pdf},
    {"php",      "text/x-php",                                  Format::PlainText},
    {"pl",       "text/x-perl",                                 Format::PlainText},
    {"png",      "image/png",                                   Format::RasterPng},
    {"potx",     "application/vnd.openxmlformats-officedocument.presentationml.template",
                                                                Format::OoxmlPowerPoint},
    {"ppsx",     "application/vnd.openxmlformats-officedocument.presentationml.slideshow",
                                                                Format::OoxmlPowerPoint},
    {"ppt",      "application/vnd.ms-powerpoint",               Format::OleCompound},
    {"pptm",     "application/vnd.ms-powerpoint.presentation.macroenabled.12",
                                                                Format::OoxmlPowerPoint},
    {"pptx",     "application/vnd.openxmlformats-officedocument.presentationml.presentation",
                                                                Format::OoxmlPowerPoint},
    {"py",       "text/x-python",                               Format::PlainText},
    {"pyi",      "text/x-python",                               Format::PlainText},
    {"r",        "text/x-r",                                    Format::PlainText},
    {"rar",      "application/vnd.rar",                         Format::ArchiveRar},
    {"rb",       "text/x-ruby",                                 Format::PlainText},
    {"rs",       "text/x-rust",                                 Format::PlainText},
    {"rst",      "text/x-rst",                                  Format::PlainText},
    {"rtf",      "application/rtf",                             Format::Rtf},
    {"scala",    "text/x-scala",                                Format::PlainText},
    {"sh",       "text/x-shellscript",                          Format::PlainText},
    {"sql",      "text/x-sql",                                  Format::PlainText},
    {"sqlite",   "application/vnd.sqlite3",                     Format::Sqlite},
    {"svg",      "image/svg+xml",                               Format::Svg},
    {"swift",    "text/x-swift",                                Format::PlainText},
    {"tar",      "application/x-tar",                           Format::ArchiveTar},
    {"tex",      "text/x-tex",                                  Format::PlainText},
    {"tif",      "image/tiff",                                  Format::RasterTiff},
    {"tiff",     "image/tiff",                                  Format::RasterTiff},
    {"toml",     "application/toml",                            Format::PlainText},
    {"ts",       "text/x-typescript",                           Format::PlainText},
    {"tsv",      "text/tab-separated-values",                   Format::PlainText},
    {"tsx",      "text/x-typescript",                           Format::PlainText},
    {"txt",      "text/plain",                                  Format::PlainText},
    {"webp",     "image/webp",                                  Format::WebP},
    {"xhtml",    "application/xhtml+xml",                       Format::Markup},
    {"xls",      "application/vnd.ms-excel",                    Format::OleCompound},
    {"xlsb",     "application/vnd.ms-excel.sheet.binary.macroenabled.12", Format::OoxmlBinary},
    {"xlsm",     "application/vnd.ms-excel.sheet.macroenabled.12",        Format::OoxmlExcel},
    {"xlsx",     "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                                                                Format::OoxmlExcel},
    {"xltm",     "application/vnd.ms-excel.template.macroenabled.12",     Format::OoxmlExcel},
    {"xltx",     "application/vnd.openxmlformats-officedocument.spreadsheetml.template",
                                                                Format::OoxmlExcel},
    {"xml",      "text/xml",                                    Format::Markup},
    {"xz",       "application/x-xz",                            Format::ArchiveXz},
    {"yaml",     "application/yaml",                            Format::PlainText},
    {"yml",      "application/yaml",                            Format::PlainText},
    {"zip",      "application/zip",                             Format::ArchiveZip},
};

constexpr bool table_is_sorted() noexcept {
  for (std::size_t i = 1; i < std::size(kExtensions); ++i) {
    if (!(kExtensions[i - 1].extension < kExtensions[i].extension)) {
      return false;
    }
  }
  return true;
}
static_assert(table_is_sorted(),
              "kExtensions must be sorted by extension with no duplicates: "
              "lookup_extension uses std::lower_bound, which silently misses "
              "entries in an unsorted table.");

constexpr bool all_entries_fit() noexcept {
  for (const ExtensionEntry& e : kExtensions) {
    if (e.extension.empty() || e.extension.size() > kMaxExtensionLen) return false;
  }
  return true;
}
static_assert(all_entries_fit(),
              "every extension must be non-empty and fit kMaxExtensionLen, or "
              "extension_from_hint can never produce it.");

}  // namespace

const ExtensionEntry* lookup_extension(std::string_view lowercase_ext) noexcept {
  if (lowercase_ext.empty() || lowercase_ext.size() > kMaxExtensionLen) {
    return nullptr;
  }
  const auto* const first = std::begin(kExtensions);
  const auto* const last = std::end(kExtensions);
  const auto* it = std::lower_bound(
      first, last, lowercase_ext,
      [](const ExtensionEntry& e, std::string_view k) noexcept {
        return e.extension < k;
      });
  if (it == last || it->extension != lowercase_ext) {
    return nullptr;
  }
  return it;
}

std::span<const ExtensionEntry> all_extensions() noexcept { return kExtensions; }

// ---------------------------------------------------------------------------
// Magic signatures
// ---------------------------------------------------------------------------
namespace {

constexpr std::size_t kMaxPattern = 16;
constexpr std::size_t kMaxPattern2 = 8;

// --- Corroboration for the short rules -------------------------------------
//
// A two- or three-byte pattern occurs in ordinary documents by chance, and
// "content beats the hint" is unconditional, so a correct .csv hint cannot
// rescue a text file that begins "BMI," or "BZh". Such a rule must be
// corroborated by a second structural fact before it is believed; where no
// corroboration is possible the honest answer is Unknown, not a plausible guess.
//
// A corroborator is a plain function pointer, so the table stays a constexpr
// aggregate with no allocation and no indirection the compiler cannot see. It
// receives the whole buffer and returns false to reject the rule, at which point
// match_signature keeps looking.
using Corroborate = bool (*)(const Reader&) noexcept;

/// BMP: the 14-byte BITMAPFILEHEADER is followed by a DIB header whose own size
/// is its first field, and only a fixed set of sizes has ever been defined
/// (BITMAPCOREHEADER 12 through BITMAPV5HEADER 124). A text file that happens to
/// begin "BM" essentially never carries one of those seven values at offset 14.
bool bmp_is_corroborated(const Reader& r) noexcept {
  constexpr std::size_t kFileHeaderLen = 14;
  bool ok = true;
  const std::uint32_t declared_size = r.u32(2, ok);
  const std::uint32_t dib_len = r.u32(kFileHeaderLen, ok);
  if (!ok) return false;  // fewer than 18 bytes: nothing to corroborate against
  // BITMAPCOREHEADER, BITMAPINFOHEADER, and the four documented extensions plus
  // BITMAPV4/V5HEADER. A table and a loop rather than a chain of ||: the chain is
  // seven branches whose true edge needs seven separate inputs to cover.
  constexpr std::uint32_t kKnownDibLens[] = {12, 40, 52, 56, 64, 108, 124};
  bool known_dib = false;
  for (const std::uint32_t n : kKnownDibLens) {
    if (n == dib_len) {
      known_dib = true;
      break;
    }
  }
  if (!known_dib) return false;
  // The declared file size must at least cover both headers, and must not claim
  // to be smaller than the bytes we were handed -- `head` is a prefix of the file,
  // so the real size is >= what we hold.
  if (declared_size < kFileHeaderLen + dib_len) return false;
  return static_cast<std::uint64_t>(declared_size) >= static_cast<std::uint64_t>(r.size());
}

/// bzip2: "BZh" is followed by the block-size digit '1'..'9' and then either a
/// compressed block's magic or, for an empty stream, the stream-footer magic
/// (bzip2 file format, as implemented by bzlib's compress.c/decompress.c).
bool bzip2_is_corroborated(const Reader& r) noexcept {
  static constexpr std::byte kBlockMagic[]{std::byte{0x31}, std::byte{0x41}, std::byte{0x59},
                                           std::byte{0x26}, std::byte{0x53}, std::byte{0x59}};
  static constexpr std::byte kStreamEndMagic[]{std::byte{0x17}, std::byte{0x72}, std::byte{0x45},
                                               std::byte{0x38}, std::byte{0x50}, std::byte{0x90}};
  bool ok = true;
  const std::uint8_t level = r.u8(3, ok);
  if (!ok) return false;
  if (level < '1' || level > '9') return false;
  return r.matches(4, kBlockMagic) || r.matches(4, kStreamEndMagic);
}

/// gzip: the two-byte magic is followed by the compression method, and DEFLATE
/// (8) is the only value ever defined (RFC 1952 §2.3.1). Reporting a random
/// binary blob as a gzip would tell the caller it MAY recurse into it.
bool gzip_is_corroborated(const Reader& r) noexcept {
  bool ok = true;
  const std::uint8_t method = r.u8(2, ok);
  return ok && method == 8;
}

/// JPEG: SOI is followed by a marker, and every marker a JPEG may legally open
/// with is in 0xC0..0xFE. 0xFF D8 FF 00 is a stuffed byte, not a marker.
bool jpeg_is_corroborated(const Reader& r) noexcept {
  bool ok = true;
  const std::uint8_t marker = r.u8(3, ok);
  return ok && marker >= 0xC0 && marker <= 0xFE;
}

/// One magic-byte rule. `length2 == 0` means the second fragment is unused.
/// Two fragments exist for RIFF-family containers, where the form type at
/// offset 8 is what distinguishes WebP from WAV or AVI.
///
/// `corroborate` is null for rules long enough to stand alone. It is not optional
/// for a rule of two or three bytes -- see the note above the corroborators.
struct Signature {
  Format        format;
  std::uint16_t offset;
  std::uint8_t  length;
  std::uint8_t  pattern[kMaxPattern];
  std::uint16_t offset2;
  std::uint8_t  length2;
  std::uint8_t  pattern2[kMaxPattern2];
  // A default member initializer, not a bare declaration: without it
  // -Wmissing-field-initializers (an error here) would force every row in the
  // table to spell out a trailing `nullptr`.
  Corroborate   corroborate = nullptr;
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
    // tar: "ustar" at 257. Its byte range overlaps no other rule's, so its
    // position matters only against the rules it is written between: it is placed
    // after the 5-byte offset-0 rules, so a tar whose first member name begins
    // "%PDF-" or "{\rtf" is reported as that format rather than as a tar. That is
    // a deliberate, contrived-input trade for keeping the table one flat
    // descending-length list; it is NOT a claim that offset-0 filler cannot win.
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
    // --- 3 bytes: corroborated, see the note above ----------------------
    {Format::Jpeg, 0, 3, {0xFF, 0xD8, 0xFF}, 0, 0, {}, &jpeg_is_corroborated},
    {Format::ArchiveBzip2, 0, 3, {'B', 'Z', 'h'}, 0, 0, {}, &bzip2_is_corroborated},
    // --- 2 bytes: the weakest rules, last, and never trusted alone ------
    {Format::ArchiveGzip, 0, 2, {0x1F, 0x8B}, 0, 0, {}, &gzip_is_corroborated},
    {Format::RasterBmp, 0, 2, {'B', 'M'}, 0, 0, {}, &bmp_is_corroborated},
};

/// Every rule of three bytes or fewer must carry a corroborator: at that length
/// the pattern occurs in ordinary files by chance, and this library's contract is
/// that it answers Unknown rather than something plausible.
constexpr bool short_rules_are_corroborated() noexcept {
  for (const Signature& s : kSignatures) {
    if (s.length <= 3 && s.length2 == 0 && s.corroborate == nullptr) return false;
  }
  return true;
}
static_assert(short_rules_are_corroborated(),
              "a signature of three bytes or fewer must be corroborated by a "
              "second structural fact; an uncorroborated one misroutes ordinary "
              "text (\"BMI,...\" -> image/bmp) and cannot be rescued by the hint.");

constexpr bool patterns_fit() noexcept {
  for (const Signature& s : kSignatures) {
    if (s.length == 0 || s.length > kMaxPattern) return false;
    if (s.length2 > kMaxPattern2) return false;
  }
  return true;
}
static_assert(patterns_fit(), "every signature length must be in 1..kMaxPattern");

/// Do two rules read overlapping bytes? Only then can the earlier one shadow the
/// later one, because a rule that inspects a disjoint range decides nothing about
/// the range the other inspects.
constexpr bool ranges_overlap(const Signature& a, const Signature& b) noexcept {
  const std::size_t a_lo = a.offset;
  const std::size_t a_hi = a_lo + a.length;
  const std::size_t b_lo = b.offset;
  const std::size_t b_hi = b_lo + b.length;
  return a_lo < b_hi && b_lo < a_hi;
}

/// Descending primary length among rules whose byte ranges overlap, so a short
/// rule cannot shadow a longer one.
///
/// This is every such PAIR, not adjacent pairs only. The adjacent form had a
/// demonstrated blind spot: the tar row (offset 257) overlaps nothing at offset 0,
/// so it blanked out its two neighbouring comparisons, and a 2-byte `PK` rule
/// inserted immediately before it compiled clean while shadowing all three ZIP
/// rules and six others. tar needs no exception here -- offset 257 simply does not
/// overlap a pattern of at most 16 bytes at offset 0.
constexpr bool ordered_by_specificity() noexcept {
  for (std::size_t i = 0; i < std::size(kSignatures); ++i) {
    for (std::size_t j = i + 1; j < std::size(kSignatures); ++j) {
      if (!ranges_overlap(kSignatures[i], kSignatures[j])) continue;
      if (kSignatures[j].length > kSignatures[i].length) return false;
    }
  }
  return true;
}
static_assert(ordered_by_specificity(),
              "kSignatures must be ordered by descending pattern length within "
              "each set of overlapping byte ranges; the first match wins, so a "
              "weak 2-byte rule placed early would shadow a longer, more "
              "specific one.");

/// Adapts signature-table types to Reader::matches without duplicating the loop.
bool matches_pattern(const Reader& r, std::uint16_t offset,
                     std::uint8_t length, const std::uint8_t* pattern) noexcept {
  return r.matches(static_cast<std::size_t>(offset),
                   std::as_bytes(std::span<const std::uint8_t>{pattern, length}));
}

}  // namespace

Format match_signature(std::span<const std::byte> head) noexcept {
  if (head.empty()) return Format::Unknown;
  const Reader r(head);
  for (const Signature& s : kSignatures) {
    if (!matches_pattern(r, s.offset, s.length, s.pattern)) continue;
    if (s.length2 != 0 && !matches_pattern(r, s.offset2, s.length2, s.pattern2)) {
      // First fragment matched but the form type did not, or the buffer stopped
      // short of it. Either way this rule does not apply; keep looking rather
      // than reporting a half-match.
      continue;
    }
    if (s.corroborate != nullptr && !s.corroborate(r)) {
      // The pattern is there but the structure behind it is not, so this is not
      // that format. Keep looking: another rule may still match, and if none
      // does the answer is Unknown, which is the honest one.
      continue;
    }
    return s.format;
  }
  return Format::Unknown;
}

}  // namespace te::detect::internal
