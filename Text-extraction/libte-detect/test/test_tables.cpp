// Invariants of the three static tables: Format metadata, the extension table,
// and the magic signatures.
//
// These suites are table-driven on purpose: adding a Format or an extension
// without its row fails here rather than in production. The signature-order
// tests pin a correctness property -- the first match wins, so reordering
// kSignatures changes behaviour even though no byte pattern changed.
#include "detect_internal.h"

#include "fixtures.h"

#include <te/detect.h>

#include <gtest/gtest.h>

#include <cstdint>
#include <set>
#include <string>
#include <string_view>
#include <vector>

namespace {

using te::detect::Format;
using te::detect::internal::ExtensionEntry;
using te::detect::internal::extension_from_hint;
using te::detect::internal::info_of;
using te::detect::internal::kMaxExtensionLen;
using te::detect::internal::lookup_extension;
using te::detect::internal::match_signature;
using te::detect::test::bytes_of;
using te::detect::test::concat;
using te::detect::test::repeat;
using te::detect::test::span_of;

// =========================================================================
// Format metadata
// =========================================================================

// Iterates every enumerator, so adding a Format without a table row fails here.
TEST(FormatTable, EveryFormatHasCompleteInfo) {
  for (std::uint16_t i = 0; i < static_cast<std::uint16_t>(Format::kCount); ++i) {
    const auto f = static_cast<Format>(i);
    const auto& in = info_of(f);
    SCOPED_TRACE(::testing::Message() << "Format value " << i);
    EXPECT_FALSE(in.mime.empty()) << "every format must report a MIME type";
    if (f == Format::Unknown) {
      EXPECT_EQ(in.mime, "application/octet-stream");
      EXPECT_TRUE(in.extension.empty());
    } else {
      EXPECT_FALSE(in.extension.empty()) << "every known format needs a canonical extension";
    }
  }
}

// Every view in the table must be NUL-terminated, so a caller may hand mime or
// extension to a C API without copying it. That the views are *static* is a
// separate property, pinned by InfoOfIsStableAcrossCalls below and end to end by
// Identify.ReturnedViewsSurviveTheInputBuffer -- reading data()[size()] on a
// non-static view would be UB rather than a clean failure, so this test could not
// have reported it.
TEST(FormatTable, EveryViewIsNulTerminated) {
  for (std::uint16_t i = 0; i < static_cast<std::uint16_t>(Format::kCount); ++i) {
    const auto& in = info_of(static_cast<Format>(i));
    SCOPED_TRACE(::testing::Message() << "Format value " << i);
    EXPECT_EQ(in.mime.data()[in.mime.size()], '\0');
    if (!in.extension.empty()) {
      EXPECT_EQ(in.extension.data()[in.extension.size()], '\0');
    }
  }
}

TEST(FormatTable, InfoOfIsStableAcrossCalls) {
  const auto& a = info_of(Format::RasterPng);
  const auto& b = info_of(Format::RasterPng);
  EXPECT_EQ(&a, &b) << "info_of must return a reference to static data, not a temporary";
  EXPECT_EQ(a.mime.data(), b.mime.data());
}

// An out-of-range value must not read past the table. Reaching this path means a
// caller cast a bad integer to Format; the library must degrade, not crash.
TEST(FormatTable, OutOfRangeFormatDegradesToUnknown) {
  const auto& in = info_of(static_cast<Format>(0xFFFFu));
  EXPECT_EQ(in.mime, "application/octet-stream");
  EXPECT_TRUE(in.extension.empty());
}

TEST(FormatTable, OnlyGenericArchivesAreContainers) {
  // OOXML/ODF/EPUB are ZIPs structurally but documents semantically: pfextractd
  // extracts them, S0 does not unpack them. is_container means "you may recurse".
  EXPECT_TRUE(info_of(Format::ArchiveZip).is_container);
  EXPECT_TRUE(info_of(Format::ArchiveTar).is_container);
  EXPECT_TRUE(info_of(Format::ArchiveGzip).is_container);
  EXPECT_FALSE(info_of(Format::OoxmlWord).is_container);
  EXPECT_FALSE(info_of(Format::OdfText).is_container);
  EXPECT_FALSE(info_of(Format::Epub).is_container);
  EXPECT_FALSE(info_of(Format::RasterPng).is_container);
}

// Canonical extensions must be unique: two formats claiming "docx" means the
// reverse mapping is ambiguous and one of them is dead.
TEST(FormatTable, CanonicalExtensionsAreUnique) {
  std::set<std::string_view> seen;
  for (std::uint16_t i = 0; i < static_cast<std::uint16_t>(Format::kCount); ++i) {
    const auto& in = info_of(static_cast<Format>(i));
    if (in.extension.empty()) continue;
    EXPECT_TRUE(seen.insert(in.extension).second)
        << "duplicate canonical extension: " << in.extension;
  }
}

// =========================================================================
// Extension table and filename-hint parsing
// =========================================================================

// --- lookup_extension ----------------------------------------------------

TEST(ExtensionTable, ResolvesTheConfidentSetFromRedactionDoc32) {
  struct Case { std::string_view ext; Format want; };
  // Every extension redaction doc §3.2 lists as confident, with the structural
  // Format it must map to. A regression here silently changes which writer runs.
  constexpr Case kCases[] = {
      // Plain and structured text (~20)
      {"txt", Format::PlainText},   {"md", Format::PlainText},
      {"markdown", Format::PlainText}, {"csv", Format::PlainText},
      {"tsv", Format::PlainText},   {"yaml", Format::PlainText},
      {"yml", Format::PlainText},   {"toml", Format::PlainText},
      {"ini", Format::PlainText},   {"cfg", Format::PlainText},
      {"log", Format::PlainText},   {"rst", Format::PlainText},
      {"adoc", Format::PlainText},  {"tex", Format::PlainText},
      // Markup is entity-aware, not raw-byte: see the Task 2 refinement.
      {"xml", Format::Markup},      {"html", Format::Markup},
      {"htm", Format::Markup},      {"xhtml", Format::Markup},
      // JSON family
      {"json", Format::Json},       {"jsonl", Format::JsonLines},
      {"ndjson", Format::JsonLines},{"ipynb", Format::Notebook},
      // Source code (~28) — all one Format, distinct MIME types
      {"py", Format::PlainText},    {"pyi", Format::PlainText},
      {"js", Format::PlainText},    {"mjs", Format::PlainText},
      {"cjs", Format::PlainText},   {"ts", Format::PlainText},
      {"tsx", Format::PlainText},   {"jsx", Format::PlainText},
      {"java", Format::PlainText},  {"c", Format::PlainText},
      {"h", Format::PlainText},     {"cpp", Format::PlainText},
      {"cc", Format::PlainText},    {"hpp", Format::PlainText},
      {"cs", Format::PlainText},    {"go", Format::PlainText},
      {"rs", Format::PlainText},    {"rb", Format::PlainText},
      {"php", Format::PlainText},   {"swift", Format::PlainText},
      {"kt", Format::PlainText},    {"kts", Format::PlainText},
      {"scala", Format::PlainText}, {"sh", Format::PlainText},
      {"bash", Format::PlainText},  {"sql", Format::PlainText},
      {"pl", Format::PlainText},    {"lua", Format::PlainText},
      {"r", Format::PlainText},
      // OOXML (12) — one Format per application, extension keeps the variant
      {"docx", Format::OoxmlWord},  {"docm", Format::OoxmlWord},
      {"dotx", Format::OoxmlWord},  {"dotm", Format::OoxmlWord},
      {"xlsx", Format::OoxmlExcel}, {"xlsm", Format::OoxmlExcel},
      {"xltx", Format::OoxmlExcel}, {"xltm", Format::OoxmlExcel},
      {"pptx", Format::OoxmlPowerPoint}, {"pptm", Format::OoxmlPowerPoint},
      {"potx", Format::OoxmlPowerPoint}, {"ppsx", Format::OoxmlPowerPoint},
      // OpenDocument (7)
      {"odt", Format::OdfText},     {"ott", Format::OdfText},
      {"ods", Format::OdfSpreadsheet}, {"ots", Format::OdfSpreadsheet},
      {"odp", Format::OdfPresentation}, {"otp", Format::OdfPresentation},
      {"odg", Format::OdfGraphics},
      // EPUB
      {"epub", Format::Epub},
      // Lossless raster (4)
      {"png", Format::RasterPng},   {"bmp", Format::RasterBmp},
      {"tiff", Format::RasterTiff}, {"tif", Format::RasterTiff},
  };
  for (const auto& c : kCases) {
    SCOPED_TRACE(c.ext);
    const ExtensionEntry* e = lookup_extension(c.ext);
    ASSERT_NE(e, nullptr) << "confident-set extension missing from the table";
    EXPECT_EQ(e->format, c.want);
    EXPECT_FALSE(e->mime.empty());
  }
}

TEST(ExtensionTable, ResolvesTheBlockListFromRedactionDoc35) {
  struct Case { std::string_view ext; Format want; };
  constexpr Case kCases[] = {
      {"pdf", Format::Pdf},         {"jpg", Format::Jpeg},
      {"jpeg", Format::Jpeg},       {"gif", Format::Gif},
      {"webp", Format::WebP},       {"svg", Format::Svg},
      {"rtf", Format::Rtf},         {"xlsb", Format::OoxmlBinary},
      {"doc", Format::OleCompound}, {"xls", Format::OleCompound},
      {"ppt", Format::OleCompound}, {"msg", Format::OleCompound},
      {"zip", Format::ArchiveZip},  {"tar", Format::ArchiveTar},
      {"gz", Format::ArchiveGzip},  {"bz2", Format::ArchiveBzip2},
      {"xz", Format::ArchiveXz},    {"7z", Format::Archive7z},
      {"rar", Format::ArchiveRar},  {"sqlite", Format::Sqlite},
      {"parquet", Format::Parquet},
  };
  for (const auto& c : kCases) {
    SCOPED_TRACE(c.ext);
    const ExtensionEntry* e = lookup_extension(c.ext);
    ASSERT_NE(e, nullptr) << "block-list extension missing from the table";
    EXPECT_EQ(e->format, c.want);
  }
}

TEST(ExtensionTable, UnknownAndDegenerateInputsReturnNull) {
  EXPECT_EQ(lookup_extension("nosuchext"), nullptr);
  EXPECT_EQ(lookup_extension(""), nullptr);
  EXPECT_EQ(lookup_extension("z"), nullptr);
  // Case is the caller's responsibility; the table is lowercase-only and must
  // not accidentally match, or the binary search invariant is broken.
  EXPECT_EQ(lookup_extension("PNG"), nullptr);
  // A value one past a real entry must not match it.
  EXPECT_EQ(lookup_extension("pngg"), nullptr);
  EXPECT_EQ(lookup_extension("pn"), nullptr);
  // Over-length input is rejected (distinct from the parser's own length check).
  const std::string overlength(kMaxExtensionLen + 1, 'a');
  EXPECT_EQ(lookup_extension(overlength), nullptr);
  // Keys that sort before the first entry ("7z") or after the last ("zip").
  EXPECT_EQ(lookup_extension("0000"), nullptr);
  EXPECT_EQ(lookup_extension("zzzz"), nullptr);
}

TEST(ExtensionTable, EntriesAreUniqueAndConsistent) {
  std::set<std::string_view> seen;
  for (const ExtensionEntry& e : te::detect::internal::all_extensions()) {
    SCOPED_TRACE(e.extension);
    EXPECT_TRUE(seen.insert(e.extension).second) << "duplicate extension";
    EXPECT_FALSE(e.extension.empty());
    EXPECT_LE(e.extension.size(), kMaxExtensionLen);
    EXPECT_FALSE(e.mime.empty());
    EXPECT_NE(e.format, Format::Unknown) << "an entry that resolves to Unknown is dead weight";
    EXPECT_LT(static_cast<std::uint16_t>(e.format),
              static_cast<std::uint16_t>(Format::kCount));
    // Lowercase ASCII only, no leading dot.
    for (const char ch : e.extension) {
      EXPECT_TRUE((ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9'))
          << "extension must be lowercase alphanumeric: " << e.extension;
    }
    EXPECT_EQ(e.mime.data()[e.mime.size()], '\0') << "mime must be static and NUL-terminated";
  }
  EXPECT_GT(seen.size(), 90u) << "the table should cover §3.2 plus §3.5";
}

// Every entry must be reachable through the binary search. This catches an
// unsorted table, which would otherwise fail only for specific lookups.
TEST(ExtensionTable, EveryEntryIsReachableByLookup) {
  for (const ExtensionEntry& e : te::detect::internal::all_extensions()) {
    SCOPED_TRACE(e.extension);
    const ExtensionEntry* found = lookup_extension(e.extension);
    ASSERT_NE(found, nullptr) << "unreachable entry implies an unsorted table";
    EXPECT_EQ(found->format, e.format);
    EXPECT_EQ(found->extension, e.extension);
  }
}

// --- extension_from_hint -------------------------------------------------

TEST(ExtensionFromHint, AcceptsBareExtensionDottedAndFullPaths) {
  struct Case { std::string_view hint; std::string_view want; };
  constexpr Case kCases[] = {
      {"png", "png"},
      {".png", "png"},
      {"report.docx", "docx"},
      {"/home/user/My Report.DOCX", "docx"},       // lowercased
      {"C:\\Users\\me\\book.EPUB", "epub"},        // Windows separator
      {"archive.tar.gz", "gz"},                    // last component only
      {"UPPER.TXT", "txt"},
      {"a.b.c.d.json", "json"},
      {".hidden", "hidden"},  // discrimination is the table's job, not the parser's
      // NOTE: README expectation intentionally differs from the original design doc.
      // Bare input with no dot yields a lowercased candidate, which the table then
      // rejects. This is consistent with accepting bare "png" and fixes handling of
      // paths like "dir.d/file". The parser's job is to extract and lowercase; the
      // table decides validity.
      {"README", "readme"},
  };
  for (const auto& c : kCases) {
    SCOPED_TRACE(c.hint);
    char scratch[kMaxExtensionLen] = {};
    EXPECT_EQ(extension_from_hint(c.hint, scratch), c.want);
  }
}

TEST(ExtensionFromHint, RejectsInputWithNoUsableExtension) {
  struct Case { std::string_view hint; const char* why; };
  const Case kCases[] = {
      {"", "empty hint"},
      {"noext.", "trailing dot, empty extension"},
      {".", "just a dot"},
      {"dir.d/file", "the dot is in a directory component, not the filename"},
      {"dir.d\\file", "same, Windows separator"},
      {"f.thisextensioniswaytoolongtofit", "exceeds kMaxExtensionLen"},
      {"f.a b", "space is not a valid extension character"},
      {"f.a/b", "separator inside the candidate"},
      {"f.a{b", "character after 'z' in ASCII"},
      {"f.:", "character between '9' and 'A' in ASCII"},
  };
  for (const auto& c : kCases) {
    SCOPED_TRACE(::testing::Message() << c.hint << " (" << c.why << ")");
    char scratch[kMaxExtensionLen] = {};
    EXPECT_TRUE(extension_from_hint(c.hint, scratch).empty());
  }
}

TEST(ExtensionFromHint, ResultViewPointsIntoTheCallersScratch) {
  char scratch[kMaxExtensionLen] = {};
  const std::string_view got = extension_from_hint("a.docx", scratch);
  ASSERT_EQ(got, "docx");
  EXPECT_EQ(got.data(), static_cast<const char*>(scratch))
      << "the view must alias the caller's buffer, never a temporary or the hint";
}

TEST(ExtensionFromHint, ExtensionExactlyAtTheLengthLimitIsAccepted) {
  const std::string ext(kMaxExtensionLen, 'a');
  const std::string hint = "f." + ext;
  char scratch[kMaxExtensionLen] = {};
  EXPECT_EQ(extension_from_hint(hint, scratch), ext);
}

TEST(ExtensionFromHint, IsNoexcept) {
  char scratch[kMaxExtensionLen] = {};
  static_assert(noexcept(extension_from_hint("a.txt", scratch)));
}

TEST(ExtensionFromHint, AcceptsDigitsAndLowercaseBoundaryChars) {
  // Cover the ASCII lowercasing loop branches: digits and boundary lowercase.
  struct Case { std::string_view hint; std::string_view want; };
  constexpr Case kCases[] = {
      {"file.mp3", "mp3"},       // digits
      {"video.h264", "h264"},    // digits
      {"archive.7z", "7z"},      // starts with digit
      {"file.123", "123"},       // all digits
      {"test.09", "09"},         // digit boundaries '0' and '9'
      {"a.a", "a"},              // lowercase boundary 'a'
      {"z.z", "z"},              // lowercase boundary 'z'
      {"test.a0z9", "a0z9"},     // mix of boundaries and digits
  };
  for (const auto& c : kCases) {
    SCOPED_TRACE(c.hint);
    char scratch[kMaxExtensionLen] = {};
    EXPECT_EQ(extension_from_hint(c.hint, scratch), c.want);
  }
}

// =========================================================================
// Magic signatures
// =========================================================================

Format match(const std::vector<std::byte>& v) { return match_signature(span_of(v)); }

std::vector<std::byte> le32(std::uint32_t v) {
  return bytes_of({static_cast<int>(v & 0xFF), static_cast<int>((v >> 8) & 0xFF),
                   static_cast<int>((v >> 16) & 0xFF), static_cast<int>((v >> 24) & 0xFF)});
}

/// A corroborated BMP header: "BM", the declared file size, the reserved pair,
/// the pixel-data offset, and a DIB header whose first field is its own size.
/// "BM" alone is two printable ASCII bytes and occurs in ordinary text, so the
/// matcher requires these fields to agree before it will say BMP.
std::vector<std::byte> bmp_header(std::uint32_t declared_size = 70,
                                  std::uint32_t dib_len = 40) {
  return concat({bytes_of({'B', 'M'}), le32(declared_size), bytes_of({0, 0, 0, 0}), le32(54),
                 le32(dib_len)});
}

/// A corroborated bzip2 stream: "BZh", the block-size digit, and the compressed
/// block magic (or the stream-end magic, for an empty archive).
std::vector<std::byte> bzip2_header(char level = '9', bool empty_stream = false) {
  return concat({bytes_of("BZh"), bytes_of({level}),
                 empty_stream ? bytes_of({0x17, 0x72, 0x45, 0x38, 0x50, 0x90})
                              : bytes_of({0x31, 0x41, 0x59, 0x26, 0x53, 0x59})});
}

TEST(Signature, IdentifiesRasterFamilies) {
  EXPECT_EQ(match(bytes_of({0x89, 'P', 'N', 'G', 0x0D, 0x0A, 0x1A, 0x0A})), Format::RasterPng);
  EXPECT_EQ(match(bmp_header()), Format::RasterBmp);
  EXPECT_EQ(match(bytes_of({0x49, 0x49, 0x2A, 0x00})), Format::RasterTiff) << "little-endian TIFF";
  EXPECT_EQ(match(bytes_of({0x4D, 0x4D, 0x00, 0x2A})), Format::RasterTiff) << "big-endian TIFF";
  EXPECT_EQ(match(bytes_of({0xFF, 0xD8, 0xFF, 0xE0})), Format::Jpeg);
  EXPECT_EQ(match(bytes_of("GIF87a")), Format::Gif);
  EXPECT_EQ(match(bytes_of("GIF89a")), Format::Gif);
}

// WebP needs two fragments: "RIFF", four bytes of length, then "WEBP".
TEST(Signature, WebPRequiresBothFragments) {
  EXPECT_EQ(match(concat({bytes_of("RIFF"), bytes_of({1, 2, 3, 4}), bytes_of("WEBP")})),
            Format::WebP);
  // RIFF with a different form type is a WAV or AVI, not a WebP.
  EXPECT_EQ(match(concat({bytes_of("RIFF"), bytes_of({1, 2, 3, 4}), bytes_of("WAVE")})),
            Format::Unknown)
      << "EXPECT_EQ against Unknown, not EXPECT_NE against WebP: any wrong answer at all "
         "satisfies the NE form";
  // Truncated before the second fragment must not match on the first alone.
  EXPECT_EQ(match(concat({bytes_of("RIFF"), bytes_of({1, 2, 3, 4})})), Format::Unknown);
}

TEST(Signature, IdentifiesDocumentFamilies) {
  EXPECT_EQ(match(bytes_of("%PDF-1.7")), Format::Pdf);
  EXPECT_EQ(match(bytes_of({0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1})),
            Format::OleCompound)
      << "CFB magic from redaction doc §3.3";
  EXPECT_EQ(match(bytes_of("{\\rtf1")), Format::Rtf);
}

TEST(Signature, IdentifiesArchiveFamilies) {
  EXPECT_EQ(match(bytes_of({'P', 'K', 0x03, 0x04})), Format::ArchiveZip)
      << "a local file header: identify() routes this to container discrimination";
  EXPECT_EQ(match(bytes_of({'P', 'K', 0x05, 0x06})), Format::ArchiveZip) << "empty archive";
  EXPECT_EQ(match(bytes_of({'P', 'K', 0x07, 0x08})), Format::ArchiveZip) << "spanned archive";
  EXPECT_EQ(match(bytes_of({0x1F, 0x8B, 0x08})), Format::ArchiveGzip);
  EXPECT_EQ(match(bzip2_header()), Format::ArchiveBzip2);
  EXPECT_EQ(match(bytes_of({0xFD, '7', 'z', 'X', 'Z', 0x00})), Format::ArchiveXz);
  EXPECT_EQ(match(bytes_of({0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C})), Format::Archive7z);
  EXPECT_EQ(match(bytes_of({'R', 'a', 'r', '!', 0x1A, 0x07, 0x00})), Format::ArchiveRar)
      << "RAR 4";
  EXPECT_EQ(match(bytes_of({'R', 'a', 'r', '!', 0x1A, 0x07, 0x01, 0x00})), Format::ArchiveRar)
      << "RAR 5";
}

// tar's magic lives at offset 257, which is the one signature that needs a
// buffer far larger than a few bytes.
TEST(Signature, TarMagicAtOffset257) {
  const auto tar = concat({repeat(std::byte{0}, 257), bytes_of("ustar")});
  EXPECT_EQ(match(tar), Format::ArchiveTar);
  // A buffer that stops before offset 257 must report Unknown, not guess.
  const auto truncated = concat({repeat(std::byte{0}, 200), bytes_of("ustar")});
  EXPECT_EQ(match(truncated), Format::Unknown);
}

TEST(Signature, IdentifiesBinaryDataFormats) {
  EXPECT_EQ(match(bytes_of(std::string_view("SQLite format 3\0", 16))), Format::Sqlite);
  EXPECT_EQ(match(bytes_of("PAR1")), Format::Parquet);
}

TEST(Signature, UnrecognisedAndDegenerateInputYieldUnknown) {
  EXPECT_EQ(match_signature({}), Format::Unknown) << "empty buffer";
  EXPECT_EQ(match(bytes_of("hello, world")), Format::Unknown) << "plain text has no magic";
  EXPECT_EQ(match(bytes_of({0x00})), Format::Unknown) << "one byte, no signature";
  EXPECT_EQ(match(bytes_of({0xAB, 0xCD, 0xEF})), Format::Unknown);
}

// A prefix of a signature must never match. This is the difference between
// "truncated, report what the prefix supports" and "guessed".
TEST(Signature, PrefixOfASignatureDoesNotMatch) {
  EXPECT_EQ(match(bytes_of({0x89, 'P', 'N'})), Format::Unknown) << "3 of PNG's 8 bytes";
  EXPECT_EQ(match(bytes_of("%PD")), Format::Unknown);
  EXPECT_EQ(match(bytes_of({0xD0, 0xCF, 0x11})), Format::Unknown);
  EXPECT_EQ(match(bytes_of({'P', 'K'})), Format::Unknown) << "PK alone is not a zip";
}

// Deterministic tie-breaking. "BM" is only two bytes and is the weakest
// signature in the table, so it must not shadow a longer one.
TEST(Signature, OrderIsMostSpecificFirst) {
  // A PNG whose bytes 0-1 are not "BM" — trivially fine — plus the reverse
  // check that a 2-byte signature never wins over a longer match at offset 0.
  EXPECT_EQ(match(bytes_of({0x89, 'P', 'N', 'G', 0x0D, 0x0A, 0x1A, 0x0A})), Format::RasterPng);
  // "BMh9" would match BMP; a corroborated "BZh9" must still be bzip2, since B-Z
  // differs at byte 1 — this pins that the matcher compares all pattern bytes,
  // not a prefix.
  EXPECT_EQ(match(bzip2_header()), Format::ArchiveBzip2);
}

// =========================================================================
// Corroboration of short signatures (review finding C2)
// =========================================================================
//
// A two- or three-byte pattern made of printable ASCII occurs in ordinary prose
// and in CSV headers. Trusting it alone made identify() report a spreadsheet
// column list as a bitmap and an English sentence as a compressed archive, which
// on a trust boundary means the text scanner never saw the text. Each such rule
// now carries a corroborator, and every way a corroborator can refuse is tested
// below — including the review's own two triggering inputs.

TEST(Signature, UncorroboratedShortMagicIsNotAMatch) {
  EXPECT_EQ(match(bytes_of("BMI,weight,height\n1,2,3\n")), Format::Unknown)
      << "the review's CSV: a column named BMI is not a bitmap";
  EXPECT_EQ(match(bytes_of("BZh is a prefix used by bzip2 archives.")), Format::Unknown)
      << "the review's prose: a sentence about bzip2 is not a bzip2 stream";
  EXPECT_EQ(match(bytes_of({'B', 'M', 0x36, 0x00, 0x00, 0x00})), Format::Unknown)
      << "the old fixture: six bytes cannot corroborate a BMP, so the honest answer "
         "is Unknown and the text path gets to decide";
  EXPECT_EQ(match(bytes_of("BZh9")), Format::Unknown)
      << "a bzip2 header with no block after it";
}

TEST(Signature, BmpCorroborationChecksEveryHeaderField) {
  EXPECT_EQ(match(bytes_of({'B', 'M'})), Format::Unknown) << "no header fields at all";
  EXPECT_EQ(match(bmp_header(70, 99)), Format::Unknown) << "99 is not a DIB header size";
  EXPECT_EQ(match(bmp_header(20, 40)), Format::Unknown)
      << "a declared file size smaller than its own two headers is a contradiction";
  // 40 bytes of buffer, but the file claims to be 26 bytes long.
  EXPECT_EQ(match(concat({bmp_header(26, 12), repeat(std::byte{0}, 22)})), Format::Unknown)
      << "the declared size must be at least the bytes we already hold";
  // Every DIB header size the format defines is accepted, so a v4/v5 bitmap or an
  // OS/2 BITMAPCOREHEADER is not misreported as text.
  for (const std::uint32_t dib : {12U, 40U, 52U, 56U, 64U, 108U, 124U}) {
    SCOPED_TRACE(dib);
    EXPECT_EQ(match(bmp_header(4096, dib)), Format::RasterBmp);
  }
}

TEST(Signature, Bzip2CorroborationChecksTheLevelAndTheBlockMagic) {
  EXPECT_EQ(match(bytes_of("BZh")), Format::Unknown) << "no level digit, no block";
  EXPECT_EQ(match(bzip2_header('0')), Format::Unknown) << "0 is not a legal block size";
  EXPECT_EQ(match(bzip2_header('x')), Format::Unknown) << "not a digit at all";
  EXPECT_EQ(match(bzip2_header('1')), Format::ArchiveBzip2) << "the lowest legal level";
  EXPECT_EQ(match(bzip2_header('9', /*empty_stream=*/true)), Format::ArchiveBzip2)
      << "an archive with no blocks: the stream-end magic follows the header directly";
  EXPECT_EQ(match(concat({bytes_of("BZh9"), bytes_of({0x31, 0x41, 0x59, 0x26, 0x53, 0x00})})),
            Format::Unknown)
      << "the last byte of the block magic is wrong, so this is neither shape";
}

TEST(Signature, GzipCorroborationRequiresTheDeflateMethod) {
  EXPECT_EQ(match(bytes_of({0x1F, 0x8B})), Format::Unknown) << "no method byte";
  EXPECT_EQ(match(bytes_of({0x1F, 0x8B, 0x00})), Format::Unknown)
      << "method 0 is 'stored', which gzip never emits; RFC 1952 reserves 0-7";
}

TEST(Signature, JpegCorroborationRequiresAMarkerAfterSoi) {
  EXPECT_EQ(match(bytes_of({0xFF, 0xD8, 0xFF})), Format::Unknown) << "no marker byte";
  EXPECT_EQ(match(bytes_of({0xFF, 0xD8, 0xFF, 0x00})), Format::Unknown)
      << "FF 00 is a stuffed byte inside entropy-coded data, not a segment marker";
  EXPECT_EQ(match(bytes_of({0xFF, 0xD8, 0xFF, 0xFF})), Format::Unknown) << "FF is a fill byte";
  EXPECT_EQ(match(bytes_of({0xFF, 0xD8, 0xFF, 0xDB})), Format::Jpeg)
      << "a quantisation table: a JFIF header is not the only legal third segment";
}

TEST(Signature, IsNoexcept) { static_assert(noexcept(match_signature({}))); }

}  // namespace
