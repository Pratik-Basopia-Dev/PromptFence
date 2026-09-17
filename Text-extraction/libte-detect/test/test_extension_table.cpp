#include "extension_table.h"

#include "format_table.h"

#include <gtest/gtest.h>

#include <cstring>
#include <set>
#include <string>
#include <string_view>

namespace {

using te::detect::Format;
using te::detect::internal::ExtensionEntry;
using te::detect::internal::extension_from_hint;
using te::detect::internal::kMaxExtensionLen;
using te::detect::internal::lookup_extension;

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

}  // namespace
