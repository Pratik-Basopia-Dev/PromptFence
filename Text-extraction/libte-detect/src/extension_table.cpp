#include "extension_table.h"

#include <algorithm>
#include <cstddef>

namespace te::detect::internal {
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

}  // namespace te::detect::internal
