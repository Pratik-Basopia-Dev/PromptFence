#include "format_table.h"

#include <cstddef>

namespace te::detect::internal {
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

}  // namespace te::detect::internal
