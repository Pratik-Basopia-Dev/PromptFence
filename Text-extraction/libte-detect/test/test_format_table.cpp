#include "format_table.h"

#include <te/detect.h>

#include <gtest/gtest.h>

#include <set>
#include <string_view>

namespace {

using te::detect::Format;
using te::detect::internal::info_of;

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

// The returned views must be usable after the call and must be NUL-terminated
// static storage, because a caller may hold a Verdict indefinitely.
TEST(FormatTable, ViewsPointIntoStaticStorageAndAreNulTerminated) {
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

}  // namespace
