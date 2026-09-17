#include "signature.h"

#include "fixtures.h"

#include <gtest/gtest.h>

#include <string_view>
#include <vector>

namespace {

using te::detect::Format;
using te::detect::internal::match_signature;
using te::detect::test::bytes_of;
using te::detect::test::concat;
using te::detect::test::repeat;
using te::detect::test::span_of;

Format match(const std::vector<std::byte>& v) { return match_signature(span_of(v)); }

TEST(Signature, IdentifiesRasterFamilies) {
  EXPECT_EQ(match(bytes_of({0x89, 'P', 'N', 'G', 0x0D, 0x0A, 0x1A, 0x0A})), Format::RasterPng);
  EXPECT_EQ(match(bytes_of({'B', 'M', 0x36, 0x00, 0x00, 0x00})), Format::RasterBmp);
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
  EXPECT_NE(match(concat({bytes_of("RIFF"), bytes_of({1, 2, 3, 4}), bytes_of("WAVE")})),
            Format::WebP);
  // Truncated before the second fragment must not match on the first alone.
  EXPECT_NE(match(concat({bytes_of("RIFF"), bytes_of({1, 2, 3, 4})})), Format::WebP);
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
  EXPECT_EQ(match(bytes_of("BZh9")), Format::ArchiveBzip2);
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
  // "BMh9" would match BMP; "BZh9" must still be bzip2, since B-Z differs at
  // byte 1 — this pins that the matcher compares all pattern bytes, not a prefix.
  EXPECT_EQ(match(bytes_of("BZh9")), Format::ArchiveBzip2);
}

TEST(Signature, IsNoexcept) { static_assert(noexcept(match_signature({}))); }

}  // namespace
