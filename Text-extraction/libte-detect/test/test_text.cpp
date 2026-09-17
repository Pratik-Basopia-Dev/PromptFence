#include "text.h"

#include "fixtures.h"

#include <gtest/gtest.h>

#include <string>
#include <vector>

namespace {

using te::detect::internal::classify_text;
using te::detect::internal::kTextScanLimit;
using te::detect::internal::TextShape;
using te::detect::test::bytes_of;
using te::detect::test::concat;
using te::detect::test::repeat;
using te::detect::test::span_of;

TextShape shape(const std::vector<std::byte>& v) { return classify_text(span_of(v)); }

TEST(ClassifyText, PlainAsciiIsUtf8) {
  EXPECT_EQ(shape(bytes_of("hello, world\n")), TextShape::Utf8);
  EXPECT_EQ(shape(bytes_of("a,b,c\r\n1,2,3\r\n")), TextShape::Utf8);
  EXPECT_EQ(shape(bytes_of("\t \n\r\f\v")), TextShape::Utf8) << "permitted whitespace controls";
}

TEST(ClassifyText, ValidMultiByteUtf8IsUtf8) {
  EXPECT_EQ(shape(bytes_of("caf\xC3\xA9")), TextShape::Utf8) << "2-byte: U+00E9";
  EXPECT_EQ(shape(bytes_of("\xE2\x82\xAC")), TextShape::Utf8) << "3-byte: U+20AC euro";
  EXPECT_EQ(shape(bytes_of("\xE0\xA0\x80")), TextShape::Utf8) << "3-byte: U+0800, first valid E0 sequence";
  EXPECT_EQ(shape(bytes_of("\xED\x9F\xBF")), TextShape::Utf8) << "3-byte: U+D7FF, just before surrogates";
  EXPECT_EQ(shape(bytes_of("\xF0\x9F\x94\x92")), TextShape::Utf8) << "4-byte: U+1F512 lock";
  EXPECT_EQ(shape(bytes_of("\xEF\xBB\xBFhello")), TextShape::Utf8) << "UTF-8 BOM";
  EXPECT_EQ(shape(bytes_of("\xF4\x8F\xBF\xBF")), TextShape::Utf8) << "U+10FFFF, the maximum";
}

// Checked before the NUL rule, because UTF-16 is full of NULs.
TEST(ClassifyText, Utf16BomIsRecognisedBeforeTheNulRule) {
  EXPECT_EQ(shape(bytes_of({0xFF, 0xFE, 'h', 0x00, 'i', 0x00})), TextShape::Utf16)
      << "UTF-16LE";
  EXPECT_EQ(shape(bytes_of({0xFE, 0xFF, 0x00, 'h', 0x00, 'i'})), TextShape::Utf16)
      << "UTF-16BE";
}

TEST(ClassifyText, EmbeddedNulWithoutABomIsBinary) {
  EXPECT_EQ(shape(bytes_of({'h', 'i', 0x00, 't', 'h', 'e', 'r', 'e'})), TextShape::Binary);
  EXPECT_EQ(shape(bytes_of({0x00})), TextShape::Binary);
  // A NUL beyond the scan window is not seen, and that is intentional: the
  // window bounds cost. Everything inside the window was valid text.
  const auto late_nul = concat({repeat(std::byte{'a'}, kTextScanLimit + 16),
                                bytes_of({0x00})});
  EXPECT_EQ(shape(late_nul), TextShape::Utf8);
}

TEST(ClassifyText, StructurallyInvalidUtf8IsBinary) {
  struct Case { std::vector<std::byte> data; const char* why; };
  const std::vector<Case> kCases = {
      {bytes_of({0xC3}), "truncated 2-byte sequence at end of a short buffer"},
      {bytes_of({0xC3, 0x28}), "continuation byte is not 10xxxxxx"},
      {bytes_of({0xE2, 0x82}), "truncated 3-byte sequence"},
      {bytes_of({0xE2, 0x28, 0xAC}), "bad first continuation"},
      {bytes_of({0xE2, 0x82, 0x28}), "bad second continuation in a 3-byte sequence"},
      {bytes_of({0x80}), "a bare continuation byte cannot start a sequence"},
      {bytes_of({0xBF}), "likewise"},
      {bytes_of({0xF8, 0x88, 0x80, 0x80, 0x80}), "5-byte form: never valid UTF-8"},
      {bytes_of({0xFE}), "0xFE is not a legal UTF-8 lead byte"},
      {bytes_of({0xFE, 0x41}), "0xFE followed by something other than 0xFF: not a BOM"},
      {bytes_of({0xFF, 'x'}), "0xFF is not a legal lead byte, and this is not a BOM"},
      {bytes_of({0xC0, 0xAF}), "overlong encoding of '/' -- a classic bypass"},
      {bytes_of({0xC1, 0x81}), "overlong encoding of 'A'"},
      {bytes_of({0xE0, 0x80, 0xAF}), "overlong 3-byte form"},
      {bytes_of({0xF0, 0x80, 0x80, 0xAF}), "overlong 4-byte form"},
      {bytes_of({0xF0, 0x90, 0x80, 0x28}), "bad third continuation in a 4-byte sequence"},
      {bytes_of({0xED, 0xA0, 0x80}), "U+D800: an unpaired surrogate half"},
      {bytes_of({0xED, 0xBF, 0xBF}), "U+DFFF: the other end of the surrogate range"},
      {bytes_of({0xF4, 0x90, 0x80, 0x80}), "U+110000: above the Unicode maximum"},
      {bytes_of({0xF5, 0x80, 0x80, 0x80}), "lead byte above F4"},
  };
  for (const auto& c : kCases) {
    SCOPED_TRACE(c.why);
    EXPECT_EQ(shape(c.data), TextShape::Binary);
  }
}

TEST(ClassifyText, TooManyControlCharactersIsBinary) {
  // 100 bytes, 20 of them SOH: 20% > the 10% threshold.
  auto v = repeat(std::byte{'a'}, 80);
  const auto ctrl = repeat(std::byte{0x01}, 20);
  v.insert(v.end(), ctrl.begin(), ctrl.end());
  EXPECT_EQ(shape(v), TextShape::Binary);

  // 100 bytes, 5 of them SOH: 5% is under the threshold and stays text. Real
  // log files do carry occasional stray control bytes.
  auto ok = repeat(std::byte{'a'}, 95);
  const auto few = repeat(std::byte{0x01}, 5);
  ok.insert(ok.end(), few.begin(), few.end());
  EXPECT_EQ(shape(ok), TextShape::Utf8);
}

TEST(ClassifyText, ATruncatedSequenceAtTheWindowEdgeIsNotAFailure) {
  // Fill exactly to the window, then start a 3-byte sequence that the window
  // cuts off. The file is fine; only our view of it is short.
  auto v = repeat(std::byte{'a'}, kTextScanLimit - 1);
  const auto lead = bytes_of({0xE2, 0x82, 0xAC});
  v.insert(v.end(), lead.begin(), lead.end());
  EXPECT_EQ(shape(v), TextShape::Utf8);
}

TEST(ClassifyText, EmptyBufferIsBinary) {
  EXPECT_EQ(classify_text({}), TextShape::Binary)
      << "no evidence of text, and this function must not invent any";
}

TEST(ClassifyText, IsNoexcept) { static_assert(noexcept(classify_text({}))); }

}  // namespace
