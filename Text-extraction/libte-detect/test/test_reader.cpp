#include "reader.h"

#include <gtest/gtest.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <span>
#include <string_view>
#include <vector>

namespace {

using te::detect::internal::Reader;

std::span<const std::byte> as_bytes(const std::vector<std::uint8_t>& v) noexcept {
  return {reinterpret_cast<const std::byte*>(v.data()), v.size()};
}

const std::vector<std::uint8_t> kBuf = {0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08};

TEST(Reader, ReadsLittleEndianRegardlessOfHostByteOrder) {
  const Reader r(as_bytes(kBuf));
  bool ok = true;
  EXPECT_EQ(r.size(), 8u);
  EXPECT_EQ(r.u8(0, ok), 0x01u);
  EXPECT_EQ(r.u16(0, ok), 0x0201u);
  EXPECT_EQ(r.u32(0, ok), 0x04030201u);
  EXPECT_EQ(r.u64(0, ok), 0x0807060504030201ull);
  EXPECT_EQ(r.u16(6, ok), 0x0807u);
  EXPECT_TRUE(ok) << "every read was in range";
}

TEST(Reader, ReadOnePastTheEndFailsAndReturnsZero) {
  const Reader r(as_bytes(kBuf));
  {
    bool ok = true;
    EXPECT_EQ(r.u8(8, ok), 0u);
    EXPECT_FALSE(ok);
  }
  {
    bool ok = true;
    EXPECT_EQ(r.u16(7, ok), 0u) << "needs 2 bytes at offset 7 of an 8-byte buffer";
    EXPECT_FALSE(ok);
  }
  {
    bool ok = true;
    EXPECT_EQ(r.u32(5, ok), 0u);
    EXPECT_FALSE(ok);
  }
  {
    bool ok = true;
    EXPECT_EQ(r.u64(1, ok), 0u);
    EXPECT_FALSE(ok);
  }
}

// The property the whole design rests on: one failure poisons the aggregate.
TEST(Reader, OkIsStickyAndNeverClearedBackToTrue) {
  const Reader r(as_bytes(kBuf));
  bool ok = true;
  EXPECT_EQ(r.u8(99, ok), 0u);
  EXPECT_FALSE(ok);
  EXPECT_EQ(r.u8(0, ok), 0x01u) << "a later in-range read still returns its value";
  EXPECT_FALSE(ok) << "but must NOT resurrect ok, or a header with one bad field passes";
  EXPECT_EQ(r.u32(0, ok), 0x04030201u);
  EXPECT_FALSE(ok);
}

TEST(Reader, EmptyBufferFailsEveryRead) {
  const Reader r({});
  EXPECT_EQ(r.size(), 0u);
  EXPECT_FALSE(r.has(0, 1));
  EXPECT_TRUE(r.has(0, 0)) << "a zero-length read at the start is vacuously in range";
  bool ok = true;
  EXPECT_EQ(r.u8(0, ok), 0u);
  EXPECT_FALSE(ok);
}

// offset + count must not wrap. This is the check that a naive
// `offset + count <= size()` gets wrong, and it is directly reachable from a
// hostile ZIP central directory declaring a huge name length.
TEST(Reader, RangeCheckIsImmuneToIntegerOverflow) {
  const Reader r(as_bytes(kBuf));
  constexpr std::size_t kMax = std::numeric_limits<std::size_t>::max();
  EXPECT_FALSE(r.has(kMax, 1));
  EXPECT_FALSE(r.has(1, kMax));
  EXPECT_FALSE(r.has(kMax, kMax));
  EXPECT_FALSE(r.has(kMax - 2, 8));
  bool ok = true;
  EXPECT_TRUE(r.bytes(kMax, 4, ok).empty());
  EXPECT_FALSE(ok);
}

TEST(Reader, HasAcceptsExactlyTheWholeBufferAndRejectsOneMore) {
  const Reader r(as_bytes(kBuf));
  EXPECT_TRUE(r.has(0, 8));
  EXPECT_FALSE(r.has(0, 9));
  EXPECT_TRUE(r.has(8, 0)) << "a zero-length read at the end is in range";
  EXPECT_FALSE(r.has(9, 0)) << "but not past it";
}

TEST(Reader, BytesAndCharsReturnAliasingViewsOfTheRightLength) {
  const std::vector<std::uint8_t> text = {'d', 'o', 'c', 'P', 'r', 'o', 'p', 's'};
  const Reader r(as_bytes(text));
  bool ok = true;
  const std::span<const std::byte> b = r.bytes(0, 3, ok);
  ASSERT_TRUE(ok);
  EXPECT_EQ(b.size(), 3u);
  EXPECT_EQ(b.data(), reinterpret_cast<const std::byte*>(text.data()));
  const std::string_view s = r.chars(3, 5, ok);
  ASSERT_TRUE(ok);
  EXPECT_EQ(s, "Props");
  EXPECT_EQ(s.data(), reinterpret_cast<const char*>(text.data()) + 3);
}

TEST(Reader, CharsOutOfRangeYieldsEmptyAndFails) {
  const Reader r(as_bytes(kBuf));
  bool ok = true;
  EXPECT_TRUE(r.chars(6, 4, ok).empty());
  EXPECT_FALSE(ok);
}

TEST(Reader, MatchesComparesAPatternWithoutFailingOnShortBuffers) {
  const Reader r(as_bytes(kBuf));
  constexpr std::array<std::uint8_t, 3> pat = {0x03, 0x04, 0x05};
  const std::span<const std::byte> p{reinterpret_cast<const std::byte*>(pat.data()), pat.size()};
  EXPECT_TRUE(r.matches(2, p));
  EXPECT_FALSE(r.matches(3, p));
  EXPECT_FALSE(r.matches(6, p)) << "runs off the end: false, not a read past the buffer";
  EXPECT_FALSE(r.matches(99, p));
  EXPECT_TRUE(r.matches(0, {})) << "an empty pattern matches anywhere in range";
}

TEST(Reader, RfindLocatesTheLastOccurrenceWithinTheSearchLimit) {
  //                      0     1     2     3     4     5     6     7
  const std::vector<std::uint8_t> v = {'P', 'K', 5, 6, 'x', 'P', 'K', 5};
  const Reader r(as_bytes(v));
  const std::array<std::uint8_t, 2> pk = {'P', 'K'};
  const std::span<const std::byte> p{reinterpret_cast<const std::byte*>(pk.data()), pk.size()};
  EXPECT_EQ(r.rfind(p, r.size()), 5u) << "last occurrence wins";
  EXPECT_EQ(r.rfind(p, 2u), Reader::kNpos) << "limit excludes both occurrences";
  EXPECT_EQ(r.rfind(p, 3u), 5u) << "limit of 3 covers offsets 5..7";
}

TEST(Reader, RfindDegenerateCases) {
  const Reader r(as_bytes(kBuf));
  const std::array<std::uint8_t, 2> nope = {0xFE, 0xFF};
  const std::span<const std::byte> p{reinterpret_cast<const std::byte*>(nope.data()), nope.size()};
  EXPECT_EQ(r.rfind(p, r.size()), Reader::kNpos) << "absent pattern";
  EXPECT_EQ(r.rfind({}, r.size()), Reader::kNpos) << "empty pattern is not findable";
  EXPECT_EQ(r.rfind(p, 0u), Reader::kNpos) << "zero limit";
  const Reader empty({});
  EXPECT_EQ(empty.rfind(p, 8u), Reader::kNpos) << "pattern longer than the buffer";
  // A search_limit larger than the buffer must clamp, not read backwards past it.
  EXPECT_EQ(r.rfind(p, std::numeric_limits<std::size_t>::max()), Reader::kNpos);
}

TEST(Reader, EverythingIsNoexceptAndConstexprConstructible) {
  const Reader r(as_bytes(kBuf));
  bool ok = true;
  static_assert(noexcept(Reader({})));
  static_assert(noexcept(r.size()));
  static_assert(noexcept(r.has(0, 0)));
  static_assert(noexcept(r.u8(0, ok)));
  static_assert(noexcept(r.u16(0, ok)));
  static_assert(noexcept(r.u32(0, ok)));
  static_assert(noexcept(r.u64(0, ok)));
  static_assert(noexcept(r.bytes(0, 0, ok)));
  static_assert(noexcept(r.chars(0, 0, ok)));
  static_assert(noexcept(r.matches(0, {})));
  static_assert(noexcept(r.rfind({}, 0)));
}

}  // namespace
