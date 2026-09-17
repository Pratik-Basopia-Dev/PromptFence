// The logic suites: the public identify() surface, Reader's bounds and
// endianness guarantees, the binary-vs-text heuristic, and the ZIP
// central-directory walk.
//
// Most cases here are hostile inputs -- wrapped lengths, forged end records,
// overlong UTF-8. When adding one, state in a comment what an attacker gains if
// the check under test is removed; that is what keeps the case from being
// deleted later as redundant.
#include "detect_internal.h"

#include "fixtures.h"

#include <te/detect.h>

#include <gtest/gtest.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace {

using te::detect::Format;
using te::detect::Verdict;
using te::detect::identify;
using te::detect::internal::ContainerInfo;
using te::detect::internal::Reader;
using te::detect::internal::TextShape;
using te::detect::internal::cfb_has_encrypted_package;
using te::detect::internal::classify_zip;
using te::detect::internal::is_text_family;
using te::detect::internal::is_zip_family;
using te::detect::internal::kCfbScanLimit;
using te::detect::internal::ZipEntry;
using te::detect::internal::ZipInfo;
using te::detect::internal::ZipStatus;
using te::detect::internal::classify_text;
using te::detect::internal::kMarkupSniffLimit;
using te::detect::internal::kMaxEntriesVisited;
using te::detect::internal::kMaxMediaTypeLen;
using te::detect::internal::read_mimetype;
using te::detect::internal::sniff_markup;
using te::detect::internal::kTextScanLimit;
using te::detect::internal::walk_central_directory;
using te::detect::test::ZipMember;
using te::detect::test::build_zip64;
using te::detect::test::build_zip;
using te::detect::test::build_zip_with_eocd_comment;
using te::detect::test::bytes_of;
using te::detect::test::concat;
using te::detect::test::corrupt_u16;
using te::detect::test::corrupt_u32;
using te::detect::test::repeat;
using te::detect::test::span_of;

// =========================================================================
// Public API
// =========================================================================

TEST(Identify, EmptyInputIsUnknown) {
  const te::detect::Verdict v = te::detect::identify({}, {});
  EXPECT_EQ(v.format, te::detect::Format::Unknown);
  EXPECT_FALSE(v.is_container);
  EXPECT_FALSE(v.is_encrypted);
  EXPECT_FALSE(v.is_signed);
}

TEST(Identify, IsNoexcept) {
  static_assert(noexcept(te::detect::identify({}, {})),
                "identify must be noexcept: S0 calls it on a hot path and has no "
                "handler for an exception thrown out of type detection");
}

// =========================================================================
// Reader: bounds and endianness
// =========================================================================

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

// =========================================================================
// Binary-vs-text heuristic
// =========================================================================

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

// The comparison is `controls * 10 > limit`, so the boundary sits between 10 and
// 11 controls in 100 bytes. Without these two cases the threshold could be
// written as >= and every test above would still pass, which would silently
// reclassify a class of real log files as binary.
TEST(ClassifyText, TheControlCharacterThresholdIsInclusiveAtExactlyTenPercent) {
  auto at_limit = repeat(std::byte{'a'}, 90);
  const auto ten = repeat(std::byte{0x01}, 10);
  at_limit.insert(at_limit.end(), ten.begin(), ten.end());
  EXPECT_EQ(shape(at_limit), TextShape::Utf8) << "exactly 10% is not 'too many'";

  auto over = repeat(std::byte{'a'}, 89);
  const auto eleven = repeat(std::byte{0x01}, 11);
  over.insert(over.end(), eleven.begin(), eleven.end());
  EXPECT_EQ(shape(over), TextShape::Binary) << "one control past the threshold decides";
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

// =========================================================================
// ZIP central directory
// =========================================================================

/// Collects every visited name. A plain struct plus a capture-free lambda,
/// because ZipEntryFn is a function pointer and cannot hold captures.
struct Collector {
  std::vector<std::string> names;
  std::vector<std::uint16_t> methods;
};

bool collect(const ZipEntry& e, void* user) noexcept {
  auto* c = static_cast<Collector*>(user);
  // Reserve nothing and let it throw-free-append; a bad_alloc here would be a
  // test-harness failure, not a library one.
  c->names.emplace_back(e.name);
  c->methods.push_back(e.method);
  return true;
}

bool stop_immediately(const ZipEntry&, void*) noexcept { return false; }

ZipInfo walk(const std::vector<std::byte>& buf, Collector* c) {
  return walk_central_directory(span_of(buf), &collect, c);
}

std::vector<ZipMember> docx_members() {
  return {{"[Content_Types].xml", "<Types/>", 0, 0, "", ""},
          {"_rels/.rels", "<Relationships/>", 0, 0, "", ""},
          {"word/document.xml", "<document/>", 0, 0, "", ""}};
}

TEST(Zip, EnumeratesEveryPartNameInOrder) {
  const auto buf = build_zip(docx_members());
  Collector c;
  const ZipInfo info = walk(buf, &c);
  EXPECT_EQ(info.status, ZipStatus::Ok);
  EXPECT_EQ(info.declared_entries, 3u);
  EXPECT_EQ(info.visited_entries, 3u);
  EXPECT_FALSE(info.entry_limit_hit);
  EXPECT_FALSE(info.any_entry_encrypted);
  ASSERT_EQ(c.names.size(), 3u);
  EXPECT_EQ(c.names[0], "[Content_Types].xml");
  EXPECT_EQ(c.names[1], "_rels/.rels");
  EXPECT_EQ(c.names[2], "word/document.xml");
}

TEST(Zip, EmptyArchiveIsValidAndHasNoEntries) {
  const auto buf = build_zip({});
  Collector c;
  const ZipInfo info = walk(buf, &c);
  EXPECT_EQ(info.status, ZipStatus::Ok) << "an empty zip is well-formed, not malformed";
  EXPECT_EQ(info.declared_entries, 0u);
  EXPECT_EQ(info.visited_entries, 0u);
  EXPECT_TRUE(c.names.empty());
}

TEST(Zip, ReportsPerEntryMethodAndEncryptionFlag) {
  std::vector<ZipMember> members = {{"mimetype", "application/epub+zip", 0, 0, "", ""},
                                    {"secret.xml", "xxxx", 8, 0x0001, "", ""}};
  const auto buf = build_zip(members);
  Collector c;
  const ZipInfo info = walk(buf, &c);
  EXPECT_EQ(info.status, ZipStatus::Ok);
  ASSERT_EQ(c.methods.size(), 2u);
  EXPECT_EQ(c.methods[0], 0u) << "STORED";
  EXPECT_EQ(c.methods[1], 8u) << "DEFLATE";
  EXPECT_TRUE(info.any_entry_encrypted)
      << "general-purpose bit 0 on any entry means the archive carries encrypted data";
}

TEST(Zip, CallbackReturningFalseStopsTheWalkWithoutError) {
  const auto buf = build_zip(docx_members());
  const ZipInfo info = walk_central_directory(span_of(buf), &stop_immediately, nullptr);
  EXPECT_EQ(info.status, ZipStatus::Ok) << "early exit is the caller's choice, not an error";
  EXPECT_EQ(info.visited_entries, 1u) << "the entry that said stop was still visited";
  EXPECT_EQ(info.declared_entries, 3u);
}

TEST(Zip, ANullCallbackStillWalksAndCounts) {
  const auto buf = build_zip(docx_members());
  const ZipInfo info = walk_central_directory(span_of(buf), nullptr, nullptr);
  EXPECT_EQ(info.status, ZipStatus::Ok);
  EXPECT_EQ(info.visited_entries, 3u)
      << "a caller that only wants counts must not have to invent a callback";
}

TEST(Zip, ArchiveCommentDoesNotHideTheEndRecord) {
  const auto buf = build_zip_with_eocd_comment(docx_members(), std::string(300, 'z'));
  Collector c;
  const ZipInfo info = walk(buf, &c);
  EXPECT_EQ(info.status, ZipStatus::Ok);
  EXPECT_EQ(c.names.size(), 3u);
}

// A file whose *data* contains the four bytes PK\x05\x06. The walker must
// reject that candidate on its comment-length field and keep scanning back to
// the real record, otherwise a hostile file redirects the walk at will.
TEST(Zip, FakeEndRecordInsideEntryDataIsRejected) {
  std::vector<ZipMember> members = docx_members();
  members[2].content = std::string("PK\x05\x06", 4) + std::string(40, 'A');
  const auto buf = build_zip(members);
  Collector c;
  const ZipInfo info = walk(buf, &c);
  EXPECT_EQ(info.status, ZipStatus::Ok);
  ASSERT_EQ(c.names.size(), 3u);
  EXPECT_EQ(c.names[2], "word/document.xml");
}

// The case that actually drives the rejection loop. In the test above the real
// end record sits AFTER the fake one, so the backward scan reaches the genuine
// record first and never has to reject anything. A fake signature inside the
// archive *comment* is after the real record, so it is found first and must be
// rejected on its comment-length field before the walk can succeed.
TEST(Zip, FakeEndRecordInsideTheArchiveCommentIsRejected) {
  std::string comment(std::string("PK\x05\x06", 4));
  comment.append(18, '\xFF');  // comment_len field reads 0xFFFF: implausible
  const auto buf = build_zip_with_eocd_comment(docx_members(), comment);
  Collector c;
  const ZipInfo info = walk(buf, &c);
  EXPECT_EQ(info.status, ZipStatus::Ok);
  EXPECT_EQ(c.names.size(), 3u);
}

// The candidate scan is bounded. Enough fakes to exhaust kMaxEocdCandidates
// means the real record is never reached, and the answer is NoEndRecord rather
// than an unbounded backwards scan over 64 KiB of adversarial bytes.
TEST(Zip, ExhaustingTheEndRecordCandidateBudgetYieldsNoEndRecord) {
  std::string comment;
  for (int i = 0; i < 12; ++i) {
    comment.append("PK\x05\x06", 4);
    comment.append(18, '\xFF');
  }
  const auto buf = build_zip_with_eocd_comment(docx_members(), comment);
  EXPECT_EQ(walk_central_directory(span_of(buf), nullptr, nullptr).status,
            ZipStatus::NoEndRecord)
      << "bounded by policy: 12 fakes exceed kMaxEocdCandidates";
}

TEST(Zip, DegenerateAndNonZipInputYieldNoEndRecord) {
  EXPECT_EQ(walk_central_directory({}, nullptr, nullptr).status, ZipStatus::NoEndRecord);
  const auto text = te::detect::test::bytes_of("this is not a zip file at all");
  EXPECT_EQ(walk_central_directory(span_of(text), nullptr, nullptr).status,
            ZipStatus::NoEndRecord);
  // A buffer shorter than an EOCD record cannot contain one.
  const auto tiny = te::detect::test::bytes_of({'P', 'K', 0x05, 0x06});
  EXPECT_EQ(walk_central_directory(span_of(tiny), nullptr, nullptr).status,
            ZipStatus::NoEndRecord);
}

// A prefix of a zip has no end record. This is the documented degradation from
// architecture doc §10.2 when the caller does not pass the whole buffer.
TEST(Zip, TruncatedBufferReportsNoEndRecordRatherThanGuessing) {
  const auto buf = build_zip(docx_members());
  const std::vector<std::byte> prefix(buf.begin(), buf.begin() + 32);
  EXPECT_EQ(walk_central_directory(span_of(prefix), nullptr, nullptr).status,
            ZipStatus::NoEndRecord);
}

TEST(Zip, CentralDirectoryOffsetPastEndOfBufferIsTruncated) {
  auto buf = build_zip(docx_members());
  const std::size_t eocd = buf.size() - 22;
  corrupt_u32(buf, eocd + 16, 0x7FFFFFF0U);  // cd offset far past the end
  Collector c;
  const ZipInfo info = walk(buf, &c);
  EXPECT_EQ(info.status, ZipStatus::Truncated);
  EXPECT_TRUE(c.names.empty()) << "no entry may be reported from out-of-bounds bytes";
}

TEST(Zip, CentralDirectorySizeRunningPastTheBufferIsTruncated) {
  auto buf = build_zip(docx_members());
  const std::size_t eocd = buf.size() - 22;
  corrupt_u32(buf, eocd + 12, 0x00FFFFFFU);  // cd size far larger than reality
  EXPECT_EQ(walk_central_directory(span_of(buf), nullptr, nullptr).status,
            ZipStatus::Truncated);
}

TEST(Zip, WrongCentralHeaderSignatureIsMalformed) {
  auto buf = build_zip(docx_members());
  const std::size_t eocd = buf.size() - 22;
  // Read the real cd offset back out, then break the signature it points at.
  const auto cd_offset =
      static_cast<std::size_t>(static_cast<unsigned char>(buf[eocd + 16])) |
      (static_cast<std::size_t>(static_cast<unsigned char>(buf[eocd + 17])) << 8) |
      (static_cast<std::size_t>(static_cast<unsigned char>(buf[eocd + 18])) << 16) |
      (static_cast<std::size_t>(static_cast<unsigned char>(buf[eocd + 19])) << 24);
  corrupt_u32(buf, cd_offset, 0xDEADBEEFU);
  Collector c;
  const ZipInfo info = walk(buf, &c);
  EXPECT_EQ(info.status, ZipStatus::Malformed);
  EXPECT_TRUE(c.names.empty());
}

// The overflow case Task 4's Reader exists for: a name length of 0xFFFF pushes
// the name span past the buffer. The check must not wrap.
TEST(Zip, AbsurdFileNameLengthIsTruncatedNotAWrappedRead) {
  auto buf = build_zip(docx_members());
  const std::size_t eocd = buf.size() - 22;
  const auto cd_offset =
      static_cast<std::size_t>(static_cast<unsigned char>(buf[eocd + 16])) |
      (static_cast<std::size_t>(static_cast<unsigned char>(buf[eocd + 17])) << 8) |
      (static_cast<std::size_t>(static_cast<unsigned char>(buf[eocd + 18])) << 16) |
      (static_cast<std::size_t>(static_cast<unsigned char>(buf[eocd + 19])) << 24);
  corrupt_u16(buf, cd_offset + 28, 0xFFFFU);  // file name length
  Collector c;
  const ZipInfo info = walk(buf, &c);
  EXPECT_EQ(info.status, ZipStatus::Truncated);
  EXPECT_TRUE(c.names.empty()) << "the oversized name must never be handed to the callback";
}

TEST(Zip, DeclaredEntryCountLargerThanTheDirectoryIsTruncated) {
  auto buf = build_zip(docx_members());
  const std::size_t eocd = buf.size() - 22;
  corrupt_u16(buf, eocd + 10, 9);  // claim 9 entries; only 3 are present
  Collector c;
  const ZipInfo info = walk(buf, &c);
  EXPECT_EQ(info.status, ZipStatus::Truncated)
      << "declared and visited counts disagreeing is the truncation signal";
  EXPECT_EQ(info.declared_entries, 9u);
  EXPECT_EQ(info.visited_entries, 3u) << "both numbers are reported so the caller can compare";
}

// Saturated fields mean Zip64. Our builder never writes a Zip64 record, so a
// saturated 32-bit EOCD with no locator must be Malformed -- never a silent
// walk to offset 0xFFFFFFFF.
TEST(Zip, SaturatedFieldsWithoutAZip64LocatorAreMalformed) {
  auto buf = build_zip(docx_members());
  const std::size_t eocd = buf.size() - 22;
  corrupt_u32(buf, eocd + 16, 0xFFFFFFFFU);  // cd offset saturated
  EXPECT_EQ(walk_central_directory(span_of(buf), nullptr, nullptr).status,
            ZipStatus::Malformed);

  auto buf2 = build_zip(docx_members());
  corrupt_u16(buf2, buf2.size() - 22 + 10, 0xFFFFU);  // total entries saturated
  EXPECT_EQ(walk_central_directory(span_of(buf2), nullptr, nullptr).status,
            ZipStatus::Malformed);
}

TEST(Zip, EntryLimitBoundsTheWalkWithoutReportingCorruption) {
  std::vector<ZipMember> members;
  members.reserve(kMaxEntriesVisited + 8);
  for (std::uint64_t i = 0; i < kMaxEntriesVisited + 8; ++i) {
    members.push_back({"f" + std::to_string(i), "x", 0, 0, "", ""});
  }
  const auto buf = build_zip(members);
  Collector c;
  const ZipInfo info = walk(buf, &c);
  EXPECT_EQ(info.status, ZipStatus::Ok) << "capped by policy, not by corruption";
  EXPECT_TRUE(info.entry_limit_hit);
  EXPECT_EQ(info.visited_entries, kMaxEntriesVisited);
  EXPECT_EQ(info.declared_entries, kMaxEntriesVisited + 8);
  EXPECT_EQ(c.names.size(), kMaxEntriesVisited);
}

TEST(Zip, ZeroLengthEntryNameIsVisitedWithAnEmptyView) {
  const auto buf = build_zip({{"", "content", 0, 0, "", ""}});
  Collector c;
  const ZipInfo info = walk(buf, &c);
  EXPECT_EQ(info.status, ZipStatus::Ok);
  ASSERT_EQ(c.names.size(), 1u);
  EXPECT_TRUE(c.names[0].empty()) << "an empty name is odd but not malformed";
}

TEST(Zip, EntryNameViewPointsIntoTheCallerBuffer) {
  const auto buf = build_zip({{"word/document.xml", "x", 0, 0, "", ""}});
  struct Probe { const std::byte* lo; const std::byte* hi; bool inside; };
  Probe p{buf.data(), buf.data() + buf.size(), false};
  walk_central_directory(
      span_of(buf),
      +[](const ZipEntry& e, void* user) noexcept {
        auto* pr = static_cast<Probe*>(user);
        const auto* n = reinterpret_cast<const std::byte*>(e.name.data());
        pr->inside = n >= pr->lo && n < pr->hi;
        return true;
      },
      &p);
  EXPECT_TRUE(p.inside) << "documented contract: names alias buf and must not outlive it";
}

TEST(Zip, IsNoexcept) {
  static_assert(noexcept(walk_central_directory({}, nullptr, nullptr)));
}

// eocd_is_plausible rejects a candidate when the u16 read fails.
// A buffer ending with PK\x05\x06 puts the candidate at size - 4, so reading
// at + 20 (the comment_len field) is out of bounds.
TEST(Zip, EndRecordCandidateAtBufferEndWithInsufficientBytesIsRejected) {
  using namespace te::detect::test;
  const auto buf = concat({
      repeat(std::byte{0}, 18),           // 18 bytes of padding
      bytes_of({'P', 'K', 0x05, 0x06})    // 4-byte signature at the end
  });
  EXPECT_EQ(walk_central_directory(span_of(buf), nullptr, nullptr).status,
            ZipStatus::NoEndRecord)
      << "candidate at size - 4 cannot be validated; comment_len read is out of bounds";
  // NoEndRecord is ZipInfo's default, so the assertion above also passes for a
  // walker that does nothing at all. The positive control makes the pair a real
  // oracle: the same signature with the record's remaining 18 bytes present is Ok.
  const auto complete = concat({bytes_of({'P', 'K', 0x05, 0x06}), repeat(std::byte{0}, 18)});
  EXPECT_EQ(walk_central_directory(span_of(complete), nullptr, nullptr).status, ZipStatus::Ok);
}

// the second-iteration guard fires when search_end shrinks below 22.
// A buffer with an implausible candidate near the start causes the first attempt
// to fail and search_end to be reduced, triggering the guard on the second loop.
TEST(Zip, SecondIterationWithSearchEndBelowFixedLengthYieldsNoEndRecord) {
  using namespace te::detect::test;
  // Place a fake EOCD at offset 4. The comment_len field (at offset 24) must
  // make eocd_is_plausible fail: 4 + 22 + comment_len != buf.size().
  // With buf.size() = 26, set comment_len to 1 so the check becomes 27 != 26.
  auto buf = concat({
      repeat(std::byte{0}, 4),
      bytes_of({'P', 'K', 0x05, 0x06}),
      repeat(std::byte{0}, 16),
      bytes_of({0x01, 0x00})  // comment_len = 1 at offset 24 (little-endian u16)
  });
  EXPECT_EQ(walk_central_directory(span_of(buf), nullptr, nullptr).status,
            ZipStatus::NoEndRecord)
      << "search_end shrinks below 22 on second iteration after rejecting the candidate";
  // Positive control, for the same reason as the test above: with comment_len 0 the
  // very same bytes are a plausible end record and the walk succeeds, so this pair
  // distinguishes "rejected the candidate" from "never looked".
  corrupt_u16(buf, 24, 0);
  const ZipInfo accepted = walk_central_directory(span_of(buf), nullptr, nullptr);
  EXPECT_EQ(accepted.status, ZipStatus::Ok);
  EXPECT_EQ(accepted.visited_entries, 0u) << "an empty archive: the record is at offset 4";
}

// read_zip64 rejects when the EOCD sits at an offset below kZip64LocatorLen (20).
// A 22-byte buffer with a saturated EOCD at offset 0 triggers this.
TEST(Zip, SaturatedEocdAtOffsetBelowLocatorLengthIsMalformed) {
  using namespace te::detect::test;
  // Build a minimal EOCD at offset 0 with cd_offset saturated.
  auto buf = bytes_of({'P', 'K', 0x05, 0x06});
  buf.insert(buf.end(), 18, std::byte{0});  // 18 more bytes to reach 22
  // Set cd_offset (at offset 16 in the EOCD) to 0xFFFFFFFF.
  corrupt_u32(buf, 16, 0xFFFFFFFFU);
  EXPECT_EQ(walk_central_directory(span_of(buf), nullptr, nullptr).status,
            ZipStatus::Malformed)
      << "EOCD at offset 0 means no Zip64 locator can precede it";
}

// read_zip64 rejects when the Zip64 locator declares an EOCD offset
// beyond the buffer size.
TEST(Zip, Zip64LocatorWithHugeEocdOffsetIsMalformed) {
  using namespace te::detect::test;
  auto buf = build_zip64(docx_members());
  const std::size_t eocd = buf.size() - 22;
  const std::size_t loc = eocd - 20;
  // Overwrite the 8-byte Zip64 EOCD offset (at loc + 8) with a huge value.
  // Use static_cast to convert int literals to the expected std::byte.
  for (std::size_t i = 0; i < 8; ++i) {
    buf[loc + 8 + i] = std::byte{0xFF};
  }
  EXPECT_EQ(walk_central_directory(span_of(buf), nullptr, nullptr).status,
            ZipStatus::Malformed)
      << "locator points to a Zip64 EOCD offset beyond the buffer";
}

// read_zip64 rejects when the locator points to a location with fewer
// than 56 bytes available.
TEST(Zip, Zip64LocatorPointingToInsufficientBytesIsMalformed) {
  using namespace te::detect::test;
  auto buf = build_zip64(docx_members());
  const std::size_t eocd = buf.size() - 22;
  const std::size_t loc = eocd - 20;
  // Set the Zip64 EOCD offset to buf.size() - 40, leaving only 40 bytes (< 56).
  const auto target = static_cast<std::uint64_t>(buf.size() - 40);
  for (std::size_t i = 0; i < 8; ++i) {
    buf[loc + 8 + i] = static_cast<std::byte>((target >> (i * 8)) & 0xFFU);
  }
  EXPECT_EQ(walk_central_directory(span_of(buf), nullptr, nullptr).status,
            ZipStatus::Malformed)
      << "pointed location has fewer than 56 bytes for Zip64 EOCD";
}

// read_zip64 rejects when the locator points to bytes that are not
// the Zip64 EOCD signature.
TEST(Zip, Zip64LocatorPointingToWrongSignatureIsMalformed) {
  using namespace te::detect::test;
  auto buf = build_zip64(docx_members());
  const std::size_t eocd = buf.size() - 22;
  const std::size_t loc = eocd - 20;
  // Read the Zip64 EOCD offset from the locator.
  std::uint64_t z64_offset = 0;
  for (std::size_t i = 0; i < 8; ++i) {
    z64_offset |= static_cast<std::uint64_t>(static_cast<unsigned char>(buf[loc + 8 + i])) << (i * 8);
  }
  // Corrupt the first byte of the Zip64 EOCD signature at z64_offset.
  buf[static_cast<std::size_t>(z64_offset)] = std::byte{0xFF};
  EXPECT_EQ(walk_central_directory(span_of(buf), nullptr, nullptr).status,
            ZipStatus::Malformed)
      << "locator points to bytes that do not match the Zip64 EOCD signature";
}

// the second operand of the saturation test — cd_size == 0xFFFFFFFF.
// An EOCD with ordinary entry count and CD offset but saturated CD size.
TEST(Zip, SaturatedCdSizeAloneTriggersZip64Resolution) {
  auto buf = build_zip(docx_members());
  const std::size_t eocd = buf.size() - 22;
  // Set only cd_size to 0xFFFFFFFF; leave entries and cd_offset unsaturated.
  corrupt_u32(buf, eocd + 12, 0xFFFFFFFFU);
  EXPECT_EQ(walk_central_directory(span_of(buf), nullptr, nullptr).status,
            ZipStatus::Malformed)
      << "saturated cd_size alone triggers Zip64 resolution; no locator means Malformed";
}

// the third operand of the saturation test — cd_offset == 0xFFFFFFFF.
// An EOCD with ordinary entry count and CD size but saturated CD offset.
TEST(Zip, SaturatedCdOffsetAloneTriggersZip64Resolution) {
  auto buf = build_zip(docx_members());
  const std::size_t eocd = buf.size() - 22;
  // Set only cd_offset to 0xFFFFFFFF; leave entries and cd_size unsaturated.
  corrupt_u32(buf, eocd + 16, 0xFFFFFFFFU);
  EXPECT_EQ(walk_central_directory(span_of(buf), nullptr, nullptr).status,
            ZipStatus::Malformed)
      << "saturated cd_offset alone triggers Zip64 resolution; no locator means Malformed";
}

// cd_offset and cd_size are both <= buf.size() individually, but their sum
// exceeds it. Tests the has(cd_offset, cd_size) check in walk_central_directory.
// Named for what it checks: the sum exceeds the buffer, and no integer wrap
// occurs. The genuine wrap cases are Reader.RangeCheckIsImmuneToIntegerOverflow
// and Zip.AbsurdFileNameLengthIsTruncatedNotAWrappedRead.
TEST(Zip, CentralDirectoryReachingPastTheBufferIsTruncated) {
  auto buf = build_zip(docx_members());
  const std::size_t eocd = buf.size() - 22;
  // Set cd_offset to near the end, cd_size to a value that makes their sum
  // exceed buf.size() even though both are individually <= buf.size().
  const auto buf_sz = static_cast<std::uint32_t>(buf.size());
  corrupt_u32(buf, eocd + 16, buf_sz - 10);   // cd_offset
  corrupt_u32(buf, eocd + 12, 20);            // cd_size: (buf_sz-10) + 20 > buf_sz
  EXPECT_EQ(walk_central_directory(span_of(buf), nullptr, nullptr).status,
            ZipStatus::Truncated);
}

// An entry declares large extra_len and comment_len that push the variable-
// length record past the directory end. Tests the extra+comment advance check. The entry name is
// visited before we discover the overflow when trying to advance past it.
TEST(Zip, EntryWithOversizedExtraAndCommentFieldsIsTruncated) {
  auto buf = build_zip({{"file.txt", "x", 0, 0, "", ""}});
  const std::size_t eocd = buf.size() - 22;
  const auto cd_offset =
      static_cast<std::size_t>(static_cast<unsigned char>(buf[eocd + 16])) |
      (static_cast<std::size_t>(static_cast<unsigned char>(buf[eocd + 17])) << 8) |
      (static_cast<std::size_t>(static_cast<unsigned char>(buf[eocd + 18])) << 16) |
      (static_cast<std::size_t>(static_cast<unsigned char>(buf[eocd + 19])) << 24);
  corrupt_u16(buf, cd_offset + 30, 0x7FFFU);  // extra_len: implausibly large
  Collector c;
  const ZipInfo info = walk(buf, &c);
  EXPECT_EQ(info.status, ZipStatus::Truncated);
  EXPECT_EQ(c.names.size(), 1u) << "name was visited before we tried to advance";
}

// A valid Zip64 archive with saturated 32-bit EOCD fields and a consistent
// Zip64 locator + EOCD. Tests the success path through read_zip64 (lines 74-87).
TEST(Zip, Zip64ArchiveWithSaturatedFieldsIsWalkedCorrectly) {
  const auto buf = build_zip64(docx_members());
  Collector c;
  const ZipInfo info = walk(buf, &c);
  EXPECT_EQ(info.status, ZipStatus::Ok);
  EXPECT_EQ(info.declared_entries, 3u);
  EXPECT_EQ(info.visited_entries, 3u);
  ASSERT_EQ(c.names.size(), 3u);
  EXPECT_EQ(c.names[0], "[Content_Types].xml");
  EXPECT_EQ(c.names[1], "_rels/.rels");
  EXPECT_EQ(c.names[2], "word/document.xml");
}

// =========================================================================
// Container discrimination: which document a zip actually is
// =========================================================================

ContainerInfo classify(const std::vector<ZipMember>& members) {
  const auto buf = build_zip(members);
  return classify_zip(span_of(buf));
}

/// The mimetype entry as OCF requires it: first, STORED, no extra field.
ZipMember mimetype(const std::string& media_type) {
  return {"mimetype", media_type, 0, 0, "", ""};
}

TEST(ClassifyZip, IdentifiesOoxmlByMainPartName) {
  EXPECT_EQ(classify({{"[Content_Types].xml", "<Types/>"},
                      {"_rels/.rels", "<r/>"},
                      {"word/document.xml", "<d/>"}})
                .format,
            Format::OoxmlWord);
  EXPECT_EQ(classify({{"[Content_Types].xml", "<Types/>"}, {"xl/workbook.xml", "<w/>"}}).format,
            Format::OoxmlExcel);
  EXPECT_EQ(classify({{"[Content_Types].xml", "<Types/>"}, {"ppt/presentation.xml", "<p/>"}})
                .format,
            Format::OoxmlPowerPoint);
  EXPECT_EQ(classify({{"[Content_Types].xml", "<Types/>"}, {"xl/workbook.bin", "\x01\x02"}})
                .format,
            Format::OoxmlBinary)
      << ".xlsb: the binary part, which a rewriter must refuse to touch";
}

// A folder called "word" is not a Word document. Prefix matching would misfire.
TEST(ClassifyZip, DirectoryPrefixAloneIsNotEnough) {
  const ContainerInfo info = classify({{"word/notes.txt", "hello"}, {"word/other.txt", "hi"}});
  EXPECT_EQ(info.format, Format::ArchiveZip)
      << "no main part name: this is a plain archive";
}

TEST(ClassifyZip, IdentifiesOdfAndEpubFromTheMimetypeEntry) {
  struct Case { const char* media_type; Format expected; };
  const Case kCases[] = {
      {"application/epub+zip", Format::Epub},
      {"application/vnd.oasis.opendocument.text", Format::OdfText},
      {"application/vnd.oasis.opendocument.spreadsheet", Format::OdfSpreadsheet},
      {"application/vnd.oasis.opendocument.presentation", Format::OdfPresentation},
      {"application/vnd.oasis.opendocument.graphics", Format::OdfGraphics},
  };
  for (const Case& c : kCases) {
    SCOPED_TRACE(c.media_type);
    const ContainerInfo info = classify(
        {mimetype(c.media_type), {"content.xml", "<c/>"}, {"META-INF/manifest.xml", "<m/>"}});
    EXPECT_EQ(info.format, c.expected);
  }
}

// OCF requires mimetype to be first and STORED. When it is neither, the content
// read is refused and the answer degrades rather than being invented.
TEST(ClassifyZip, MimetypeMustBeTheFirstEntryAndStored) {
  const ContainerInfo not_first =
      classify({{"content.xml", "<c/>"}, mimetype("application/epub+zip")});
  EXPECT_EQ(not_first.format, Format::ArchiveZip) << "mimetype is not the first entry";

  const ContainerInfo deflated =
      classify({{"mimetype", "application/epub+zip", 8, 0}, {"content.xml", "<c/>"}});
  EXPECT_EQ(deflated.format, Format::ArchiveZip)
      << "DEFLATE-d mimetype: this library never inflates, so it must not guess";
}

TEST(ClassifyZip, UnknownMimetypeValueDegradesToArchiveZip) {
  const ContainerInfo info =
      classify({mimetype("application/x-something-new"), {"content.xml", "<c/>"}});
  EXPECT_EQ(info.format, Format::ArchiveZip)
      << "an unrecognised media type is reported as a plain archive, never as a near miss";
}

// The ambiguity that must not be resolved by guessing: ODF-shaped, but no
// readable mimetype, so the flavour is unknowable from the parts alone.
TEST(ClassifyZip, OdfShapedWithoutAReadableMimetypeIsArchiveZip) {
  const ContainerInfo info =
      classify({{"content.xml", "<c/>"}, {"META-INF/manifest.xml", "<m/>"}, {"styles.xml", ""}});
  EXPECT_EQ(info.format, Format::ArchiveZip)
      << "text, spreadsheet, presentation and drawing are indistinguishable here; "
         "identify() falls back to the filename hint instead of inventing one";
}

TEST(ClassifyZip, PlainArchiveStaysAPlainArchive) {
  EXPECT_EQ(classify({{"a.txt", "x"}, {"b/c.png", "y"}}).format, Format::ArchiveZip);
  EXPECT_EQ(classify({}).format, Format::ArchiveZip) << "an empty zip is still a zip";
}

TEST(ClassifyZip, DetectsOpcSignaturePart) {
  const ContainerInfo info = classify({{"[Content_Types].xml", "<Types/>"},
                                       {"word/document.xml", "<d/>"},
                                       {"_xmlsignatures/sig1.xml", "<s/>"}});
  EXPECT_EQ(info.format, Format::OoxmlWord);
  EXPECT_TRUE(info.is_signed)
      << "OPC signatures are detached from the content, so any rewrite invalidates them "
         "and S0 must know before the grant";
}

TEST(ClassifyZip, DetectsOdfSignaturePart) {
  const ContainerInfo info = classify({mimetype("application/vnd.oasis.opendocument.text"),
                                       {"content.xml", "<c/>"},
                                       {"META-INF/documentsignatures.xml", "<s/>"}});
  EXPECT_EQ(info.format, Format::OdfText);
  EXPECT_TRUE(info.is_signed);
}

TEST(ClassifyZip, UnsignedDocumentIsNotReportedAsSigned) {
  const ContainerInfo info =
      classify({{"[Content_Types].xml", "<Types/>"}, {"word/document.xml", "<d/>"}});
  EXPECT_FALSE(info.is_signed);
  EXPECT_FALSE(info.is_encrypted);
}

TEST(ClassifyZip, DetectsZipEntryEncryptionFlag) {
  const ContainerInfo info = classify({{"[Content_Types].xml", "<Types/>", 0, 0},
                                       {"word/document.xml", "<d/>", 8, 0x0001}});
  EXPECT_TRUE(info.is_encrypted);
  EXPECT_EQ(info.format, Format::OoxmlWord)
      << "still identifiable: the part names are in the clear even when the data is not";
}

TEST(ClassifyZip, AFailedWalkIsReportedNotHidden) {
  const auto text = bytes_of("not a zip");
  const ContainerInfo info = classify_zip(span_of(text));
  EXPECT_TRUE(info.walk_failed);
  EXPECT_EQ(info.format, Format::ArchiveZip)
      << "the magic bytes said zip; the structure did not parse. Both facts are reported.";
  EXPECT_FALSE(info.is_signed) << "flags must not be asserted from a walk that failed";
  EXPECT_FALSE(info.is_encrypted);
}

TEST(ClassifyZip, EmptyBufferIsAFailedWalk) {
  const ContainerInfo info = classify_zip({});
  EXPECT_TRUE(info.walk_failed);
  EXPECT_EQ(info.format, Format::ArchiveZip);
}

// --- the mimetype content read, and each way it can refuse ----------------
//
// The central directory said "first entry, STORED, named mimetype". The local
// file header at offset 0 is a *separate* copy of that record, and a hostile
// archive can make the two disagree. Each case below reaches one refusal in the
// content read; without them the read would be trusting a fact it never checked.

TEST(ClassifyZip, LocalHeaderSignatureMismatchRefusesTheContentRead) {
  auto buf = build_zip({mimetype("application/epub+zip"), {"content.xml", "<c/>"}});
  corrupt_u32(buf, 0, 0xDEADBEEFU);  // offset 0 is no longer a local file header
  EXPECT_EQ(classify_zip(span_of(buf)).format, Format::ArchiveZip)
      << "OCF puts the mimetype local header at offset 0; when it is not there, the "
         "bytes that follow are not the declared media type and must not be read as it";
}

TEST(ClassifyZip, LocalHeaderNameDisagreeingWithTheCentralDirectoryIsRefused) {
  auto buf = build_zip({mimetype("application/epub+zip"), {"content.xml", "<c/>"}});
  buf[30 + 7] = std::byte{'X'};  // "mimetype" -> "mimetypX" in the LOCAL header
  EXPECT_EQ(classify_zip(span_of(buf)).format, Format::ArchiveZip)
      << "the two copies of the name disagree, so the offset of the content is unproven";
}

// The next two assert on read_mimetype directly, and on data() rather than on
// the format. Through classify_zip both a refusal and a successful read of an
// unknown media type give ArchiveZip, so a format assertion here passes with the
// length bound deleted -- it was testing nothing. A refusal returns a view with a
// null data pointer; a successful read returns one that points into the buffer,
// even when the value is empty. That distinction is what the bound moves.

TEST(ClassifyZip, EmptyMimetypeEntryIsRefused) {
  const auto buf = build_zip({mimetype(""), {"content.xml", "<c/>"}});
  const std::string_view value = read_mimetype(span_of(buf), 0);
  EXPECT_EQ(value.data(), nullptr) << "a zero-length media type declares nothing, and "
                                      "refusing it is not the same as reading it as empty";
  EXPECT_EQ(classify_zip(span_of(buf)).format, Format::ArchiveZip);
}

TEST(ClassifyZip, AbsurdlyLongMimetypeEntryIsRefused) {
  const auto buf =
      build_zip({mimetype(std::string(kMaxMediaTypeLen + 1, 'a')), {"content.xml", "<c/>"}});
  const std::string_view value = read_mimetype(span_of(buf), 0);
  EXPECT_EQ(value.data(), nullptr)
      << "no media type we know is that long; the read is bounded rather than trusting "
         "an attacker-supplied 32-bit length. Delete the bound and this view becomes a "
         "non-null 97-byte one.";
  EXPECT_EQ(classify_zip(span_of(buf)).format, Format::ArchiveZip);
}

TEST(ClassifyZip, AMediaTypeExactlyAtTheBoundIsStillRead) {
  const std::string longest(kMaxMediaTypeLen, 'a');
  const auto buf = build_zip({mimetype(longest), {"content.xml", "<c/>"}});
  const std::string_view value = read_mimetype(span_of(buf), 0);
  EXPECT_EQ(value, longest) << "the bound is an upper limit, not an off-by-one exclusion";
}

// I3: the central directory's own +42 field, and the local header's own method.

TEST(ClassifyZip, MimetypeEntryWhoseLocalHeaderIsNotAtOffsetZeroIsRefused) {
  const auto buf = build_zip({mimetype("application/epub+zip"), {"content.xml", "<c/>"}});
  EXPECT_EQ(read_mimetype(span_of(buf), 1).data(), nullptr)
      << "OCF fixes the mimetype local header at offset 0. When the central directory "
         "says otherwise, the record at offset 0 belongs to a different entry and "
         "following it would let a docx prepend a decoy mimetype and steal the answer.";
}

TEST(ClassifyZip, ASpoofedFirstEntryDoesNotStealTheAnswerFromARealDocx) {
  // A real OOXML package whose first member is a decoy "mimetype" entry claiming
  // to be an EPUB. The central directory records the decoy's own local-header
  // offset, so nothing points at offset 0 for the entry the walker picks.
  const auto buf = build_zip({{"decoy.bin", "application/epub+zip"},
                              {"mimetype", "application/epub+zip"},
                              {"[Content_Types].xml", "<Types/>"},
                              {"word/document.xml", "<d/>"}});
  EXPECT_EQ(classify_zip(span_of(buf)).format, Format::OoxmlWord)
      << "the part names are the evidence; a mimetype entry that is not where OCF puts "
         "it is not read";
}

TEST(ClassifyZip, ADeflatedLocalHeaderForTheMimetypeEntryIsRefused) {
  auto buf = build_zip({mimetype("application/epub+zip"), {"content.xml", "<c/>"}});
  corrupt_u16(buf, 8, 8);  // the LOCAL header's method: 8 = DEFLATE
  EXPECT_EQ(read_mimetype(span_of(buf), 0).data(), nullptr)
      << "'STORED, therefore these bytes are the media type in the clear' is the entire "
         "justification for reading them, and it has to rest on the record the bytes "
         "actually follow, not on the central directory's copy";
}

TEST(ClassifyZip, MimetypeContentPushedOutOfBoundsByExtraLengthIsRefused) {
  auto buf = build_zip({mimetype("application/epub+zip"), {"content.xml", "<c/>"}});
  corrupt_u16(buf, 28, 0xFFFFU);  // local header extra field length
  EXPECT_EQ(classify_zip(span_of(buf)).format, Format::ArchiveZip)
      << "30 + name_len + 65535 is past the end; the bounds check must refuse rather "
         "than wrap and read someone else's memory";
}

// --- CFB / encrypted OOXML ------------------------------------------------

/// A CFB header plus directory entries, the last of which is named `name`.
/// Mirrors [MS-CFB] 2.6.1: the 512-byte header, then 128-byte entries carrying
/// the UTF-16LE name at +0, its byte length including the terminator at +64, and
/// the object type at +66 (2 = stream).
std::vector<std::byte> cfb_dir_entry(const std::string& name, std::size_t entry_index = 0,
                                     std::uint8_t object_type = 2) {
  auto buf = concat({bytes_of({0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1}),
                     repeat(std::byte{0}, 512 - 8)});
  const std::size_t at = 512 + entry_index * 128;
  buf.resize(at + 128, std::byte{0});
  std::size_t w = at;
  for (const char c : name) {
    buf[w++] = static_cast<std::byte>(static_cast<unsigned char>(c));
    buf[w++] = std::byte{0};
  }
  const int len = static_cast<int>(name.size()) * 2 + 2;
  buf[at + 64] = static_cast<std::byte>(len & 0xFF);
  buf[at + 65] = static_cast<std::byte>((len >> 8) & 0xFF);
  buf[at + 66] = std::byte{object_type};
  return buf;
}

/// The UTF-16LE name bytes at an arbitrary offset with no directory entry around
/// them: a file whose *content* merely contains the phrase.
std::vector<std::byte> cfb_with_content(const std::string& name, std::size_t pad_before) {
  std::vector<std::byte> utf16;
  for (const char c : name) {
    utf16.push_back(static_cast<std::byte>(static_cast<unsigned char>(c)));
    utf16.push_back(std::byte{0});
  }
  return concat({bytes_of({0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1}),
                 repeat(std::byte{0}, pad_before), utf16});
}

TEST(CfbEncryptedPackage, FindsTheStreamNameInUtf16) {
  const auto buf = cfb_dir_entry("EncryptedPackage");
  EXPECT_TRUE(cfb_has_encrypted_package(span_of(buf)))
      << "[MS-OFFCRYPTO] 1.3.3.4: an encrypted OOXML file is a CFB, not a zip";
}

TEST(CfbEncryptedPackage, FindsTheEntryAtALaterDirectorySlot) {
  const auto buf = cfb_dir_entry("EncryptedPackage", 3);
  EXPECT_TRUE(cfb_has_encrypted_package(span_of(buf)))
      << "the stream is rarely the first entry; the scan steps entry by entry";
}

TEST(CfbEncryptedPackage, APlainCompoundFileIsNotEncrypted) {
  const auto buf = cfb_dir_entry("WordDocument");
  EXPECT_FALSE(cfb_has_encrypted_package(span_of(buf)))
      << "a legacy .doc is a CFB too, and is not an encrypted package";
}

// I1: the name bytes alone are not evidence. All three tests below carry the
// exact 32 name bytes and must still be false, because a hit that is not a
// well-formed directory entry is content, not structure.

TEST(CfbEncryptedPackage, NameNotAtADirectoryEntryOffsetIsNotEvidence) {
  // 8 bytes of magic + 516 of padding puts the name at 524: inside the directory
  // region, but not on a 128-byte boundary measured from the end of the header.
  const auto buf = cfb_with_content("EncryptedPackage", 516);
  EXPECT_FALSE(cfb_has_encrypted_package(span_of(buf)))
      << "a stray occurrence in stream data is not a directory entry";
}

TEST(CfbEncryptedPackage, ALongerNameStartingWithThePhraseIsNotEvidence) {
  const auto buf = cfb_dir_entry("EncryptedPackageXY");
  EXPECT_FALSE(cfb_has_encrypted_package(span_of(buf)))
      << "the name length field says 38 bytes, so this is a different stream that "
         "merely shares a prefix";
}

TEST(CfbEncryptedPackage, AStorageObjectWithThatNameIsNotEvidence) {
  const auto buf = cfb_dir_entry("EncryptedPackage", 0, /*object_type=*/1);
  EXPECT_FALSE(cfb_has_encrypted_package(span_of(buf)))
      << "[MS-OFFCRYPTO] EncryptedPackage is a stream (type 2); a storage of that "
         "name carries no encrypted payload";
}

TEST(CfbEncryptedPackage, AsciiStreamNameDoesNotMatch) {
  const auto buf = concat({bytes_of({0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1}),
                           repeat(std::byte{0}, 512), bytes_of("EncryptedPackage")});
  EXPECT_FALSE(cfb_has_encrypted_package(span_of(buf)))
      << "CFB directory names are UTF-16LE; matching plain ASCII would be a false positive "
         "on any file that merely mentions the phrase";
}

TEST(CfbEncryptedPackage, ScanIsBoundedAndDegradesHonestly) {
  // The name sits past the scan limit, so it is not found. That is the
  // documented cost bound, not a defect.
  const auto buf = cfb_dir_entry("EncryptedPackage", kCfbScanLimit / 128);
  EXPECT_FALSE(cfb_has_encrypted_package(span_of(buf)));
}

TEST(CfbEncryptedPackage, DegenerateInputIsFalse) {
  EXPECT_FALSE(cfb_has_encrypted_package({}));
  const auto tiny = bytes_of({0xD0, 0xCF});
  EXPECT_FALSE(cfb_has_encrypted_package(span_of(tiny)))
      << "two bytes are not the eight-byte CFB magic";
  // Magic present, but the buffer is shorter than the UTF-16LE name itself.
  const auto magic_only = bytes_of({0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1});
  EXPECT_FALSE(cfb_has_encrypted_package(span_of(magic_only)))
      << "a 32-byte name cannot occur in an 8-byte buffer; the window arithmetic must "
         "not wrap computing the last candidate offset";
}

TEST(Container, IsNoexcept) {
  static_assert(noexcept(classify_zip({})));
  static_assert(noexcept(cfb_has_encrypted_package({})));
}

// =========================================================================
// identify(): the precedence ladder
// =========================================================================

Verdict id(const std::vector<std::byte>& v, std::string_view hint = {}) {
  return identify(span_of(v), hint);
}

// --- 1. no content is no evidence ---------------------------------------
//
// Identify.EmptyInputIsUnknown, above, is the Task 1 test and still holds.

TEST(Identify, EmptyInputStillCarriesAUsableMimeAndNotAnEmptyOne) {
  const Verdict v = identify({}, {});
  EXPECT_EQ(v.mime, "application/octet-stream")
      << "a caller must never have to special-case an empty mime";
  EXPECT_EQ(v.extension, "") << "there is no canonical extension for Unknown";
}

TEST(Identify, EmptyInputStaysUnknownEvenWithAConfidentHint) {
  const Verdict v = identify({}, "report.pdf");
  EXPECT_EQ(v.format, Format::Unknown)
      << "zero content bytes are zero evidence; the hint is a tiebreaker, not a source";
}

// --- 2. magic bytes outrank the filename -------------------------------

TEST(Identify, MagicBytesOutrankAMisleadingExtension) {
  const auto pdf = bytes_of("%PDF-1.7\n%%EOF\n");
  const Verdict v = id(pdf, "innocent.txt");
  EXPECT_EQ(v.format, Format::Pdf) << "architecture doc 10.2: the hint is a hint";
  EXPECT_EQ(v.mime, "application/pdf");
  EXPECT_EQ(v.extension, "pdf");
}

TEST(Identify, IdentifiesRasterAndArchiveFamiliesFromContentAlone) {
  EXPECT_EQ(id(bytes_of({0x89, 'P', 'N', 'G', 0x0D, 0x0A, 0x1A, 0x0A})).format,
            Format::RasterPng);
  EXPECT_EQ(id(bytes_of({0xFF, 0xD8, 0xFF, 0xE0})).format, Format::Jpeg);
  EXPECT_EQ(id(bytes_of({0x1F, 0x8B, 0x08})).format, Format::ArchiveGzip);
  EXPECT_EQ(id(concat({repeat(std::byte{0}, 257), bytes_of("ustar")})).format,
            Format::ArchiveTar);
}

TEST(Identify, GenericArchivesAreMarkedAsContainers) {
  EXPECT_TRUE(id(bytes_of({0x1F, 0x8B, 0x08})).is_container);
  EXPECT_TRUE(id(bytes_of({0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C})).is_container);
  EXPECT_FALSE(id(bytes_of("%PDF-1.7")).is_container)
      << "is_container says the caller MAY recurse; a PDF is not a recursion target here";
}

// --- 3. zip part names outrank the filename ---------------------------

TEST(Identify, ZipPartNamesResolveTheDocxXlsxOdtEpubAmbiguity) {
  struct Case { std::vector<ZipMember> members; Format expected; const char* mime; };
  const std::vector<Case> kCases = {
      {{{"[Content_Types].xml", "<T/>"}, {"word/document.xml", "<d/>"}},
       Format::OoxmlWord,
       "application/vnd.openxmlformats-officedocument.wordprocessingml.document"},
      {{{"[Content_Types].xml", "<T/>"}, {"xl/workbook.xml", "<w/>"}},
       Format::OoxmlExcel,
       "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"},
      {{{"mimetype", "application/vnd.oasis.opendocument.text", 0, 0},
        {"content.xml", "<c/>"}},
       Format::OdfText,
       "application/vnd.oasis.opendocument.text"},
      {{{"mimetype", "application/epub+zip", 0, 0}, {"META-INF/container.xml", "<c/>"}},
       Format::Epub,
       "application/epub+zip"},
  };
  for (const Case& c : kCases) {
    const auto buf = build_zip(c.members);
    // A deliberately wrong hint, to prove the part names are what decided it.
    const Verdict v = identify(span_of(buf), "misleading.zip");
    EXPECT_EQ(v.format, c.expected);
    EXPECT_EQ(v.mime, c.mime);
    EXPECT_FALSE(v.is_container) << "a document is not a generic archive";
  }
}

TEST(Identify, PropagatesSignedAndEncryptedFlagsFromTheContainer) {
  const auto signed_docx = build_zip({{"[Content_Types].xml", "<T/>"},
                                      {"word/document.xml", "<d/>"},
                                      {"_xmlsignatures/sig1.xml", "<s/>"}});
  const Verdict a = identify(span_of(signed_docx), "a.docx");
  EXPECT_EQ(a.format, Format::OoxmlWord);
  EXPECT_TRUE(a.is_signed);

  const auto enc = build_zip({{"[Content_Types].xml", "<T/>", 0, 0},
                              {"word/document.xml", "<d/>", 8, 0x0001}});
  EXPECT_TRUE(identify(span_of(enc), "b.docx").is_encrypted);
}

TEST(Identify, PlainZipIsAContainer) {
  const auto buf = build_zip({{"a.txt", "x"}, {"b.txt", "y"}});
  const Verdict v = identify(span_of(buf), "bundle.zip");
  EXPECT_EQ(v.format, Format::ArchiveZip);
  EXPECT_TRUE(v.is_container);
}

// --- 4. CFB -----------------------------------------------------------

TEST(Identify, EncryptedOoxmlIsACompoundFileFlaggedEncrypted) {
  const auto buf = cfb_dir_entry("EncryptedPackage");
  const Verdict v = identify(span_of(buf), "protected.docx");
  EXPECT_EQ(v.format, Format::OleCompound)
      << "[MS-OFFCRYPTO] 1.3.3.4: an encrypted OOXML file is a CFB, not a docx";
  EXPECT_TRUE(v.is_encrypted);
}

TEST(Identify, ALegacyWorkbookKeepsItsOwnMimeAndExtension) {
  // I5: the CFB path passes the hint to finish(), so xls/ppt/msg -- all of which
  // map to OleCompound -- are refined within the family instead of every compound
  // file being reported as application/x-ole-storage with extension "doc".
  const auto buf = concat({bytes_of({0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1}),
                           repeat(std::byte{0}, 600)});
  const Verdict v = identify(span_of(buf), "budget.xls");
  EXPECT_EQ(v.format, Format::OleCompound);
  EXPECT_EQ(v.extension, "xls");
  EXPECT_EQ(v.mime, "application/vnd.ms-excel");
  const Verdict msg = identify(span_of(buf), "mail.msg");
  EXPECT_EQ(msg.extension, "msg");
  EXPECT_EQ(msg.mime, "application/vnd.ms-outlook");
}

TEST(Identify, LegacyDocIsACompoundFileAndNotEncrypted) {
  const auto buf = concat({bytes_of({0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1}),
                           repeat(std::byte{0}, 600)});
  const Verdict v = identify(span_of(buf), "old.doc");
  EXPECT_EQ(v.format, Format::OleCompound);
  EXPECT_FALSE(v.is_encrypted);
}

// --- 5. the hint refines only within the established family -----------

TEST(Identify, HintRefinesAnInconclusiveZipWithinTheZipFamily) {
  // ODF-shaped, no readable mimetype: the flavour is unknowable from the parts.
  const auto buf = build_zip({{"content.xml", "<c/>"}, {"META-INF/manifest.xml", "<m/>"}});
  EXPECT_EQ(identify(span_of(buf), "budget.ods").format, Format::OdfSpreadsheet);
  EXPECT_EQ(identify(span_of(buf), "notes.odt").format, Format::OdfText);
  EXPECT_EQ(identify(span_of(buf), {}).format, Format::ArchiveZip)
      << "no hint, no refinement: a plain archive is the honest answer";
}

TEST(Identify, HintCannotRefineAZipAcrossFamilies) {
  const auto buf = build_zip({{"content.xml", "<c/>"}});
  const Verdict v = identify(span_of(buf), "picture.png");
  EXPECT_EQ(v.format, Format::ArchiveZip)
      << "cross-family refinement is refused; the content says zip";
}

TEST(Identify, HintRefinesSignatureLessTextWithinTheTextFamily) {
  const auto json = bytes_of("{\"a\": 1}");
  EXPECT_EQ(id(json, "data.json").format, Format::Json);
  EXPECT_EQ(id(json, "log.jsonl").format, Format::JsonLines);
  EXPECT_EQ(id(bytes_of("{\"cells\":[]}"), "nb.ipynb").format, Format::Notebook);
  EXPECT_EQ(id(bytes_of("<html><body/></html>"), "page.html").format, Format::Markup);
  EXPECT_EQ(id(bytes_of("<svg xmlns=\"...\"/>"), "logo.svg").format, Format::Svg);
}

TEST(Identify, HintSuppliesTheMoreSpecificMimeWhenItSetTheFormat) {
  const Verdict v = id(bytes_of("int main() { return 0; }\n"), "main.c");
  EXPECT_EQ(v.format, Format::PlainText) << "source code is structurally plain text";
  EXPECT_EQ(v.mime, "text/x-c") << "more specific than info_of(PlainText).mime";
  EXPECT_EQ(v.extension, "c");
}

TEST(Identify, HintCannotRefineTextAcrossFamilies) {
  const Verdict v = id(bytes_of("this is just prose\n"), "photo.png");
  EXPECT_EQ(v.format, Format::PlainText)
      << "the content is valid UTF-8 with no PNG magic; a .png hint cannot make it a PNG";
  EXPECT_EQ(v.mime, "text/plain");
}

TEST(Identify, AnUnknownExtensionIsSimplyNoHint) {
  const Verdict v = id(bytes_of("plain prose\n"), "notes.qqzz");
  EXPECT_EQ(v.format, Format::PlainText);
  EXPECT_EQ(v.mime, "text/plain")
      << "an extension absent from the table refines nothing and invents nothing";
}

// --- 6, 7, 8. the fallbacks -------------------------------------------

TEST(Identify, SignatureLessUtf8WithoutAHintIsPlainText) {
  const Verdict v = id(bytes_of("hello, caf\xC3\xA9\n"));
  EXPECT_EQ(v.format, Format::PlainText);
  EXPECT_EQ(v.mime, "text/plain");
  EXPECT_EQ(v.extension, "txt");
}

TEST(Identify, Utf16TextIsReportedAsBinary) {
  const auto buf = bytes_of({0xFF, 0xFE, 'h', 0x00, 'i', 0x00});
  const Verdict v = identify(span_of(buf), "notes.txt");
  EXPECT_EQ(v.format, Format::Binary)
      << "Format is a structural routing decision, and PlainText would assert the bytes "
         "are UTF-8 and byte-replaceable, which for UTF-16 is false";
}

TEST(Identify, UnrecognisedBinaryIsBinaryAndTheHintCannotOverrideIt) {
  const auto blob = bytes_of({0x03, 0x00, 0x91, 0x7F, 0x00, 0xAB, 0x11, 0x00});
  EXPECT_EQ(identify(span_of(blob), {}).format, Format::Binary);
  EXPECT_EQ(identify(span_of(blob), "photo.png").format, Format::Binary)
      << "a blob named .png with no PNG magic is not a PNG";
}

// --- the returned views must outlive the buffer -----------------------

TEST(Identify, ReturnedViewsSurviveTheInputBuffer) {
  Verdict v;
  {
    const auto buf = bytes_of("%PDF-1.7");
    v = identify(span_of(buf), std::string("scratch.pdf"));
  }  // buf and the hint string are both gone
  EXPECT_EQ(v.mime, "application/pdf") << "views must point into static storage (10.2)";
  EXPECT_EQ(v.extension, "pdf");
}

// A zip is the one case where a returned view could plausibly have been taken
// from a part name inside the buffer. It must not have been.
TEST(Identify, AZipVerdictHoldsNoViewIntoTheArchive) {
  Verdict v;
  const std::byte* lo = nullptr;
  const std::byte* hi = nullptr;
  {
    const auto buf = build_zip({mimetype("application/vnd.oasis.opendocument.text"),
                                {"content.xml", "<c/>"}});
    lo = buf.data();
    hi = buf.data() + buf.size();
    v = identify(span_of(buf), "doc.odt");
  }
  EXPECT_EQ(v.format, Format::OdfText);
  const auto* m = reinterpret_cast<const std::byte*>(v.mime.data());
  const auto* e = reinterpret_cast<const std::byte*>(v.extension.data());
  EXPECT_FALSE(m >= lo && m < hi) << "mime must not alias the archive it was read from";
  EXPECT_FALSE(e >= lo && e < hi) << "nor must the extension";
}

// --- the refinement predicates ---------------------------------------

TEST(Precedence, TheTwoFamiliesAreDisjointAndExcludeGenericArchives) {
  for (std::size_t i = 0; i < static_cast<std::size_t>(Format::kCount); ++i) {
    const auto f = static_cast<Format>(i);
    SCOPED_TRACE(i);
    EXPECT_FALSE(is_zip_family(f) && is_text_family(f))
        << "a format cannot be refined to from both families";
  }
  EXPECT_FALSE(is_zip_family(Format::ArchiveZip))
      << "otherwise an inconclusive zip could be 'refined' back to itself, and worse, "
         "a .zip hint would mark a document as a recursable container";
  EXPECT_FALSE(is_text_family(Format::Unknown));
  EXPECT_FALSE(is_text_family(Format::Binary));
}

// Every member, not a sample: deleting one `case` from either predicate has to
// fail a test, or the hint quietly stops refining that format.
TEST(Precedence, EveryFamilyMemberIsListed) {
  for (const Format f : {Format::OoxmlWord, Format::OoxmlExcel, Format::OoxmlPowerPoint,
                         Format::OoxmlBinary, Format::OdfText, Format::OdfSpreadsheet,
                         Format::OdfPresentation, Format::OdfGraphics, Format::Epub}) {
    SCOPED_TRACE(static_cast<int>(f));
    EXPECT_TRUE(is_zip_family(f));
    EXPECT_FALSE(is_text_family(f));
  }
  for (const Format f : {Format::PlainText, Format::Markup, Format::Json, Format::JsonLines,
                         Format::Notebook, Format::Svg}) {
    SCOPED_TRACE(static_cast<int>(f));
    EXPECT_TRUE(is_text_family(f));
    EXPECT_FALSE(is_zip_family(f));
  }
}

// =========================================================================
// The bounded markup sniff (review finding I4)
// =========================================================================
//
// Format::Svg is block-listed and Format::PlainText is not, so while Svg was
// reachable only from the filename, renaming evil.svg to evil.txt walked the
// block. This sniff is deliberately minimal: a leading token after an optional
// BOM and leading whitespace, no XML parser, and a fixed window.

Format sniff(const std::vector<std::byte>& v) { return sniff_markup(span_of(v)); }

TEST(SniffMarkup, RecognisesTheRootElementForms) {
  EXPECT_EQ(sniff(bytes_of("<svg viewBox=\"0 0 1 1\"/>")), Format::Svg);
  EXPECT_EQ(sniff(bytes_of("<?xml version=\"1.0\"?><svg/>")), Format::Svg);
  EXPECT_EQ(sniff(bytes_of("<?xml version=\"1.0\"?><note><to>a</to></note>")), Format::Markup);
  EXPECT_EQ(sniff(bytes_of("<!DOCTYPE html><title>x</title>")), Format::Markup);
  EXPECT_EQ(sniff(bytes_of("<html><body/></html>")), Format::Markup);
}

TEST(SniffMarkup, IsCaseInsensitiveOnTheTagName) {
  EXPECT_EQ(sniff(bytes_of("<SVG/>")), Format::Svg) << "HTML and XML tag matching here is "
                                                       "ASCII case-insensitive; <SVG> is an SVG";
  EXPECT_EQ(sniff(bytes_of("<HTML></HTML>")), Format::Markup);
  EXPECT_EQ(sniff(bytes_of("<!doctype html>")), Format::Markup);
}

TEST(SniffMarkup, SkipsAByteOrderMarkAndLeadingWhitespace) {
  EXPECT_EQ(sniff(concat({bytes_of({0xEF, 0xBB, 0xBF}), bytes_of("<svg/>")})), Format::Svg)
      << "a UTF-8 BOM is legal before an XML declaration";
  // One of each whitespace byte the skip accepts, then a non-whitespace byte.
  EXPECT_EQ(sniff(bytes_of("\x20\x09\x0A\x0D<svg/>")), Format::Svg);
  EXPECT_EQ(sniff(concat({bytes_of({0xEF, 0xBB, 0xBF}), bytes_of("\n  <html>")})),
            Format::Markup);
}

TEST(SniffMarkup, TheWhitespaceSkipIsBounded) {
  // The skip stops at the sniff window, so a document padded past it is not
  // chased. That is the documented cost bound, and PlainText is the safe answer.
  const auto padded = concat({repeat(std::byte{' '}, kMarkupSniffLimit + 1), bytes_of("<svg/>")});
  EXPECT_EQ(sniff(padded), Format::Unknown);
  // The skip stops *at* the limit, so a root element starting exactly there is
  // still read. One byte further is not.
  const auto just_inside =
      concat({repeat(std::byte{' '}, kMarkupSniffLimit), bytes_of("<svg/>")});
  EXPECT_EQ(sniff(just_inside), Format::Svg);
}

TEST(SniffMarkup, TheSearchForTheSvgRootIsBounded) {
  // <?xml, then a comment longer than the window, then the root element. Not
  // found, so the answer is generic markup -- still not PlainText.
  const auto far = concat({bytes_of("<?xml version=\"1.0\"?><!--"),
                           repeat(std::byte{'x'}, kMarkupSniffLimit), bytes_of("--><svg/>")});
  EXPECT_EQ(sniff(far), Format::Markup);
  const auto near = concat({bytes_of("<?xml version=\"1.0\"?><!--"),
                            repeat(std::byte{'x'}, 32), bytes_of("--><svg/>")});
  EXPECT_EQ(sniff(near), Format::Svg);
}

TEST(SniffMarkup, OrdinaryTextAndShortBuffersAreUnknown) {
  EXPECT_EQ(sniff_markup({}), Format::Unknown);
  EXPECT_EQ(sniff(bytes_of("<")), Format::Unknown) << "one byte cannot spell a root element";
  EXPECT_EQ(sniff(bytes_of("<sv")), Format::Unknown);
  EXPECT_EQ(sniff(bytes_of("   ")), Format::Unknown) << "whitespace to the end of the buffer";
  EXPECT_EQ(sniff(bytes_of("hello, world")), Format::Unknown);
  EXPECT_EQ(sniff(bytes_of("<p>a fragment, not a document</p>")), Format::Unknown)
      << "no leading declaration or root element this recognises; PlainText is the "
         "honest answer and is in the same redaction group";
  EXPECT_EQ(sniff(bytes_of("{\"a\": 1}")), Format::Unknown);
}

TEST(SniffMarkup, IsNoexcept) { static_assert(noexcept(sniff_markup({}))); }

TEST(Identify, SvgIsRecognisedFromContentDespiteATextExtension) {
  const auto svg = bytes_of("<?xml version=\"1.0\"?>\n<svg xmlns=\"http://www.w3.org/2000/svg\"/>");
  const Verdict v = identify(span_of(svg), "harmless.txt");
  EXPECT_EQ(v.format, Format::Svg)
      << "Svg is block-listed and PlainText is not; if the hint decided this, renaming "
         "the file would walk the block";
  EXPECT_EQ(v.mime, "image/svg+xml");
  EXPECT_EQ(v.extension, "svg");
}

TEST(Identify, MarkupIsRecognisedFromContentDespiteATextExtension) {
  const Verdict v = identify(span_of(bytes_of("<!DOCTYPE html>\n<title>hi</title>\n")), "a.txt");
  EXPECT_EQ(v.format, Format::Markup);
  EXPECT_EQ(v.mime, "text/xml") << "the .txt hint cannot refine across into text/plain, so the "
                                   "content-derived format keeps info_of(Markup)'s mime";
}

TEST(Identify, ContentSniffedMarkupStillTakesTheHintWithinItsFamily) {
  const auto xhtml = bytes_of("<?xml version=\"1.0\"?><html xmlns=\"...\"/>");
  EXPECT_EQ(identify(span_of(xhtml), "page.xhtml").extension, "xhtml")
      << "xhtml also maps to Markup, so the hint refines the mime and extension inside "
         "the family, exactly as it does for jpeg/jpg";
}

TEST(Identify, JsonRemainsHintOnlyAndFallsBackToPlainText) {
  // Documented in detect.h: telling Json from JsonLines, from a Notebook, or from
  // prose that opens with a brace needs a parser. PlainText is the same
  // redaction group, so the loss is precision, not safety.
  const Verdict v = identify(span_of(bytes_of("{\"cells\": [], \"nbformat\": 4}")), {});
  EXPECT_EQ(v.format, Format::PlainText);
  EXPECT_EQ(identify(span_of(bytes_of("{\"cells\": []}")), "nb.json").format, Format::Json)
      << "a notebook renamed .json reports Json: the hint is all there is";
}

TEST(Identify, ShortMagicNoLongerHijacksOrdinaryText) {
  // The review's two triggering inputs, through the public entry point. Content
  // outranks the hint, so before corroboration neither answer could be corrected
  // by the filename and the text scanner never saw the text.
  const Verdict csv = identify(span_of(bytes_of("BMI,weight,height\n1,2,3\n")), "data.csv");
  EXPECT_EQ(csv.format, Format::PlainText);
  EXPECT_EQ(csv.mime, "text/csv");
  const Verdict prose =
      identify(span_of(bytes_of("BZh is a prefix used by bzip2 archives.\n")), "notes.txt");
  EXPECT_EQ(prose.format, Format::PlainText);
  EXPECT_FALSE(prose.is_container) << "reported as an archive, it invited a caller to recurse";
}

// =========================================================================
// structure_incomplete (review findings C1 and C3)
// =========================================================================
//
// is_encrypted false used to be indistinguishable from "we never finished
// looking". Both inputs below are the review's own: a caller that treats false as
// "not encrypted" waves through an encrypted document in each case.

TEST(Identify, AnEncryptedEntryPastTheVisitCapMarksTheStructureIncomplete) {
  std::vector<ZipMember> members;
  members.reserve(kMaxEntriesVisited + 105);
  for (std::uint64_t i = 0; i < kMaxEntriesVisited + 104; ++i) {
    members.push_back({"pad/" + std::to_string(i) + ".txt", "x", 0, 0, "", ""});
  }
  // The one entry that matters is past the cap, so the walk never sees its flag.
  members.push_back({"secret.bin", "y", 8, 0x0001, "", ""});
  const auto buf = build_zip(members);
  const Verdict v = identify(span_of(buf), "bundle.zip");
  EXPECT_EQ(v.format, Format::ArchiveZip);
  EXPECT_FALSE(v.is_encrypted) << "the walker stopped before the encrypted entry; asserting "
                                  "encryption it never saw would be a different lie";
  EXPECT_TRUE(v.structure_incomplete)
      << "the cap is the whole attack: 4200 padding entries hide the flag, and without "
         "this field a caller reads is_encrypted == false as a fact";
}

TEST(Identify, AWholeSmallArchiveIsNotMarkedIncomplete) {
  const auto buf = build_zip({{"[Content_Types].xml", "<Types/>"}, {"word/document.xml", "<d/>"}});
  const Verdict v = identify(span_of(buf), "report.docx");
  EXPECT_EQ(v.format, Format::OoxmlWord);
  EXPECT_FALSE(v.structure_incomplete)
      << "the directory was read end to end; false here is a fact, and if this flag were "
         "set unconditionally it would be useless";
}

TEST(Identify, ACorruptedDirectoryMarksTheStructureIncomplete) {
  // The review's flipped byte: a real docx whose central-directory offset in the
  // end record is wrong, so the walk fails outright.
  auto buf = build_zip({{"[Content_Types].xml", "<Types/>"}, {"word/document.xml", "<d/>"}});
  const std::size_t eocd = buf.size() - 22;
  corrupt_u32(buf, eocd + 16, 0xFFFFFFF0U);
  const Verdict v = identify(span_of(buf), "report.docx");
  EXPECT_EQ(v.format, Format::OoxmlWord) << "the hint still names the family";
  EXPECT_TRUE(v.structure_incomplete)
      << "nothing was enumerated, so is_encrypted and is_signed are both 'not observed'";
  EXPECT_FALSE(v.is_encrypted);
}

TEST(Identify, APrefixWithNoEndRecordMarksTheStructureIncomplete) {
  // Only the first 200 bytes of the archive were supplied: a legitimate, common
  // case, and still not one in which is_signed == false means anything.
  const auto whole = build_zip({{"[Content_Types].xml", "<Types/>"},
                                {"word/document.xml", "<d/>"},
                                {"_xmlsignatures/sig1.xml", "<s/>"}});
  const std::vector<std::byte> prefix(whole.begin(), whole.begin() + 200);
  const Verdict v = identify(span_of(prefix), "signed.docx");
  EXPECT_TRUE(v.structure_incomplete)
      << "the signature part is in the directory, which is not in this buffer";
  EXPECT_FALSE(v.is_signed);
}

TEST(Identify, ATruncatedDirectoryMarksTheStructureIncomplete) {
  auto buf = build_zip({{"[Content_Types].xml", "<Types/>"}, {"word/document.xml", "<d/>"}});
  const std::size_t eocd = buf.size() - 22;
  corrupt_u32(buf, eocd + 12, 0x00FFFFFFU);  // the directory claims to be 16MB
  const Verdict v = identify(span_of(buf), "report.docx");
  EXPECT_TRUE(v.structure_incomplete);
}

TEST(Identify, ANonContainerNeverReportsAnIncompleteStructure) {
  EXPECT_FALSE(identify(span_of(bytes_of("%PDF-1.7")), {}).structure_incomplete)
      << "the field is about container enumeration; there is no container here";
  EXPECT_FALSE(identify({}, {}).structure_incomplete);
}

}  // namespace
