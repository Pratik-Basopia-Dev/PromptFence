#include "zip.h"

#include "fixtures.h"
#include "zip_builder.h"

#include <gtest/gtest.h>

#include <string>
#include <vector>

namespace {

using te::detect::internal::kMaxEntriesVisited;
using te::detect::internal::walk_central_directory;
using te::detect::internal::ZipEntry;
using te::detect::internal::ZipInfo;
using te::detect::internal::ZipStatus;
using te::detect::test::build_zip;
using te::detect::test::build_zip64;
using te::detect::test::build_zip_with_eocd_comment;
using te::detect::test::corrupt_u16;
using te::detect::test::corrupt_u32;
using te::detect::test::ZipMember;
using te::detect::test::span_of;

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

// Line 43: eocd_is_plausible rejects a candidate when the u16 read fails.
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
}

// Line 52: the second-iteration guard fires when search_end shrinks below 22.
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
}

// Line 70: read_zip64 rejects when the EOCD sits at an offset below kZip64LocatorLen (20).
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

// Line 79: read_zip64 rejects when the Zip64 locator declares an EOCD offset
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

// Line 81: read_zip64 rejects when the locator points to a location with fewer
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

// Line 82: read_zip64 rejects when the locator points to bytes that are not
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

// Line 110: the second operand of the saturation test — cd_size == 0xFFFFFFFF.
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

// Line 110: the third operand of the saturation test — cd_offset == 0xFFFFFFFF.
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
// exceeds it. Tests the has(cd_offset, cd_size) check at line 132.
TEST(Zip, CentralDirectoryOffsetPlusSizeOverflowIsTruncated) {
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
// length record past the directory end. Tests line 199-201. The entry name is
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

}  // namespace
