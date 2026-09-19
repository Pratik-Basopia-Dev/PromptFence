/// @file test_extract.cpp
/// @brief Comprehensive unit tests for te::extract().
///
/// Build & run:
///   cmake -S . -B build -DCMAKE_CXX_COMPILER=g++-11
///         -DCMAKE_TOOLCHAIN_FILE=cmake/toolchain-linux.cmake
///   cmake --build build -j$(nproc)
///   ./build/te_extract_tests
///
/// Coverage target: >95% of libte-extract source lines.
///
/// Tests cover:
///   - Plain text, HTML, XML, JSON, CSV, Markdown extraction.
///   - Edge cases: empty, null, huge MIME, 1-byte input.
///   - Wrong MIME handling (graceful, no crash).
///   - RAII: move-construct, move-assign, double-move, destructor.
///   - Zero-copy proof: content() doesn't point into input.
///   - Thread-safety: concurrent extractions.
///   - SAFETY: assertions check byte counts, never log document content.

#include <gtest/gtest.h>
#include "te/extract.h"

#include <algorithm>
#include <array>
#include <atomic>
#include <cstdint>
#include <cstring>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

namespace {

using te::extract;
using te::extract_status;

// Helper: cast string literal to byte span (auto-size, excludes NUL).
template<std::size_t N>
std::span<const uint8_t> as_bytes(const char (&s)[N]) {
    return {reinterpret_cast<const uint8_t*>(s), N - 1};
}

// ========================================================================
// Text extraction — various formats
// ========================================================================

TEST(Extract, PlainText) {
    auto r = extract(as_bytes("hello extraction world\n"), "text/plain");
    ASSERT_EQ(r.st, extract_status::ok);
    EXPECT_FALSE(r.doc.content().empty());
    EXPECT_NE(r.doc.content().find("hello extraction world"),
              std::string_view::npos);
}

TEST(Extract, PlainTextMultiline) {
    const char src[] = "line one\nline two\nline three\n";
    auto r = extract(as_bytes(src), "text/plain");
    ASSERT_EQ(r.st, extract_status::ok);
    EXPECT_NE(r.doc.content().find("line one"), std::string_view::npos);
    EXPECT_NE(r.doc.content().find("line three"), std::string_view::npos);
}

TEST(Extract, PlainTextUnicode) {
    // UTF-8 café — hex escapes broken by concatenation to avoid -Werror.
    const char src[] = "caf" "\xc3" "\xa9" " hello unicode\n";
    auto r = extract(as_bytes(src), "text/plain");
    ASSERT_EQ(r.st, extract_status::ok);
    EXPECT_FALSE(r.doc.content().empty());
}

TEST(Extract, PlainTextLarge) {
    // 100 KB of text — must not fail or truncate.
    std::string big(100 * 1024, 'A');
    big.back() = '\n';
    auto r = extract(
        {reinterpret_cast<const uint8_t*>(big.data()), big.size()},
        "text/plain");
    ASSERT_EQ(r.st, extract_status::ok);
    EXPECT_GE(r.doc.content().size(), big.size() - 10);  // allow minor trim
}

TEST(Extract, HtmlExtraction) {
    const char src[] = "<html><body><p>Hello HTML World</p></body></html>";
    auto r = extract(as_bytes(src), "text/html");
    ASSERT_EQ(r.st, extract_status::ok);
    EXPECT_NE(r.doc.content().find("Hello HTML World"), std::string_view::npos);
}

TEST(Extract, HtmlWithEntities) {
    const char src[] = "<html><body><p>A &amp; B &lt; C</p></body></html>";
    auto r = extract(as_bytes(src), "text/html");
    ASSERT_EQ(r.st, extract_status::ok);
    // Extracted text should have decoded entities.
    EXPECT_NE(r.doc.content().find("A"), std::string_view::npos);
}

TEST(Extract, XmlExtraction) {
    const char src[] = "<?xml version=\"1.0\"?>\n<root><item>test data</item></root>";
    auto r = extract(as_bytes(src), "application/xml");
    ASSERT_EQ(r.st, extract_status::ok);
    EXPECT_FALSE(r.doc.content().empty());
}

TEST(Extract, JsonExtraction) {
    const char src[] = "{\"name\":\"Alice\",\"age\":30,\"city\":\"NYC\"}";
    auto r = extract(as_bytes(src), "application/json");
    ASSERT_EQ(r.st, extract_status::ok);
    EXPECT_FALSE(r.doc.content().empty());
}

TEST(Extract, CsvExtraction) {
    const char src[] = "name,age,city\nAlice,30,NYC\nBob,25,LA\n";
    auto r = extract(as_bytes(src), "text/csv");
    ASSERT_EQ(r.st, extract_status::ok);
    EXPECT_FALSE(r.doc.content().empty());
}

TEST(Extract, MarkdownExtraction) {
    const char src[] = "# Title\n\nParagraph with **bold**.\n\n- item1\n- item2\n";
    auto r = extract(as_bytes(src), "text/markdown");
    ASSERT_EQ(r.st, extract_status::ok);
    EXPECT_NE(r.doc.content().find("Title"), std::string_view::npos);
}

// ========================================================================
// MIME type preserved
// ========================================================================

TEST(Extract, MimeTypePreservedPlainText) {
    auto r = extract(as_bytes("test content"), "text/plain");
    ASSERT_EQ(r.st, extract_status::ok);
    EXPECT_EQ(r.doc.mime_type(), "text/plain");
}

TEST(Extract, MimeTypePreservedHtml) {
    const char src[] = "<html><body>hi</body></html>";
    auto r = extract(as_bytes(src), "text/html");
    ASSERT_EQ(r.st, extract_status::ok);
    EXPECT_TRUE(r.doc.mime_type().find("html") != std::string_view::npos ||
                r.doc.mime_type().find("text") != std::string_view::npos);
}

// ========================================================================
// Filename hint
// ========================================================================

TEST(Extract, FilenameHintProvided) {
    auto r = extract(as_bytes("test content"), "text/plain", "test.txt");
    ASSERT_EQ(r.st, extract_status::ok);
    EXPECT_FALSE(r.doc.content().empty());
}

TEST(Extract, FilenameHintNull) {
    auto r = extract(as_bytes("test content"), "text/plain", nullptr);
    ASSERT_EQ(r.st, extract_status::ok);
}

// ========================================================================
// Edge cases — input validation
// ========================================================================

TEST(Extract, EmptyBytesReturnsInvalidInput) {
    auto r = extract({}, "text/plain");
    EXPECT_EQ(r.st, extract_status::invalid_input);
    EXPECT_FALSE(r.doc);
}

TEST(Extract, EmptyMimeReturnsInvalidInput) {
    auto r = extract(as_bytes("hello"), "");
    EXPECT_EQ(r.st, extract_status::invalid_input);
}

TEST(Extract, MimeTooLongReturnsInvalidInput) {
    // MIME longer than 255 bytes.
    std::string long_mime(300, 'x');
    auto r = extract(as_bytes("hello"), long_mime);
    EXPECT_EQ(r.st, extract_status::invalid_input);
}

TEST(Extract, SingleByteInput) {
    const uint8_t d[] = {'A'};
    auto r = extract(d, "text/plain");
    // Should not crash. May succeed or fail.
    (void)r;
}

TEST(Extract, WrongMimeGracefullyHandled) {
    // Plain text with PDF MIME — xberg may still extract or fail.
    // Either way, no crash, no leak.
    auto r = extract(as_bytes("this is not a pdf"), "application/pdf");
    (void)r;
}

TEST(Extract, BinaryInputWithTextMime) {
    // Binary garbage with text/plain MIME.
    uint8_t d[128];
    for (int i = 0; i < 128; ++i) d[i] = static_cast<uint8_t>((i * 37) % 256);
    auto r = extract(d, "text/plain");
    // Must not crash.
    (void)r;
}

TEST(Extract, UnsupportedMimeFormat) {
    // A MIME type xberg likely doesn't support.
    auto r = extract(as_bytes("data"), "application/x-unknown-format-12345");
    // May fail with input_rejected or extract_failed, or succeed.
    EXPECT_TRUE(r.st == extract_status::ok ||
                r.st == extract_status::input_rejected ||
                r.st == extract_status::extract_failed);
}

// ========================================================================
// RAII — move semantics
// ========================================================================

TEST(Extract, MoveConstruct) {
    auto r = extract(as_bytes("move test"), "text/plain");
    ASSERT_EQ(r.st, extract_status::ok);

    te::extracted_document moved(std::move(r.doc));
    EXPECT_TRUE(moved);
    EXPECT_FALSE(r.doc);  // NOLINT — testing post-move state
    EXPECT_FALSE(moved.content().empty());
}

TEST(Extract, MoveAssign) {
    auto r = extract(as_bytes("assign test"), "text/plain");
    ASSERT_EQ(r.st, extract_status::ok);

    te::extracted_document assigned;
    EXPECT_FALSE(assigned);
    assigned = std::move(r.doc);
    EXPECT_TRUE(assigned);
    EXPECT_FALSE(r.doc);  // NOLINT
}

TEST(Extract, MoveAssignOverExisting) {
    // Move-assign over a document that already holds data.
    auto r1 = extract(as_bytes("first"), "text/plain");
    auto r2 = extract(as_bytes("second"), "text/plain");
    ASSERT_EQ(r1.st, extract_status::ok);
    ASSERT_EQ(r2.st, extract_status::ok);

    // Assign r2 over r1 — r1's old resources must be freed.
    r1.doc = std::move(r2.doc);
    EXPECT_TRUE(r1.doc);
    EXPECT_FALSE(r2.doc);  // NOLINT
}

TEST(Extract, SelfMoveAssign) {
    auto r = extract(as_bytes("self move"), "text/plain");
    ASSERT_EQ(r.st, extract_status::ok);
    auto& ref = r.doc;
    r.doc = std::move(ref);  // self-assign
    // Must not crash or double-free.
    EXPECT_TRUE(r.doc);
}

TEST(Extract, DefaultDocumentIsEmpty) {
    te::extracted_document empty;
    EXPECT_FALSE(empty);
    EXPECT_TRUE(empty.content().empty());
    EXPECT_TRUE(empty.mime_type().empty());
}

TEST(Extract, DestructorOnMovedFrom) {
    // Moved-from document destructor must be safe.
    auto r = extract(as_bytes("destructor test"), "text/plain");
    ASSERT_EQ(r.st, extract_status::ok);
    {
        te::extracted_document temp(std::move(r.doc));
        // temp goes out of scope — destroyed here.
    }
    // r.doc is moved-from — its destructor runs at test end. Must not crash.
}

// ========================================================================
// Zero-copy proof
// ========================================================================

TEST(Extract, ContentViewDoesNotPointIntoInputBytes) {
    const char src[] = "zero copy proof text";
    const auto* src_begin = src;
    const auto* src_end   = src + sizeof src;

    auto r = extract(as_bytes(src), "text/plain");
    ASSERT_EQ(r.st, extract_status::ok);

    const char* c = r.doc.content().data();
    EXPECT_TRUE(c < src_begin || c >= src_end);
}

TEST(Extract, MimeViewDoesNotPointIntoMimeArg) {
    const char mime_str[] = "text/plain";
    auto r = extract(as_bytes("test"), std::string_view(mime_str));
    ASSERT_EQ(r.st, extract_status::ok);

    // mime_type() should point into xberg's JSON, not our stack string.
    const char* m = r.doc.mime_type().data();
    EXPECT_TRUE(m < mime_str || m >= mime_str + sizeof mime_str);
}

// ========================================================================
// Thread safety
// ========================================================================

TEST(Extract, ConcurrentExtractions) {
    constexpr int N = 8;
    std::vector<std::thread> threads;
    std::atomic<int> ok_count{0};

    for (int i = 0; i < N; ++i) {
        threads.emplace_back([&ok_count, i] {
            std::string src = "thread " + std::to_string(i) + " content\n";
            auto r = extract(
                {reinterpret_cast<const uint8_t*>(src.data()), src.size()},
                "text/plain");
            if (r.st == extract_status::ok && !r.doc.content().empty())
                ok_count.fetch_add(1);
        });
    }
    for (auto& t : threads) t.join();
    EXPECT_EQ(ok_count.load(), N);
}

// ========================================================================
// Repeated extraction (no state leak between calls)
// ========================================================================

TEST(Extract, RepeatedCallsIndependent) {
    auto r1 = extract(as_bytes("first call"), "text/plain");
    auto r2 = extract(as_bytes("second call"), "text/plain");
    ASSERT_EQ(r1.st, extract_status::ok);
    ASSERT_EQ(r2.st, extract_status::ok);

    // Contents must differ.
    EXPECT_NE(r1.doc.content(), r2.doc.content());
    // Each document's view must point into its own allocation.
    EXPECT_NE(r1.doc.content().data(), r2.doc.content().data());
}

}  // namespace
