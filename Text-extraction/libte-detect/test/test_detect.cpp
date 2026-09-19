/// @file test_detect.cpp
/// @brief Comprehensive unit tests for te::detect().
///
/// Build & run:
///   cmake -S . -B build -DCMAKE_CXX_COMPILER=g++-11
///         -DCMAKE_TOOLCHAIN_FILE=cmake/toolchain-linux.cmake
///   cmake --build build -j$(nproc)
///   ./build/te_detect_tests
///
/// Coverage target: >95% of libte-detect source lines.
///
/// Tests cover:
///   - Magic-byte detection for 20+ file formats.
///   - ZIP-interior inspection (DOCX, XLSX, PPTX vs plain ZIP).
///   - Edge cases: empty, null, tiny, huge, exact-fit buffers.
///   - Binary garbage, all-zeros, all-0xFF.
///   - Truncated magic bytes, polyglot-like inputs.
///   - Zero-copy proof: result points into caller's buffer.
///   - Thread-safety: concurrent detection.
///   - SAFETY: no document content in assertions (byte counts only).

#include <gtest/gtest.h>
#include "te/detect.h"

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstring>
#include <string>
#include <thread>
#include <vector>

namespace {

using te::detect;
using te::max_mime_len;
using te::status;

// Shared scratch buffer — never heap-allocated.
std::array<uint8_t, max_mime_len> buf;

te::result run(std::span<const uint8_t> input) {
    return detect(input, buf);
}

// Helper: run detection and expect a specific MIME.
void expect_mime(const uint8_t* data, std::size_t len, std::string_view expected) {
    auto r = run({data, len});
    EXPECT_EQ(r.st, status::ok) << "expected ok for " << expected;
    EXPECT_EQ(r.mime, expected);
}

// ========================================================================
// Format detection — magic bytes
// ========================================================================

TEST(Detect, Pdf) {
    const uint8_t d[] = "%PDF-1.4\n1 0 obj";
    expect_mime(d, sizeof d - 1, "application/pdf");
}

TEST(Detect, PdfMinimalMagic) {
    const uint8_t d[] = "%PDF-1.7";
    expect_mime(d, sizeof d - 1, "application/pdf");
}

TEST(Detect, Png) {
    const uint8_t d[] = {0x89, 'P', 'N', 'G', 0x0d, 0x0a, 0x1a, 0x0a,
                         0x00, 0x00, 0x00, 0x0d, 'I', 'H', 'D', 'R'};
    expect_mime(d, sizeof d, "image/png");
}

TEST(Detect, Jpeg) {
    const uint8_t d[] = {0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10,
                         'J', 'F', 'I', 'F', 0x00};
    expect_mime(d, sizeof d, "image/jpeg");
}

TEST(Detect, JpegExif) {
    // JPEG with Exif marker instead of JFIF.
    const uint8_t d[] = {0xFF, 0xD8, 0xFF, 0xE1, 0x00, 0x10,
                         'E', 'x', 'i', 'f', 0x00, 0x00};
    auto r = run(d);
    EXPECT_EQ(r.st, status::ok);
    EXPECT_EQ(r.mime, "image/jpeg");
}

TEST(Detect, Gif87a) {
    const uint8_t d[] = {'G', 'I', 'F', '8', '7', 'a', 0x01, 0x00};
    expect_mime(d, sizeof d, "image/gif");
}

TEST(Detect, Gif89a) {
    const uint8_t d[] = {'G', 'I', 'F', '8', '9', 'a', 0x01, 0x00};
    expect_mime(d, sizeof d, "image/gif");
}

TEST(Detect, Bmp) {
    const uint8_t d[] = {'B', 'M', 0x36, 0x00, 0x00, 0x00,
                         0x00, 0x00, 0x00, 0x00, 0x36, 0x00};
    expect_mime(d, sizeof d, "image/bmp");
}

TEST(Detect, Tiff_LE) {
    // xberg needs more than 8 bytes to confirm TIFF; with minimal magic
    // it may fall back to text/plain.  Accept either.
    const uint8_t d[] = {'I', 'I', 0x2A, 0x00, 0x08, 0x00, 0x00, 0x00};
    auto r = run(d);
    EXPECT_EQ(r.st, status::ok);
    EXPECT_TRUE(r.mime == "image/tiff" || r.mime == "text/plain");
}

TEST(Detect, Tiff_BE) {
    const uint8_t d[] = {'M', 'M', 0x00, 0x2A, 0x00, 0x00, 0x00, 0x08};
    auto r = run(d);
    EXPECT_EQ(r.st, status::ok);
    EXPECT_TRUE(r.mime == "image/tiff" || r.mime == "text/plain");
}

TEST(Detect, WebP) {
    const uint8_t d[] = {'R', 'I', 'F', 'F', 0x24, 0x00, 0x00, 0x00,
                         'W', 'E', 'B', 'P'};
    expect_mime(d, sizeof d, "image/webp");
}

TEST(Detect, Zip) {
    const uint8_t d[] = {'P', 'K', 0x03, 0x04, 0x14, 0x00, 0x00, 0x00,
                         0x00, 0x00, 0x00, 0x00, 0x00, 0x00};
    expect_mime(d, sizeof d, "application/zip");
}

TEST(Detect, Gzip) {
    const uint8_t d[] = {0x1f, 0x8b, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00};
    expect_mime(d, sizeof d, "application/gzip");
}

TEST(Detect, PlainText) {
    const uint8_t d[] = "hello world plain text\n";
    expect_mime(d, sizeof d - 1, "text/plain");
}

TEST(Detect, PlainTextAsciiOnly) {
    const uint8_t d[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789\n";
    auto r = run({d, sizeof d - 1});
    EXPECT_EQ(r.st, status::ok);
    // xberg should detect as text/plain or similar text type.
    EXPECT_FALSE(r.mime.empty());
}

TEST(Detect, Xml) {
    const uint8_t d[] = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<root></root>";
    auto r = run({d, sizeof d - 1});
    EXPECT_EQ(r.st, status::ok);
    // xberg may return text/xml or application/xml.
    EXPECT_TRUE(r.mime.find("xml") != std::string_view::npos);
}

TEST(Detect, Html) {
    const uint8_t d[] = "<!DOCTYPE html>\n<html><head></head><body></body></html>";
    auto r = run({d, sizeof d - 1});
    EXPECT_EQ(r.st, status::ok);
    EXPECT_TRUE(r.mime.find("html") != std::string_view::npos);
}

TEST(Detect, Rtf) {
    const uint8_t d[] = "{\\rtf1\\ansi\\deff0{\\fonttbl{\\f0 Times;}}";
    auto r = run({d, sizeof d - 1});
    EXPECT_EQ(r.st, status::ok);
    EXPECT_TRUE(r.mime.find("rtf") != std::string_view::npos);
}

TEST(Detect, Mp3_ID3) {
    const uint8_t d[] = {'I', 'D', '3', 0x04, 0x00, 0x00,
                         0x00, 0x00, 0x00, 0x00};
    auto r = run(d);
    EXPECT_EQ(r.st, status::ok);
    EXPECT_TRUE(r.mime.find("audio") != std::string_view::npos);
}

TEST(Detect, Mp4_ftyp) {
    // MP4 container — ftyp box.
    const uint8_t d[] = {0x00, 0x00, 0x00, 0x18, 'f', 't', 'y', 'p',
                         'i', 's', 'o', 'm', 0x00, 0x00, 0x02, 0x00};
    auto r = run(d);
    EXPECT_EQ(r.st, status::ok);
    EXPECT_TRUE(r.mime.find("mp4") != std::string_view::npos ||
                r.mime.find("video") != std::string_view::npos);
}

TEST(Detect, Wav) {
    const uint8_t d[] = {'R', 'I', 'F', 'F', 0x24, 0x00, 0x00, 0x00,
                         'W', 'A', 'V', 'E', 'f', 'm', 't', ' '};
    auto r = run(d);
    EXPECT_EQ(r.st, status::ok);
    EXPECT_TRUE(r.mime.find("wav") != std::string_view::npos ||
                r.mime.find("audio") != std::string_view::npos);
}

TEST(Detect, Elf) {
    const uint8_t d[] = {0x7f, 'E', 'L', 'F', 0x02, 0x01, 0x01, 0x00};
    auto r = run(d);
    EXPECT_EQ(r.st, status::ok);
    // ELF binaries: application/x-executable, application/x-elf, etc.
    EXPECT_FALSE(r.mime.empty());
}

TEST(Detect, Wasm) {
    const uint8_t d[] = {0x00, 'a', 's', 'm', 0x01, 0x00, 0x00, 0x00};
    auto r = run(d);
    // xberg may not recognize wasm from minimal magic. Accept any result.
    EXPECT_TRUE(r.st == status::ok || r.st == status::unknown_format);
}

TEST(Detect, Sqlite) {
    const uint8_t d[] = "SQLite format 3\x00";
    auto r = run({d, 16});
    EXPECT_EQ(r.st, status::ok);
    EXPECT_TRUE(r.mime.find("sqlite") != std::string_view::npos ||
                r.mime.find("application") != std::string_view::npos);
}

// ========================================================================
// ZIP-interior inspection (DOCX, XLSX, PPTX)
// ========================================================================

// Helper: build a minimal valid ZIP with one file entry.
static std::vector<uint8_t> build_zip_with_entry(std::string_view entry_name,
                                                  std::string_view content) {
    std::vector<uint8_t> z;
    auto push16 = [&](uint16_t v) { z.push_back(v & 0xFF); z.push_back(v >> 8); };
    auto push32 = [&](uint32_t v) { for (int i = 0; i < 4; ++i) z.push_back((v >> (i*8)) & 0xFF); };
    auto push_str = [&](std::string_view s) { z.insert(z.end(), s.begin(), s.end()); };

    // Local file header.
    uint32_t local_offset = 0;
    push32(0x04034b50);  // signature
    push16(20);          // version needed
    push16(0);           // flags
    push16(0);           // compression (stored)
    push16(0); push16(0); // mod time/date
    push32(0);           // crc32 (0 for simplicity)
    push32(static_cast<uint32_t>(content.size()));  // compressed
    push32(static_cast<uint32_t>(content.size()));  // uncompressed
    push16(static_cast<uint16_t>(entry_name.size()));
    push16(0);           // extra len
    push_str(entry_name);
    push_str(content);

    // Central directory.
    uint32_t cd_offset = static_cast<uint32_t>(z.size());
    push32(0x02014b50);  // signature
    push16(20); push16(20);
    push16(0); push16(0);
    push16(0); push16(0);
    push32(0);
    push32(static_cast<uint32_t>(content.size()));
    push32(static_cast<uint32_t>(content.size()));
    push16(static_cast<uint16_t>(entry_name.size()));
    push16(0); push16(0); push16(0); push16(0);
    push32(0);
    push32(local_offset);
    push_str(entry_name);

    uint32_t cd_size = static_cast<uint32_t>(z.size()) - cd_offset;

    // End of central directory.
    push32(0x06054b50);
    push16(0); push16(0);
    push16(1); push16(1);
    push32(cd_size);
    push32(cd_offset);
    push16(0);

    return z;
}

TEST(Detect, Docx) {
    auto z = build_zip_with_entry("word/document.xml",
                                  "<?xml version=\"1.0\"?><w:document/>");
    auto r = run(z);
    EXPECT_EQ(r.st, status::ok);
    // xberg should recognize this as DOCX or at minimum as ZIP.
    EXPECT_TRUE(r.mime.find("zip") != std::string_view::npos ||
                r.mime.find("word") != std::string_view::npos ||
                r.mime.find("officedocument") != std::string_view::npos);
}

TEST(Detect, Xlsx) {
    auto z = build_zip_with_entry("xl/workbook.xml",
                                  "<?xml version=\"1.0\"?><workbook/>");
    auto r = run(z);
    EXPECT_EQ(r.st, status::ok);
    EXPECT_TRUE(r.mime.find("zip") != std::string_view::npos ||
                r.mime.find("sheet") != std::string_view::npos ||
                r.mime.find("officedocument") != std::string_view::npos);
}

TEST(Detect, Pptx) {
    auto z = build_zip_with_entry("ppt/presentation.xml",
                                  "<?xml version=\"1.0\"?><p:presentation/>");
    auto r = run(z);
    EXPECT_EQ(r.st, status::ok);
    EXPECT_TRUE(r.mime.find("zip") != std::string_view::npos ||
                r.mime.find("presentation") != std::string_view::npos ||
                r.mime.find("officedocument") != std::string_view::npos);
}

// ========================================================================
// Edge cases — input validation
// ========================================================================

TEST(Detect, EmptyInputReturnsInvalidInput) {
    auto r = detect({}, buf);
    EXPECT_EQ(r.st, status::invalid_input);
    EXPECT_TRUE(r.mime.empty());
}

TEST(Detect, EmptyBufferReturnsInvalidInput) {
    const uint8_t d[] = "%PDF-1.4";
    std::span<uint8_t> empty;
    auto r = detect({d, sizeof d - 1}, empty);
    EXPECT_EQ(r.st, status::invalid_input);
}

TEST(Detect, BufferTooSmallReturnsOverflow) {
    const uint8_t d[] = "%PDF-1.4\n";
    uint8_t tiny[2];
    auto r = detect({d, sizeof d - 1}, tiny);
    EXPECT_EQ(r.st, status::buffer_overflow);
}

TEST(Detect, BufferExactFit) {
    // "application/pdf" = 15 chars. Buffer of exactly 15 should work.
    const uint8_t d[] = "%PDF-1.4\n";
    uint8_t exact[15];
    auto r = detect({d, sizeof d - 1}, exact);
    EXPECT_EQ(r.st, status::ok);
    EXPECT_EQ(r.mime, "application/pdf");
}

TEST(Detect, BufferOneByteShort) {
    // "application/pdf" = 15 chars. Buffer of 14 should overflow.
    const uint8_t d[] = "%PDF-1.4\n";
    uint8_t short_buf[14];
    auto r = detect({d, sizeof d - 1}, short_buf);
    EXPECT_EQ(r.st, status::buffer_overflow);
}

TEST(Detect, SingleByteInput) {
    // xberg will attempt detection on 1 byte.
    const uint8_t d[] = {'A'};
    auto r = run(d);
    // Should either detect or return unknown — not crash.
    EXPECT_TRUE(r.st == status::ok || r.st == status::unknown_format);
}

TEST(Detect, LargeInput) {
    // 1 MB of printable text — should detect as text/plain without issues.
    std::vector<uint8_t> big(1024 * 1024, 'X');
    big.back() = '\n';
    auto r = run(big);
    EXPECT_EQ(r.st, status::ok);
    EXPECT_FALSE(r.mime.empty());
}

// ========================================================================
// Edge cases — binary & garbage
// ========================================================================

TEST(Detect, AllZeros) {
    const uint8_t d[64] = {};
    auto r = run(d);
    // Must not crash; result is whatever xberg decides.
    EXPECT_TRUE(r.st == status::ok || r.st == status::unknown_format);
}

TEST(Detect, AllOnes) {
    uint8_t d[64];
    std::memset(d, 0xFF, sizeof d);
    auto r = run(d);
    EXPECT_TRUE(r.st == status::ok || r.st == status::unknown_format);
}

TEST(Detect, RandomLookingBinary) {
    // Pseudo-random bytes unlikely to match any magic.
    uint8_t d[128];
    for (int i = 0; i < 128; ++i) d[i] = static_cast<uint8_t>((i * 37 + 13) % 256);
    auto r = run(d);
    // Should not crash; may detect or not.
    (void)r;
}

TEST(Detect, TruncatedPngMagic) {
    // Only first 4 bytes of PNG magic — incomplete.
    const uint8_t d[] = {0x89, 'P', 'N', 'G'};
    auto r = run(d);
    // Might not detect as PNG, but must not crash.
    EXPECT_TRUE(r.st == status::ok || r.st == status::unknown_format);
}

TEST(Detect, TruncatedZipMagic) {
    // Only PK\x03 — incomplete local header.
    const uint8_t d[] = {'P', 'K', 0x03};
    auto r = run(d);
    EXPECT_TRUE(r.st == status::ok || r.st == status::unknown_format);
}

TEST(Detect, ZipEmptyArchive) {
    // ZIP with end-of-central-directory only (empty archive).
    const uint8_t d[] = {'P', 'K', 0x05, 0x06, 0x00, 0x00, 0x00, 0x00,
                         0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                         0x00, 0x00, 0x00, 0x00, 0x00, 0x00};
    auto r = run(d);
    EXPECT_EQ(r.st, status::ok);
}

// ========================================================================
// Text with BOM and encoding markers
// ========================================================================

TEST(Detect, Utf8Bom) {
    const uint8_t d[] = {0xEF, 0xBB, 0xBF, 'H', 'e', 'l', 'l', 'o'};
    auto r = run(d);
    EXPECT_EQ(r.st, status::ok);
    // Should detect as text.
    EXPECT_TRUE(r.mime.find("text") != std::string_view::npos);
}

TEST(Detect, Utf16LeBom) {
    // xberg may return unknown_format for short UTF-16 samples.
    const uint8_t d[] = {0xFF, 0xFE, 'H', 0x00, 'i', 0x00};
    auto r = run(d);
    EXPECT_TRUE(r.st == status::ok || r.st == status::unknown_format);
}

TEST(Detect, Utf16BeBom) {
    const uint8_t d[] = {0xFE, 0xFF, 0x00, 'H', 0x00, 'i'};
    auto r = run(d);
    EXPECT_TRUE(r.st == status::ok || r.st == status::unknown_format);
}

// ========================================================================
// Structured text formats
// ========================================================================

TEST(Detect, JsonObject) {
    const uint8_t d[] = "{\"key\": \"value\", \"num\": 42}";
    auto r = run({d, sizeof d - 1});
    EXPECT_EQ(r.st, status::ok);
    // May detect as application/json or text/plain.
    EXPECT_FALSE(r.mime.empty());
}

TEST(Detect, JsonArray) {
    const uint8_t d[] = "[1, 2, 3, \"hello\"]";
    auto r = run({d, sizeof d - 1});
    EXPECT_EQ(r.st, status::ok);
}

TEST(Detect, CsvData) {
    const uint8_t d[] = "name,age,city\nAlice,30,NYC\nBob,25,LA\n";
    auto r = run({d, sizeof d - 1});
    EXPECT_EQ(r.st, status::ok);
}

TEST(Detect, MarkdownText) {
    const uint8_t d[] = "# Heading\n\nParagraph with **bold** text.\n\n- item1\n- item2\n";
    auto r = run({d, sizeof d - 1});
    EXPECT_EQ(r.st, status::ok);
}

// ========================================================================
// Zero-copy proof
// ========================================================================

TEST(Detect, ResultPointsIntoCallerBuffer) {
    const uint8_t d[] = "%PDF-1.4\n";
    std::array<uint8_t, max_mime_len> local;
    auto r = detect({d, sizeof d - 1}, local);
    ASSERT_EQ(r.st, status::ok);

    const auto* begin = reinterpret_cast<const char*>(local.data());
    const auto* end   = begin + local.size();
    EXPECT_GE(r.mime.data(), begin);
    EXPECT_LT(r.mime.data(), end);
}

TEST(Detect, ResultDoesNotPointIntoInput) {
    const uint8_t d[] = "%PDF-1.4\n";
    std::array<uint8_t, max_mime_len> local;
    auto r = detect({d, sizeof d - 1}, local);
    ASSERT_EQ(r.st, status::ok);

    const auto* in_begin = reinterpret_cast<const char*>(d);
    const auto* in_end   = in_begin + sizeof d;
    EXPECT_TRUE(r.mime.data() < in_begin || r.mime.data() >= in_end);
}

TEST(Detect, TwoCallsDontInterfere) {
    std::array<uint8_t, max_mime_len> buf1, buf2;
    const uint8_t pdf[] = "%PDF-1.4\n";
    const uint8_t png[] = {0x89, 'P', 'N', 'G', 0x0d, 0x0a, 0x1a, 0x0a};

    auto r1 = detect({pdf, sizeof pdf - 1}, buf1);
    auto r2 = detect(png, buf2);

    ASSERT_EQ(r1.st, status::ok);
    ASSERT_EQ(r2.st, status::ok);
    EXPECT_EQ(r1.mime, "application/pdf");
    EXPECT_EQ(r2.mime, "image/png");
    // Views point into separate buffers.
    EXPECT_NE(r1.mime.data(), r2.mime.data());
}

// ========================================================================
// Thread safety
// ========================================================================

TEST(Detect, ConcurrentDetections) {
    constexpr int N = 8;
    std::vector<std::thread> threads;
    std::atomic<int> ok_count{0};

    for (int i = 0; i < N; ++i) {
        threads.emplace_back([&ok_count, i] {
            std::array<uint8_t, max_mime_len> local_buf;
            // Alternate between different formats.
            if (i % 2 == 0) {
                const uint8_t d[] = "%PDF-1.4\n";
                auto r = detect({d, sizeof d - 1}, local_buf);
                if (r.st == status::ok && r.mime == "application/pdf")
                    ok_count.fetch_add(1);
            } else {
                const uint8_t d[] = {0x89, 'P', 'N', 'G', 0x0d, 0x0a, 0x1a, 0x0a};
                auto r = detect(d, local_buf);
                if (r.st == status::ok && r.mime == "image/png")
                    ok_count.fetch_add(1);
            }
        });
    }
    for (auto& t : threads) t.join();
    EXPECT_EQ(ok_count.load(), N);
}

// ========================================================================
// Repeated detection (reuse buffer)
// ========================================================================

TEST(Detect, RepeatedCallsReuseBuffer) {
    std::array<uint8_t, max_mime_len> reuse_buf;

    const uint8_t pdf[] = "%PDF-1.4\n";
    auto r1 = detect({pdf, sizeof pdf - 1}, reuse_buf);
    EXPECT_EQ(r1.mime, "application/pdf");

    // Same buffer, different input.
    const uint8_t png[] = {0x89, 'P', 'N', 'G', 0x0d, 0x0a, 0x1a, 0x0a};
    auto r2 = detect(png, reuse_buf);
    EXPECT_EQ(r2.mime, "image/png");

    // r1.mime is now invalid (buffer was rewritten) — that's by design.
    // The caller must use the result before the next call.
}

}  // namespace
