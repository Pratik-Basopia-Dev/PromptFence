// Every test-only byte builder: the small buffer helpers and the in-memory ZIP
// writer that the walker suites forge inputs with.
//
// Test-only, and the one place in the tree allowed to allocate freely. The
// library never writes a zip and never opens a file; build_zip() exists so a
// malformed archive can be constructed byte-exactly without a fixture on disk.
#ifndef TE_DETECT_TEST_FIXTURES_H
#define TE_DETECT_TEST_FIXTURES_H

#include <cstddef>
#include <cstdint>
#include <initializer_list>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace te::detect::test {

// --- Byte buffers --------------------------------------------------------

/// bytes_of({0x89, 'P', 'N', 'G'}) — ints are truncated to a byte.
std::vector<std::byte> bytes_of(std::initializer_list<int> vals);

/// bytes_of("%PDF-1.7") — the string's bytes, without a NUL terminator.
std::vector<std::byte> bytes_of(std::string_view s);

/// Concatenate, so a fixture can be built from a signature plus filler.
std::vector<std::byte> concat(std::initializer_list<std::vector<std::byte>> parts);

/// `n` copies of `fill`, for padding a buffer out to an offset.
std::vector<std::byte> repeat(std::byte fill, std::size_t n);

inline std::span<const std::byte> span_of(const std::vector<std::byte>& v) noexcept {
  return {v.data(), v.size()};
}

// --- ZIP construction ----------------------------------------------------

struct ZipMember {
  std::string   name;
  std::string   content;
  std::uint16_t method = 0;  ///< 0 = STORED. The walker never decompresses.
  std::uint16_t flags = 0;   ///< bit 0 set marks the entry encrypted.
  // Default member initializers, not bare declarations: without them
  // -Wmissing-field-initializers (an error here) forces every call site to write
  // `, "", ""` even when it cares about neither field.
  std::string   extra{};     ///< Extra field data (rarely used).
  std::string   comment{};   ///< Entry comment (rarely used).
};

/// STORED-only archive: local headers, central directory, EOCD. CRC-32 is
/// written as zero because the walker never validates it; if that ever changes,
/// this helper must grow a real CRC and the test that relies on it will say so.
std::vector<std::byte> build_zip(const std::vector<ZipMember>& members);

/// Same, with `comment` appended after the EOCD and its length field set.
/// Exercises the comment-length validation of an EOCD candidate.
std::vector<std::byte> build_zip_with_eocd_comment(const std::vector<ZipMember>& members,
                                                   const std::string& comment);

/// Overwrite the little-endian u32 at `offset`. Used to forge malformed inputs.
void corrupt_u32(std::vector<std::byte>& buf, std::size_t offset, std::uint32_t value);

/// Overwrite the little-endian u16 at `offset`.
void corrupt_u16(std::vector<std::byte>& buf, std::size_t offset, std::uint16_t value);

/// Build a minimal Zip64 archive. Writes a Zip64 EOCD, locator, and 32-bit EOCD
/// with saturated fields to exercise the Zip64 resolution path.
std::vector<std::byte> build_zip64(const std::vector<ZipMember>& members);

}  // namespace te::detect::test

#endif  // TE_DETECT_TEST_FIXTURES_H
