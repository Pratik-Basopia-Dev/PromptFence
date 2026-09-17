// A minimal, in-memory ZIP writer for tests. Test-only: the library itself
// never writes a zip, and never opens a file.
#ifndef TE_DETECT_TEST_ZIP_BUILDER_H
#define TE_DETECT_TEST_ZIP_BUILDER_H

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace te::detect::test {

struct ZipMember {
  std::string   name;
  std::string   content;
  std::uint16_t method = 0;  ///< 0 = STORED. The walker never decompresses.
  std::uint16_t flags = 0;   ///< bit 0 set marks the entry encrypted.
  std::string   extra;       ///< Extra field data (rarely used).
  std::string   comment;     ///< Entry comment (rarely used).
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

#endif  // TE_DETECT_TEST_ZIP_BUILDER_H
