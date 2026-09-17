// Byte-buffer builders shared by every suite. Test-only.
#ifndef TE_DETECT_TEST_FIXTURES_H
#define TE_DETECT_TEST_FIXTURES_H

#include <cstddef>
#include <initializer_list>
#include <span>
#include <string_view>
#include <vector>

namespace te::detect::test {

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

}  // namespace te::detect::test

#endif  // TE_DETECT_TEST_FIXTURES_H
