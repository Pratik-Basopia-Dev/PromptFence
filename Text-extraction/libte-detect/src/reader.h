// The one place in libte-detect that indexes a buffer.
//
// Every ZIP field read goes through Reader, which confines out-of-bounds reads
// to this header. Two properties are load-bearing:
//
//   * Range checks are overflow-safe. A hostile central-directory entry can
//     declare a name length of 2^32-1; `offset + count <= size()` wraps and
//     admits it. The check here subtracts instead, so it cannot wrap.
//
//   * `ok` is sticky. A failed read returns zero AND clears `ok`, and no later
//     read ever sets it back to true. A dozen adjacent header fields can
//     therefore be read with one check at the end, and a forgotten check
//     cannot turn a truncated header into a plausible answer.
//
// Integers are little-endian by construction: ZIP is defined little-endian
// (APPNOTE §4.4) irrespective of host byte order, and assembling values from
// individual bytes is correct on either endianness with no conditional code.
#ifndef TE_DETECT_READER_H
#define TE_DETECT_READER_H

#include <cstddef>
#include <cstdint>
#include <span>
#include <string_view>

namespace te::detect::internal {

class Reader {
 public:
  static constexpr std::size_t kNpos = static_cast<std::size_t>(-1);

  explicit constexpr Reader(std::span<const std::byte> buf) noexcept : buf_(buf) {}

  [[nodiscard]] constexpr std::size_t size() const noexcept { return buf_.size(); }

  /// True when [offset, offset+count) lies within the buffer. Overflow-safe.
  [[nodiscard]] constexpr bool has(std::size_t offset, std::size_t count) const noexcept {
    // Written as a subtraction so that neither operand can wrap: offset alone is
    // compared first, then the remaining space is compared against count.
    return offset <= buf_.size() && count <= buf_.size() - offset;
  }

  [[nodiscard]] constexpr std::uint8_t u8(std::size_t offset, bool& ok) const noexcept {
    if (!has(offset, 1)) { ok = false; return 0; }
    return static_cast<std::uint8_t>(buf_[offset]);
  }

  [[nodiscard]] constexpr std::uint16_t u16(std::size_t offset, bool& ok) const noexcept {
    if (!has(offset, 2)) { ok = false; return 0; }
    return static_cast<std::uint16_t>(static_cast<unsigned>(raw(offset)) |
                                      (static_cast<unsigned>(raw(offset + 1)) << 8U));
  }

  [[nodiscard]] constexpr std::uint32_t u32(std::size_t offset, bool& ok) const noexcept {
    if (!has(offset, 4)) { ok = false; return 0; }
    std::uint32_t v = 0;
    for (std::size_t i = 0; i < 4; ++i) {
      v |= static_cast<std::uint32_t>(raw(offset + i)) << (8U * i);
    }
    return v;
  }

  [[nodiscard]] constexpr std::uint64_t u64(std::size_t offset, bool& ok) const noexcept {
    if (!has(offset, 8)) { ok = false; return 0; }
    std::uint64_t v = 0;
    for (std::size_t i = 0; i < 8; ++i) {
      v |= static_cast<std::uint64_t>(raw(offset + i)) << (8U * i);
    }
    return v;
  }

  [[nodiscard]] constexpr std::span<const std::byte> bytes(std::size_t offset,
                                                           std::size_t count,
                                                           bool& ok) const noexcept {
    if (!has(offset, count)) { ok = false; return {}; }
    return buf_.subspan(offset, count);
  }

  /// A view of `count` raw bytes as characters. Used for ZIP entry names, which
  /// APPNOTE defines as bytes; no transcoding is performed or implied.
  [[nodiscard]] std::string_view chars(std::size_t offset, std::size_t count,
                                       bool& ok) const noexcept {
    if (!has(offset, count)) { ok = false; return {}; }
    return {reinterpret_cast<const char*>(buf_.data()) + offset, count};
  }

  /// Byte-compare `pattern` at `offset`. Out of range is false, not a failure:
  /// callers use this to test candidates, and a short buffer simply does not match.
  [[nodiscard]] constexpr bool matches(std::size_t offset,
                                       std::span<const std::byte> pattern) const noexcept {
    if (!has(offset, pattern.size())) return false;
    for (std::size_t i = 0; i < pattern.size(); ++i) {
      if (buf_[offset + i] != pattern[i]) return false;
    }
    return true;
  }

  /// Last offset at which `pattern` occurs, searching only the final
  /// `search_limit` bytes of the buffer. kNpos when absent. An empty pattern is
  /// never found, so callers cannot accidentally "locate" a zero-length marker.
  [[nodiscard]] constexpr std::size_t rfind(std::span<const std::byte> pattern,
                                            std::size_t search_limit) const noexcept {
    if (pattern.empty() || pattern.size() > buf_.size() || search_limit == 0) {
      return kNpos;
    }
    // Last offset at which the pattern can still fit.
    const std::size_t highest = buf_.size() - pattern.size();
    // Clamp the window, taking care that buf_.size() - search_limit cannot wrap.
    const std::size_t lowest =
        search_limit >= buf_.size() ? 0 : buf_.size() - search_limit;
    for (std::size_t off = highest + 1; off-- > lowest;) {
      if (matches(off, pattern)) return off;
    }
    return kNpos;
  }

 private:
  [[nodiscard]] constexpr std::uint8_t raw(std::size_t i) const noexcept {
    return static_cast<std::uint8_t>(buf_[i]);
  }

  std::span<const std::byte> buf_;
};

}  // namespace te::detect::internal

#endif  // TE_DETECT_READER_H
