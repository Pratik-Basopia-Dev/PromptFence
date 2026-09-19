#ifndef TE_DETECT_H
#define TE_DETECT_H

/// @file detect.h
/// @brief Public API for libte-detect — zero-copy MIME detection backed by xberg.
///
/// Usage:
/// @code
///   #include "te/detect.h"
///   #include <array>
///
///   // File bytes already in memory (e.g. shared-memory region from S1).
///   std::span<const uint8_t> file_bytes = ...;
///
///   // Stack-allocated scratch buffer — no heap needed.
///   std::array<uint8_t, te::max_mime_len> buf;
///
///   te::result r = te::detect(file_bytes, buf);
///   if (r.st == te::status::ok) {
///       // r.mime is a string_view pointing into buf — zero-copy.
///       // Valid as long as buf is alive.  Example: "application/pdf"
///       use(r.mime);
///   }
/// @endcode
///
/// Design:
///   - No heap allocation on any path.
///   - Input bytes are read in place (never copied).
///   - Output MIME string is written into the caller's buffer.
///   - Returned string_view points into that buffer — no copy.
///   - Pass the complete file for reliable detection; xberg does not
///     distinguish "not enough data" from "unknown format."

#include <cstddef>
#include <cstdint>
#include <span>
#include <string_view>

namespace te {

/// Detection outcome (matches xberg-detect-ffi return codes).
enum class status : int32_t {
    ok              =  0,   ///< MIME detected; @c mime is valid.
    invalid_input   = -1,   ///< Null/empty input or output buffer.
    unknown_format  = -2,   ///< xberg could not determine the type.
    buffer_overflow = -3,   ///< Output buffer too small.
    internal_error  = -4,   ///< Panic caught at the Rust FFI boundary.
};

/// Detection result.  @c mime is a view into the caller's scratch buffer —
/// valid only while that buffer is alive.  Zero heap allocation.
struct result {
    status           st;
    std::string_view mime;   ///< Empty on error.
};

/// Maximum MIME string length xberg can produce.  256 bytes is always enough.
inline constexpr std::size_t max_mime_len = 256;

/// Detect MIME type from raw file bytes.
///
/// Zero-copy: @p bytes is read in place (never copied), the MIME string
/// is written directly into @p out, and the returned @c result::mime is
/// a view into @p out.  No heap allocation, no locking.
///
/// @param bytes  Raw file content (read-only, not copied).
/// @param out    Caller-owned scratch buffer.  @c max_mime_len suffices.
/// @return       Status and a view into @p out (empty on error).
[[nodiscard]] result detect(std::span<const uint8_t> bytes,
                            std::span<uint8_t> out) noexcept;

}  // namespace te

#endif  // TE_DETECT_H
