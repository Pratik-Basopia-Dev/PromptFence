/// @file detect.cpp
/// @brief Implementation of te::detect() — thin bridge to xberg's C FFI.
///
/// This file is the only translation unit that touches the FFI boundary.
/// It forwards the caller's byte span and scratch buffer straight to
/// xberg_detect_mime_type() (from libxberg_detect_ffi.a) and maps the
/// integer return code to te::status.
///
/// No heap allocation.  No internal state.  Thread-safe (xberg's
/// detect_mime_type_from_bytes is a pure function).

#include "te/detect.h"
#include "te/log.h"
#include "xberg_detect.h"   // xberg_detect_mime_type (C FFI)

namespace te {

result detect(std::span<const uint8_t> bytes,
              std::span<uint8_t> out) noexcept {
    if (bytes.empty() || out.empty()) {
        TE_LOG_WARN("detect called with empty input or buffer");
        return {status::invalid_input, {}};
    }

    const int32_t n = xberg_detect_mime_type(
        bytes.data(), bytes.size(),
        out.data(),   out.size());

    if (n > 0) {
        std::string_view mime(reinterpret_cast<const char*>(out.data()),
                              static_cast<std::size_t>(n));
        TE_LOG_DEBUG("detect ok bytes={} mime={}", bytes.size(), mime);
        return {status::ok, mime};
    }

    TE_LOG_WARN("detect failed bytes={} code={}", bytes.size(), n);
    return {static_cast<status>(n), {}};
}

}  // namespace te
