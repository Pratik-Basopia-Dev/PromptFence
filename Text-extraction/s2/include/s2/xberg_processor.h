/// @file xberg_processor.h
/// @brief Wraps xberg extraction for a single request.
///
/// Takes a byte span + MIME from shared memory, calls xberg, returns
/// extracted UTF-8 text.  Stateless — safe to call from multiple workers.

#ifndef S2_XBERG_PROCESSOR_H
#define S2_XBERG_PROCESSOR_H

#include <cstdint>
#include <span>
#include <string>
#include <string_view>

namespace s2 {

struct extraction_result {
    bool        ok;
    std::string content;     ///< Extracted UTF-8 text (moved out, not copied).
    std::string mime_type;   ///< Confirmed MIME type from xberg.
    int32_t     error_code;  ///< xberg error code on failure.
};

/// Process one extraction request.
///
/// @param bytes     Raw file content in shared memory (read in place).
/// @param mime      MIME type string.
/// @param filename  Optional filename hint (nullptr if absent).
/// @param config_json  xberg ExtractionConfig as JSON.
/// @return Extraction result with content or error.
extraction_result xberg_process(std::span<const uint8_t> bytes,
                                std::string_view mime,
                                const char* filename,
                                const std::string& config_json) noexcept;

}  // namespace s2

#endif  // S2_XBERG_PROCESSOR_H
