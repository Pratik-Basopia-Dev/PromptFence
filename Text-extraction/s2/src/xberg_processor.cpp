/// @file xberg_processor.cpp
/// @brief Xberg extraction for a single request.
///
/// Follows the official xberg-ffi README pattern:
///   config_from_json → extract_input_from_bytes → extract →
///   extraction_result_results → free.

#include "s2/xberg_processor.h"
#include "te/log.h"

#include <cstring>

// Forward-declare xberg C FFI functions (avoid including xberg.h directly
// due to C++ incompatibility with its enum/typedef pattern).
using XBERGAlefHandle = void*;
extern "C" {
XBERGAlefHandle xberg_extract_input_from_bytes(const uint8_t* bytes,
                                               uintptr_t bytes_len,
                                               const char* mime_type,
                                               const char* filename);
void            xberg_extract_input_free(XBERGAlefHandle handle);
XBERGAlefHandle xberg_extraction_config_from_json(const char* json);
void            xberg_extraction_config_free(XBERGAlefHandle handle);
XBERGAlefHandle xberg_extract(XBERGAlefHandle input, XBERGAlefHandle config);
char*           xberg_extraction_result_results(XBERGAlefHandle handle);
void            xberg_extraction_result_free(XBERGAlefHandle handle);
void            xberg_free_string(char* ptr);
int32_t         xberg_last_error_code(void);
}

namespace s2 {

// Lightweight JSON field extraction — same as libte-extract.
static std::string_view json_string_field(std::string_view json,
                                          std::string_view key) noexcept {
    char needle[300];
    if (key.size() + 4 > sizeof needle) return {};
    needle[0] = '"';
    std::memcpy(needle + 1, key.data(), key.size());
    needle[key.size() + 1] = '"';
    needle[key.size() + 2] = ':';
    needle[key.size() + 3] = '"';
    needle[key.size() + 4] = '\0';

    auto pos = json.find(std::string_view(needle, key.size() + 4));
    if (pos == std::string_view::npos) return {};
    auto val_start = pos + key.size() + 4;
    auto i = val_start;
    while (i < json.size()) {
        if (json[i] == '"' && (i == 0 || json[i - 1] != '\\')) break;
        ++i;
    }
    if (i >= json.size()) return {};
    return json.substr(val_start, i - val_start);
}

extraction_result xberg_process(std::span<const uint8_t> bytes,
                                std::string_view mime,
                                const char* filename,
                                const std::string& config_json) noexcept {
    if (bytes.empty() || mime.empty()) {
        return {false, {}, {}, -1};
    }

    // NUL-terminate MIME for the C API.
    char mime_buf[256];
    if (mime.size() >= sizeof mime_buf) {
        return {false, {}, {}, -1};
    }
    std::memcpy(mime_buf, mime.data(), mime.size());
    mime_buf[mime.size()] = '\0';

    // Build config.
    auto cfg = xberg_extraction_config_from_json(config_json.c_str());
    if (!cfg) {
        TE_LOG_ERROR("xberg_process: config failed code={}", xberg_last_error_code());
        return {false, {}, {}, xberg_last_error_code()};
    }

    // Build input.
    auto input = xberg_extract_input_from_bytes(
        bytes.data(), bytes.size(), mime_buf, filename);
    if (!input) {
        int32_t ec = xberg_last_error_code();
        TE_LOG_ERROR("xberg_process: input rejected mime={} code={}", mime, ec);
        xberg_extraction_config_free(cfg);
        return {false, {}, {}, ec};
    }

    // Extract.
    auto result = xberg_extract(input, cfg);
    xberg_extract_input_free(input);
    xberg_extraction_config_free(cfg);

    if (!result) {
        int32_t ec = xberg_last_error_code();
        TE_LOG_ERROR("xberg_process: extract failed code={}", ec);
        return {false, {}, {}, ec};
    }

    // Get results JSON array.
    char* results_json = xberg_extraction_result_results(result);
    xberg_extraction_result_free(result);

    if (!results_json) {
        return {false, {}, {}, xberg_last_error_code()};
    }

    // Parse content and mime_type.
    std::string_view json_sv(results_json);
    auto content_sv = json_string_field(json_sv, "content");
    auto mime_sv    = json_string_field(json_sv, "mime_type");

    extraction_result er{
        true,
        std::string(content_sv),
        std::string(mime_sv),
        0
    };

    xberg_free_string(results_json);
    return er;
}

}  // namespace s2
