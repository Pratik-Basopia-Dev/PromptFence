/// @file xberg_processor.h
/// @brief Xberg extraction for a single request.
///
/// All format handling — PDF, OOXML, ZIP and the rest of Xberg's format set,
/// including recursing into archives and concatenating their members — happens
/// inside Xberg.  S2 contributes no parsing of its own; it hands Xberg the bytes
/// and the MIME type S1 resolved, and copies the text back out.

#ifndef S2_XBERG_PROCESSOR_H
#define S2_XBERG_PROCESSOR_H

#include "s2/request.h"

#include <cstdint>
#include <span>
#include <string>
#include <string_view>

namespace s2 {

struct extraction_result {
    te_status   status = te_status::extract_failed;
    std::string content;     ///< Extracted UTF-8 text.
    std::string metadata;    ///< JSON object: everything from the result except content.
    int32_t     error_code = 0;  ///< Xberg error code, 0 on success.

    [[nodiscard]] bool ok() const noexcept { return status == te_status::passed; }
};

/// Owns one Xberg ExtractionConfig handle.
///
/// Building the config parses JSON and allocates inside Xberg, so it is done
/// once per worker rather than once per request.  Each worker owns its own
/// session, which keeps the handle single-threaded without needing to know
/// whether Xberg's handle registry tolerates sharing.
class xberg_session {
public:
    /// Builds and validates the config.  Throws std::runtime_error with Xberg's
    /// own message when the JSON is not a valid ExtractionConfig — which is how
    /// a bad config becomes a startup failure instead of a per-request failure.
    explicit xberg_session(const std::string& config_json);
    ~xberg_session();

    xberg_session(const xberg_session&) = delete;
    xberg_session& operator=(const xberg_session&) = delete;
    xberg_session(xberg_session&&) = delete;
    xberg_session& operator=(xberg_session&&) = delete;

    /// Extract text from bytes read in place out of shared memory.
    ///
    /// @param bytes    File content.  Xberg copies it into its own buffer.
    /// @param mime     MIME type resolved by S1; authoritative, not sniffed here.
    /// @param filename Optional filename hint, or an empty view.
    [[nodiscard]] extraction_result extract(std::span<const uint8_t> bytes,
                                            std::string_view mime,
                                            std::string_view filename);

private:
    uint64_t config_ = 0;  ///< XBERGAlefHandle; 0 is Xberg's null sentinel.
};

namespace detail {

/// Decode a JSON string body (the bytes between the quotes, escapes intact)
/// into raw UTF-8.  Exposed for testing.
std::string json_unescape(std::string_view raw);

/// Pull `content`, `mime_type`, and metadata out of element 0 of Xberg's
/// `results` array.
///
/// `metadata_json` receives the raw `metadata` JSON object from the result
/// (format info, OCR status, page count, etc.).  Other top-level fields
/// (tables, counts, quality_score) are not included — only the `metadata` key.
///
/// Only keys at the top level of that element are considered, so neither a
/// nested `"content"` key nor the characters `"content":"` appearing inside a
/// document's own text can be mistaken for the field.  Exposed for testing.
bool parse_first_result(std::string_view json,
                        std::string& content,
                        std::string& mime_type,
                        std::string& metadata_json);

/// Convenience overload — discards metadata.
inline bool parse_first_result(std::string_view json,
                               std::string& content,
                               std::string& mime_type) {
    std::string meta;
    return parse_first_result(json, content, mime_type, meta);
}

}  // namespace detail

}  // namespace s2

#endif  // S2_XBERG_PROCESSOR_H
