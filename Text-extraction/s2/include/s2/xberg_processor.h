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
#include <cstdio>
#include <span>
#include <string>
#include <string_view>

namespace s2 {

struct extraction_result {
    te_status   status = te_status::extract_failed;
    std::string content;     ///< Extracted UTF-8 text (empty when streaming to file).
    std::string metadata;    ///< JSON object: the result minus content, published
                             ///< as <id>.meta.json for S3.
    uint64_t    content_size = 0; ///< Bytes of content written (set in both modes).
    int32_t     error_code = 0;   ///< Xberg error code, 0 on success.
    bool        partial = false;  ///< True if content was truncated (fwrite failure during stream).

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

    /// Extract text from bytes read in place out of shared memory, buffering the
    /// content into result.content.
    ///
    /// TEST-ONLY.  No production path calls this — workers use extract_to_file(),
    /// which streams straight to disk and never materialises the text.  It is kept
    /// because the extraction tests built on it are real coverage, not because
    /// anything ships through it; do not add a production caller without deciding
    /// that buffering the whole document in memory is acceptable there.
    ///
    /// @param bytes    File content.  Xberg copies it into its own buffer.
    /// @param mime     MIME type detected by te::detect().
    /// @param filename Optional filename hint, or an empty view.
    [[nodiscard]] extraction_result extract(std::span<const uint8_t> bytes,
                                            std::string_view mime,
                                            std::string_view filename);

    /// Extract text and stream content directly to a file.
    /// Eliminates the intermediate std::string copy — the unescaped content
    /// is written directly from xberg's JSON buffer to the FILE*.
    /// result.content stays empty; result.content_size has bytes written.
    ///
    /// @param content_out  Open FILE* to write unescaped content to.
    ///                     Caller owns the handle (open before, close after).
    [[nodiscard]] extraction_result extract_to_file(std::span<const uint8_t> bytes,
                                                     std::string_view mime,
                                                     std::string_view filename,
                                                     std::FILE* content_out);

private:
    uint64_t config_ = 0;  ///< XBERGAlefHandle; 0 is Xberg's null sentinel.
};

namespace detail {

/// Decode a JSON string body (the bytes between the quotes, escapes intact)
/// into raw UTF-8.  Exposed for testing.
std::string json_unescape(std::string_view raw);

struct unescape_file_result {
    std::size_t bytes_written = 0;
    bool        partial = false;  ///< True if fwrite failed mid-stream (data truncated).
};

/// Streaming variant: unescape a JSON string body directly to a FILE*.
///
/// Buffers through a 256 KB per-thread buffer and never allocates.  The buffer
/// is thread_local rather than a local array because 256 KB does not belong on a
/// worker's stack; the function does not recurse, so one per thread is enough.
/// If fwrite fails, sets partial=true and stops writing.  Exposed for testing.
unescape_file_result json_unescape_to_file(std::string_view raw, std::FILE* out);

/// Pull `content` and `mime_type` out of element 0 of Xberg's `results` array.
///
/// Only keys at the top level of that element are considered, so neither a
/// nested `"content"` key nor the characters `"content":"` appearing inside a
/// document's own text can be mistaken for the field.  Exposed for testing.
bool parse_first_result(std::string_view json,
                        std::string& content,
                        std::string& mime_type);

/// Streaming variant: content is written directly to `content_out` via
/// json_unescape_to_file().  `content_size` receives bytes written.
/// `partial` is set to true if the write was truncated.
///
/// Takes a NUL-terminated pointer rather than a std::string_view on purpose.
/// Xberg's `results` accessor returns a `char*` with no length, so a
/// string_view parameter made the implicit conversion run strlen over a buffer
/// that can be hundreds of megabytes just to recover a bound the scanner then
/// walked again.  Every bounds question the scanner asks is "is this the end",
/// which the terminator answers in the one pass it already makes.
bool parse_first_result_to_file(const char* json,
                                std::FILE* content_out,
                                std::size_t& content_size,
                                bool& partial,
                                std::string& metadata);

}  // namespace detail

}  // namespace s2

#endif  // S2_XBERG_PROCESSOR_H
