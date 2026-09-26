/// @file extract.cpp
/// @brief Implementation of te::extract() — wraps xberg's C FFI extraction.
///
/// This is the only translation unit that touches xberg extraction APIs.
/// It builds a safe config (use_cache=false, security_limits applied),
/// calls xberg_extract(), and wraps the result in an RAII document.
///
/// xberg_extract() returns an ExtractionResult whose `results` field is
/// a JSON array of ExtractedDocument objects.  For a single-input call
/// the array has exactly one element.  We retrieve the JSON and parse
/// content/mime_type with lightweight string scanning (no JSON library
/// dependency) — the full document JSON is kept alive for the views.
///
/// No shared mutable state.  Thread-safe.

#include "te/extract.h"
#include "te/log.h"

#include <cstring>

// Forward-declare only the xberg C FFI functions we use.
// Follows the official example at crates/xberg-ffi/README.md.
using XBERGAlefHandle = uint64_t;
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

namespace te {

// -- Safe extraction config (JSON) ------------------------------------------
// Overrides from xberg defaults:
//   use_cache: false          — never persist extracted text to disk
//   cache_namespace: null     — no cache namespace
//   cache_ttl_secs: null      — no cache TTL
//   extraction_timeout_secs: 30  — tighter than xberg's 600s default
//   disable_ocr: false        — OCR enabled (xberg auto-detects when needed)
//   ocr_strategy.mode: "auto" — let xberg decide when to OCR
static constexpr const char* kSafeConfig = R"json({
  "use_cache": false,
  "cache_namespace": null,
  "cache_ttl_secs": null,
  "extraction_timeout_secs": 30,
  "disable_ocr": false,
  "ocr_strategy": {"mode": "auto"}
})json";

// ---------------------------------------------------------------------------
// Lightweight JSON field extraction — no dependency on a JSON library.
// Works for the known shape of xberg's ExtractionResult JSON.
// ---------------------------------------------------------------------------

// Find `"key":"value"` in JSON and return the value (unescaped simple strings).
// Returns empty string_view if not found.
static std::string_view json_string_field(std::string_view json,
                                          std::string_view key) noexcept {
    // Search for "key":"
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
    // Find closing quote (handle \" escapes).
    auto i = val_start;
    while (i < json.size()) {
        if (json[i] == '"' && (i == 0 || json[i - 1] != '\\')) break;
        ++i;
    }
    if (i >= json.size()) return {};
    return json.substr(val_start, i - val_start);
}

// Find `"content":"..."` — the content field may be large and is always
// the first field in the results[0] object.
static std::string_view json_content_field(std::string_view json) noexcept {
    return json_string_field(json, "content");
}

static std::string_view json_mime_field(std::string_view json) noexcept {
    return json_string_field(json, "mime_type");
}

// ---------------------------------------------------------------------------
// extracted_document
// ---------------------------------------------------------------------------

extracted_document::~extracted_document() noexcept {
    if (content_) xberg_free_string(content_);
    // mime_ points into content_ (the full JSON), not a separate alloc.
    // doc_ is the ExtractionResult handle.
    if (doc_) xberg_extraction_result_free(reinterpret_cast<void*>(doc_));
}

extracted_document::extracted_document(extracted_document&& o) noexcept
    : doc_(o.doc_), content_(o.content_),
      content_view_(o.content_view_), mime_view_(o.mime_view_) {
    o.doc_          = 0;
    o.content_      = nullptr;
    o.content_view_ = {};
    o.mime_view_    = {};
}

extracted_document& extracted_document::operator=(extracted_document&& o) noexcept {
    if (this != &o) {
        if (content_) xberg_free_string(content_);
        if (doc_) xberg_extraction_result_free(reinterpret_cast<void*>(doc_));
        doc_          = o.doc_;
        content_      = o.content_;
        content_view_ = o.content_view_;
        mime_view_    = o.mime_view_;
        o.doc_          = 0;
        o.content_      = nullptr;
        o.content_view_ = {};
        o.mime_view_    = {};
    }
    return *this;
}

std::string_view extracted_document::content() const noexcept {
    return content_ ? content_view_ : std::string_view{};
}

std::string_view extracted_document::mime_type() const noexcept {
    return content_ ? mime_view_ : std::string_view{};
}

// ---------------------------------------------------------------------------
// extract()
// ---------------------------------------------------------------------------

extract_result extract(std::span<const uint8_t> bytes,
                       std::string_view mime,
                       const char* filename) noexcept {
    if (bytes.empty() || mime.empty()) {
        TE_LOG_WARN("extract called with empty bytes or mime");
        return {extract_status::invalid_input, {}, 0};
    }

    // MIME must be NUL-terminated for the C API.
    char mime_buf[256];
    if (mime.size() >= sizeof mime_buf) {
        TE_LOG_WARN("extract: mime too long len={}", mime.size());
        return {extract_status::invalid_input, {}, 0};
    }
    std::memcpy(mime_buf, mime.data(), mime.size());
    mime_buf[mime.size()] = '\0';

    TE_LOG_DEBUG("extract start bytes={} mime={}", bytes.size(), mime);

    // Build config from safe JSON.
    auto cfg = xberg_extraction_config_from_json(kSafeConfig);
    if (!cfg) {
        int32_t ec = xberg_last_error_code();
        TE_LOG_ERROR("extract: config creation failed code={}", ec);
        return {extract_status::config_failed, {}, ec};
    }

    // Build input — xberg reads bytes in place.
    auto input = xberg_extract_input_from_bytes(
        bytes.data(), bytes.size(), mime_buf, filename);

    if (!input) {
        int32_t ec = xberg_last_error_code();
        TE_LOG_ERROR("extract: input rejected mime={} code={}", mime, ec);
        xberg_extraction_config_free(cfg);
        return {extract_status::input_rejected, {}, ec};
    }

    // Extract.
    auto result_handle = xberg_extract(input, cfg);
    xberg_extract_input_free(input);    // per official example
    xberg_extraction_config_free(cfg);

    if (!result_handle) {
        int32_t ec = xberg_last_error_code();
        TE_LOG_ERROR("extract: xberg_extract failed mime={} code={}", mime, ec);
        return {extract_status::extract_failed, {}, ec};
    }

    // Get just the results JSON array — lighter than the full result JSON.
    char* json = xberg_extraction_result_results(result_handle);
    if (!json) {
        int32_t ec = xberg_last_error_code();
        TE_LOG_ERROR("extract: result_results returned null code={}", ec);
        xberg_extraction_result_free(result_handle);
        return {extract_status::extract_failed, {}, ec};
    }

    // Parse content and mime_type from the results JSON array.
    std::string_view json_sv(json);
    auto content_sv = json_content_field(json_sv);
    auto mime_sv    = json_mime_field(json_sv);

    // If content field was not found or empty, treat as extraction failure.
    if (content_sv.empty() && mime_sv.empty()) {
        TE_LOG_WARN("extract: JSON parsing found no content or mime");
        xberg_free_string(json);
        xberg_extraction_result_free(result_handle);
        return {extract_status::extract_failed, {}, 0};
    }

    TE_LOG_DEBUG("extract ok mime={} content_len={}", mime_sv, content_sv.size());

    // Build RAII document.
    extracted_document doc;
    doc.doc_          = reinterpret_cast<uintptr_t>(result_handle);
    doc.content_      = json;        // owns the results JSON string
    doc.content_view_ = content_sv;  // view into json
    doc.mime_view_    = mime_sv;     // view into json

    return {extract_status::ok, std::move(doc), 0};
}

}  // namespace te
