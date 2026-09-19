/// @file extract.h
/// @brief Public API for libte-extract — text extraction backed by xberg.
///
/// Usage:
/// @code
///   #include "te/extract.h"
///
///   // File bytes already in memory (e.g. shared-memory region from S1).
///   std::span<const uint8_t> file_bytes = ...;
///   std::string_view mime = "application/pdf";  // from te::detect()
///
///   te::extract_result r = te::extract(file_bytes, mime);
///   if (r.st == te::extract_status::ok) {
///       // r.doc owns xberg's allocations; views are valid for its lifetime.
///       std::string_view text = r.doc.content();
///       std::string_view type = r.doc.mime_type();
///   }
///   // r.doc destructor frees xberg handles — no manual cleanup.
/// @endcode
///
/// Design:
///   - RAII: extracted_document owns all xberg handles and strings.
///   - Zero-copy on our side: content()/mime_type() return views into
///     xberg's JSON allocation — no copy until the caller chooses to.
///   - The input byte span is read in place by xberg (not copied by us).
///   - Config is built from JSON with safe defaults: use_cache=false,
///     security_limits applied, no URL ingestion.
///   - Thread-safe: no shared mutable state.

#ifndef TE_EXTRACT_H
#define TE_EXTRACT_H

#include <cstddef>
#include <cstdint>
#include <span>
#include <string_view>
#include <utility>

namespace te {

/// Extraction outcome.
enum class extract_status : int32_t {
    ok              =  0,   ///< Extraction succeeded.
    invalid_input   = -1,   ///< Null/empty bytes or empty MIME.
    input_rejected  = -2,   ///< xberg rejected the input (bad MIME, etc.).
    extract_failed  = -3,   ///< xberg extraction returned null.
    config_failed   = -4,   ///< Failed to build extraction config.
};

// Forward-declare so extracted_document can friend it.
struct extract_result;

/// RAII wrapper around an xberg ExtractionResult.
///
/// Owns the result handle and the JSON string.  content()/mime_type()
/// return views into the JSON — valid for the lifetime of this object.
/// Move-only.
class extracted_document {
public:
    extracted_document() noexcept = default;
    ~extracted_document() noexcept;

    extracted_document(extracted_document&& o) noexcept;
    extracted_document& operator=(extracted_document&& o) noexcept;

    extracted_document(const extracted_document&) = delete;
    extracted_document& operator=(const extracted_document&) = delete;

    /// Extracted text content.  View into xberg's JSON allocation.
    [[nodiscard]] std::string_view content() const noexcept;

    /// Detected/confirmed MIME type.  View into xberg's JSON allocation.
    [[nodiscard]] std::string_view mime_type() const noexcept;

    /// Whether this document holds a valid extraction.
    [[nodiscard]] explicit operator bool() const noexcept { return doc_ != 0; }

private:
    friend extract_result extract(std::span<const uint8_t> bytes,
                                  std::string_view mime,
                                  const char* filename) noexcept;

    uintptr_t        doc_          = 0;        // ExtractionResult handle
    char*            content_      = nullptr;   // owns the full JSON string
    std::string_view content_view_;             // view into content_ (text)
    std::string_view mime_view_;                // view into content_ (mime)
};

/// Extraction result.
struct extract_result {
    extract_status     st;
    extracted_document doc;     ///< Valid only when st == ok.
    int32_t            error_code = 0;  ///< xberg error code on failure.
};

/// Extract text from raw file bytes.
///
/// @param bytes  Raw file content (read in place by xberg, not copied by us).
/// @param mime   MIME type string (from te::detect()).  Must not be empty.
/// @param filename  Optional filename hint (may be nullptr).
/// @return       Status and an extracted_document (RAII, move-only).
[[nodiscard]] extract_result extract(std::span<const uint8_t> bytes,
                                     std::string_view mime,
                                     const char* filename = nullptr) noexcept;

}  // namespace te

#endif  // TE_EXTRACT_H
