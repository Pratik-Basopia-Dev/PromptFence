/// @file xberg_processor.cpp
/// @brief Xberg extraction for a single request.
///
/// Xberg's generated header (xberg.h) cannot be included from C++: cbindgen
/// emits `enum XBERGAlefFfiErrorCode {...}` followed by
/// `typedef int32_t XBERGAlefFfiErrorCode`, which is valid C and a conflicting
/// declaration in C++.  The symbols used here are therefore declared by hand,
/// and tests/test_xberg_abi.c includes the real header to assert that these
/// declarations still match it.

#include "s2/xberg_processor.h"
#include "te/log.h"

#include <chrono>
#include <cstring>
#include <stdexcept>

// Mirrors `typedef uint64_t XBERGAlefHandle` in xberg.h.  A handle is an opaque
// index, not an address: 0 is the null sentinel and values are packed
// generation/slot pairs, so it must not be declared as a pointer type.
using XBERGAlefHandle = uint64_t;

extern "C" {
XBERGAlefHandle xberg_extraction_config_from_json(const char* json);
int32_t         xberg_extraction_config_validate(XBERGAlefHandle handle);
void            xberg_extraction_config_free(XBERGAlefHandle handle);
XBERGAlefHandle xberg_extract_input_from_bytes(const uint8_t* bytes,
                                               uintptr_t bytes_len,
                                               const char* mime_type,
                                               const char* filename);
void            xberg_extract_input_free(XBERGAlefHandle handle);
XBERGAlefHandle xberg_extract(XBERGAlefHandle input, XBERGAlefHandle config);
char*           xberg_extraction_result_results(XBERGAlefHandle handle);
void            xberg_extraction_result_free(XBERGAlefHandle handle);
void            xberg_free_string(char* ptr);
int32_t         xberg_last_error_code(void);
const char*     xberg_last_error_context(void);
}

namespace s2 {
namespace {

// Xberg error codes we can map to a specific outcome (see XBERGAlefFfiErrorCode
// in xberg.h).  Anything else is reported as a generic extraction failure.
constexpr int32_t kXbergUnsupportedFormat = 1010;
constexpr int32_t kXbergTimeout           = 1014;
constexpr int32_t kXbergSecurity          = 1016;

te_status status_for(int32_t code) noexcept {
    switch (code) {
        case kXbergUnsupportedFormat: return te_status::unsupported_format;
        case kXbergTimeout:           return te_status::timeout;
        case kXbergSecurity:          return te_status::limit_exceeded;
        default:                      return te_status::extract_failed;
    }
}

/// Read the thread-local error immediately after the failing call, with no
/// intervening FFI call that could overwrite it.
int32_t last_error() noexcept { return xberg_last_error_code(); }

void append_utf8(std::string& out, uint32_t cp) {
    if (cp <= 0x7F) {
        out.push_back(static_cast<char>(cp));
    } else if (cp <= 0x7FF) {
        out.push_back(static_cast<char>(0xC0 | (cp >> 6)));
        out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
    } else if (cp <= 0xFFFF) {
        out.push_back(static_cast<char>(0xE0 | (cp >> 12)));
        out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
        out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
    } else {
        out.push_back(static_cast<char>(0xF0 | (cp >> 18)));
        out.push_back(static_cast<char>(0x80 | ((cp >> 12) & 0x3F)));
        out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
        out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
    }
}

bool hex4(std::string_view s, std::size_t at, uint32_t& out) noexcept {
    if (at + 4 > s.size()) return false;
    uint32_t v = 0;
    for (std::size_t i = at; i < at + 4; ++i) {
        const unsigned char c = static_cast<unsigned char>(s[i]);
        uint32_t d;
        if (c >= '0' && c <= '9')      d = static_cast<uint32_t>(c - '0');
        else if (c >= 'a' && c <= 'f') d = static_cast<uint32_t>(c - 'a' + 10);
        else if (c >= 'A' && c <= 'F') d = static_cast<uint32_t>(c - 'A' + 10);
        else return false;
        v = (v << 4) | d;
    }
    out = v;
    return true;
}

// -- Scanner sources ---------------------------------------------------------
//
// The scanner below is written against a source rather than a std::string_view
// because the two callers know the extent of the buffer in different ways, and
// one of them cannot afford to be asked for a length.  Xberg's `results`
// accessor returns a `char*` and the ABI has no length-returning variant, so a
// string_view parameter made the implicit conversion call strlen over a buffer
// that can be hundreds of megabytes purely to recover a bound the scanner then
// re-walked.  Every bounds question the scanner asks is "is position i the end",
// which a terminator answers as it goes — one pass instead of two.

/// Length-delimited source: the extent is already known.
struct span_source {
    const char* p;
    std::size_t n;

    [[nodiscard]] bool at_end(std::size_t i) const noexcept { return i >= n; }
    [[nodiscard]] char at(std::size_t i) const noexcept { return p[i]; }
    [[nodiscard]] std::string_view slice(std::size_t b, std::size_t e) const noexcept {
        return {p + b, e - b};
    }
};

/// NUL-terminated source: the extent is discovered as the scan proceeds and is
/// never measured separately.
struct zstring_source {
    const char* p;

    [[nodiscard]] bool at_end(std::size_t i) const noexcept { return p[i] == '\0'; }
    [[nodiscard]] char at(std::size_t i) const noexcept { return p[i]; }
    [[nodiscard]] std::string_view slice(std::size_t b, std::size_t e) const noexcept {
        return {p + b, e - b};
    }
};

/// Find the end of the JSON string whose opening quote is at @p i.
/// On success @p i is advanced past the closing quote and [body_begin, body_end)
/// spans the still-escaped contents.
template <class Src>
bool scan_string(const Src& s, std::size_t& i,
                 std::size_t& body_begin, std::size_t& body_end) noexcept {
    if (s.at_end(i) || s.at(i) != '"') return false;
    ++i;
    body_begin = i;
    while (!s.at_end(i)) {
        const char c = s.at(i);
        if (c == '\\') {
            // Consume the escape as a unit; this is what makes a trailing
            // backslash (`"...\\"`) terminate correctly instead of swallowing
            // the closing quote and leaking JSON structure into the output.
            // The escaped byte is checked for the end first, because stepping
            // two past the terminator would leave a NUL-terminated source
            // reading memory it does not own.
            if (s.at_end(i + 1)) return false;
            i += 2;
            continue;
        }
        if (c == '"') {
            body_end = i;
            ++i;
            return true;
        }
        ++i;
    }
    return false;
}

template <class Src>
void skip_ws(const Src& s, std::size_t& i) noexcept {
    while (!s.at_end(i) &&
           (s.at(i) == ' ' || s.at(i) == '\t' || s.at(i) == '\n' || s.at(i) == '\r'))
        ++i;
}

/// Advance past one complete JSON value starting at @p i.
template <class Src>
bool skip_value(const Src& s, std::size_t& i) noexcept {
    skip_ws(s, i);
    if (s.at_end(i)) return false;

    const char c = s.at(i);
    if (c == '"') {
        std::size_t b = 0, e = 0;
        return scan_string(s, i, b, e);
    }
    if (c == '{' || c == '[') {
        // Track nesting without interpreting the contents, skipping strings so a
        // brace inside a string cannot unbalance the count.
        int depth = 0;
        while (!s.at_end(i)) {
            const char d = s.at(i);
            if (d == '"') {
                std::size_t b = 0, e = 0;
                if (!scan_string(s, i, b, e)) return false;
                continue;
            }
            if (d == '{' || d == '[') ++depth;
            else if (d == '}' || d == ']') {
                --depth;
                ++i;
                if (depth == 0) return true;
                continue;
            }
            ++i;
        }
        return false;
    }
    // Number, true, false or null: run to the next structural character.
    while (!s.at_end(i) && s.at(i) != ',' && s.at(i) != '}' && s.at(i) != ']') ++i;
    return true;
}

}  // namespace

namespace detail {

std::string json_unescape(std::string_view raw) {
    std::string out;
    out.reserve(raw.size());
    for (std::size_t i = 0; i < raw.size();) {
        // Extracted text is overwhelmingly long runs with no backslash in them,
        // so the search for the next escape goes to memchr and the run is copied
        // in one block.  The per-byte loop this replaces carried a dependency on
        // the output position through every iteration, which kept it scalar.
        const char* const from = raw.data() + i;
        const char* const next =
            static_cast<const char*>(std::memchr(from, '\\', raw.size() - i));
        const std::size_t run =
            next ? static_cast<std::size_t>(next - from) : raw.size() - i;
        out.append(from, run);
        i += run;
        if (next == nullptr) break;

        // i now sits on the backslash.
        if (i + 1 >= raw.size()) break;  // Truncated escape: drop it.
        const char e = raw[i + 1];
        i += 2;
        switch (e) {
            case '"':  out.push_back('"');  break;
            case '\\': out.push_back('\\'); break;
            case '/':  out.push_back('/');  break;
            case 'b':  out.push_back('\b'); break;
            case 'f':  out.push_back('\f'); break;
            case 'n':  out.push_back('\n'); break;
            case 'r':  out.push_back('\r'); break;
            case 't':  out.push_back('\t'); break;
            case 'u': {
                uint32_t cp = 0;
                if (!hex4(raw, i, cp)) break;
                i += 4;
                // Combine a surrogate pair when the low half follows.
                if (cp >= 0xD800 && cp <= 0xDBFF &&
                    i + 6 <= raw.size() && raw[i] == '\\' && raw[i + 1] == 'u') {
                    uint32_t lo = 0;
                    if (hex4(raw, i + 2, lo) && lo >= 0xDC00 && lo <= 0xDFFF) {
                        cp = 0x10000 + ((cp - 0xD800) << 10) + (lo - 0xDC00);
                        i += 6;
                    }
                }
                // A lone surrogate is not encodable; substitute U+FFFD so the
                // output stays well-formed UTF-8.
                if (cp >= 0xD800 && cp <= 0xDFFF) cp = 0xFFFD;
                append_utf8(out, cp);
                break;
            }
            default: out.push_back(e); break;  // Unknown escape: keep literally.
        }
    }
    return out;
}

bool parse_first_result(std::string_view j,
                        std::string& content,
                        std::string& mime_type) {
    const span_source s{j.data(), j.size()};
    std::size_t i = 0;
    skip_ws(s, i);
    if (s.at_end(i) || s.at(i) != '[') return false;
    ++i;
    skip_ws(s, i);
    if (s.at_end(i) || s.at(i) != '{') return false;
    ++i;

    bool found_content = false;

    while (!s.at_end(i)) {
        skip_ws(s, i);
        if (!s.at_end(i) && s.at(i) == '}') break;
        if (!s.at_end(i) && s.at(i) == ',') { ++i; continue; }

        std::size_t kb = 0, ke = 0;
        if (!scan_string(s, i, kb, ke)) return false;
        const std::string_view key = s.slice(kb, ke);

        skip_ws(s, i);
        if (s.at_end(i) || s.at(i) != ':') return false;
        ++i;
        skip_ws(s, i);

        if (key == "content") {
            if (!s.at_end(i) && s.at(i) == '"') {
                std::size_t vb = 0, ve = 0;
                if (!scan_string(s, i, vb, ve)) return false;
                content = json_unescape(s.slice(vb, ve));
                found_content = true;
            } else {
                if (!skip_value(s, i)) return false;
                found_content = true;
            }
            continue;
        }

        if (key == "mime_type" && !s.at_end(i) && s.at(i) == '"') {
            std::size_t vb = 0, ve = 0;
            if (!scan_string(s, i, vb, ve)) return false;
            mime_type = json_unescape(s.slice(vb, ve));
            continue;
        }

        // Every other key (metadata, pages, uris, tables, counts, ...) is
        // skipped without being materialised.
        if (!skip_value(s, i)) return false;
    }
    return found_content;
}

unescape_file_result json_unescape_to_file(std::string_view raw, std::FILE* out) {
    // 4096 was the worst possible size: it matches st_blksize on tmpfs, so glibc
    // gave the FILE* a buffer of exactly the same size and every fwrite became
    // one write(2) plus a full memcpy — an extra copy for no batching at all.
    // 256 KB is large enough that a 12 MB extraction makes ~48 write calls
    // instead of 3,072, and small enough to stay out of the way of the page
    // cache.  It lives in thread_local storage because it is far too large for a
    // worker's stack and this function does not recurse, so one per thread is
    // exactly enough.
    constexpr std::size_t kBufSize = 256 * 1024;
    thread_local char buf[kBufSize];
    std::size_t buf_pos = 0;
    std::size_t total = 0;
    bool error = false;

    auto flush = [&] {
        if (buf_pos > 0 && !error) {
            if (std::fwrite(buf, 1, buf_pos, out) != buf_pos) {
                error = true;
            } else {
                // Only bytes the kernel accepted are counted.  This used to sit
                // outside the branch, so a short write reported an output_size
                // for bytes that were never on disk.
                total += buf_pos;
            }
            buf_pos = 0;
        }
    };
    auto emit = [&](char c) {
        if (error) return;
        buf[buf_pos++] = c;
        if (buf_pos == kBufSize) flush();
    };
    /// Copy a whole escape-free run.
    auto emit_run = [&](const char* p, std::size_t n) {
        if (error) return;
        // A run at least as long as the buffer goes straight to fwrite: staging
        // it would add a memcpy and buy no batching, since the write would be
        // the same size either way.
        if (n >= kBufSize) {
            flush();
            if (error) return;
            if (std::fwrite(p, 1, n, out) != n) { error = true; return; }
            total += n;
            return;
        }
        if (buf_pos + n > kBufSize) flush();
        if (error) return;
        std::memcpy(buf + buf_pos, p, n);
        buf_pos += n;
    };
    auto emit_utf8 = [&](uint32_t cp) {
        if (cp <= 0x7F) {
            emit(static_cast<char>(cp));
        } else if (cp <= 0x7FF) {
            emit(static_cast<char>(0xC0 | (cp >> 6)));
            emit(static_cast<char>(0x80 | (cp & 0x3F)));
        } else if (cp <= 0xFFFF) {
            emit(static_cast<char>(0xE0 | (cp >> 12)));
            emit(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
            emit(static_cast<char>(0x80 | (cp & 0x3F)));
        } else {
            emit(static_cast<char>(0xF0 | (cp >> 18)));
            emit(static_cast<char>(0x80 | ((cp >> 12) & 0x3F)));
            emit(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
            emit(static_cast<char>(0x80 | (cp & 0x3F)));
        }
    };

    for (std::size_t i = 0; i < raw.size();) {
        // See json_unescape: memchr finds the next escape and the run between
        // escapes is copied in one block instead of one conditional and one
        // store per byte.
        const char* const from = raw.data() + i;
        const char* const next =
            static_cast<const char*>(std::memchr(from, '\\', raw.size() - i));
        const std::size_t run =
            next ? static_cast<std::size_t>(next - from) : raw.size() - i;
        emit_run(from, run);
        i += run;
        if (next == nullptr) break;

        // i now sits on the backslash.
        if (i + 1 >= raw.size()) break;
        const char e = raw[i + 1];
        i += 2;
        switch (e) {
            case '"':  emit('"');  break;
            case '\\': emit('\\'); break;
            case '/':  emit('/');  break;
            case 'b':  emit('\b'); break;
            case 'f':  emit('\f'); break;
            case 'n':  emit('\n'); break;
            case 'r':  emit('\r'); break;
            case 't':  emit('\t'); break;
            case 'u': {
                uint32_t cp = 0;
                if (!hex4(raw, i, cp)) break;
                i += 4;
                if (cp >= 0xD800 && cp <= 0xDBFF &&
                    i + 6 <= raw.size() && raw[i] == '\\' && raw[i + 1] == 'u') {
                    uint32_t lo = 0;
                    if (hex4(raw, i + 2, lo) && lo >= 0xDC00 && lo <= 0xDFFF) {
                        cp = 0x10000 + ((cp - 0xD800) << 10) + (lo - 0xDC00);
                        i += 6;
                    }
                }
                if (cp >= 0xD800 && cp <= 0xDFFF) cp = 0xFFFD;
                emit_utf8(cp);
                break;
            }
            default: emit(e); break;
        }
    }
    flush();
    return {total, error};
}

bool parse_first_result_to_file(const char* j,
                                std::FILE* content_out,
                                std::size_t& content_size,
                                bool& partial,
                                std::string& metadata) {
    const zstring_source s{j};
    std::size_t i = 0;
    partial = false;
    metadata.clear();
    skip_ws(s, i);
    if (s.at_end(i) || s.at(i) != '[') return false;
    ++i;
    skip_ws(s, i);
    if (s.at_end(i) || s.at(i) != '{') return false;
    ++i;

    bool found_content = false;
    content_size = 0;

    while (!s.at_end(i)) {
        skip_ws(s, i);
        if (!s.at_end(i) && s.at(i) == '}') break;
        if (!s.at_end(i) && s.at(i) == ',') { ++i; continue; }

        std::size_t kb = 0, ke = 0;
        if (!scan_string(s, i, kb, ke)) return false;
        const std::string_view key = s.slice(kb, ke);

        skip_ws(s, i);
        if (s.at_end(i) || s.at(i) != ':') return false;
        ++i;
        skip_ws(s, i);

        if (key == "content") {
            if (!s.at_end(i) && s.at(i) == '"') {
                std::size_t vb = 0, ve = 0;
                if (!scan_string(s, i, vb, ve)) return false;
                const auto uf = json_unescape_to_file(s.slice(vb, ve), content_out);
                content_size = uf.bytes_written;
                partial = uf.partial;
                found_content = true;
            } else {
                if (!skip_value(s, i)) return false;
                found_content = true;
            }
            continue;
        }

        // metadata is captured, not skipped: it is published as <id>.meta.json for
        // S3, which reads S2's output directory directly.  This is the one field
        // besides content that has to be materialised.
        if (key == "metadata") {
            const std::size_t vb = i;
            if (!skip_value(s, i)) return false;
            metadata = s.slice(vb, i);
            continue;
        }

        // mime_type is skipped rather than unescaped: the worker uses the MIME
        // te::detect resolved from the bytes and extraction_result has no MIME
        // field, so unescaping it would allocate for a value nobody reads.
        if (!skip_value(s, i)) return false;
    }
    return found_content;
}

}  // namespace detail

xberg_session::xberg_session(const std::string& config_json) {
    config_ = xberg_extraction_config_from_json(config_json.c_str());
    if (config_ == 0) {
        // Xberg rejects unknown fields, so its message names the offending key.
        const char* ctx = xberg_last_error_context();
        throw std::runtime_error(
            std::string("invalid xberg configuration: ") + (ctx ? ctx : "unknown"));
    }
    if (xberg_extraction_config_validate(config_) != 0) {
        const char* ctx = xberg_last_error_context();
        xberg_extraction_config_free(config_);
        config_ = 0;
        throw std::runtime_error(
            std::string("xberg configuration failed validation: ") + (ctx ? ctx : "unknown"));
    }
}

xberg_session::~xberg_session() {
    if (config_ != 0) xberg_extraction_config_free(config_);
}

extraction_result xberg_session::extract(std::span<const uint8_t> bytes,
                                         std::string_view mime,
                                         std::string_view filename) {
    extraction_result r;

    if (bytes.empty() || mime.empty()) {
        r.status = te_status::invalid_descriptor;
        return r;
    }

    // The C API needs NUL-terminated strings; both are short and bounded, so
    // they go on the stack rather than through an allocation per request.
    char mime_buf[256];
    if (mime.size() >= sizeof mime_buf) {
        r.status = te_status::invalid_descriptor;
        return r;
    }
    std::memcpy(mime_buf, mime.data(), mime.size());
    mime_buf[mime.size()] = '\0';

    char name_buf[1024];
    const char* name_ptr = nullptr;
    if (!filename.empty() && filename.size() < sizeof name_buf) {
        std::memcpy(name_buf, filename.data(), filename.size());
        name_buf[filename.size()] = '\0';
        name_ptr = name_buf;
    }

    const XBERGAlefHandle input = xberg_extract_input_from_bytes(
        bytes.data(), bytes.size(), mime_buf, name_ptr);
    if (input == 0) {
        r.error_code = last_error();
        r.status     = status_for(r.error_code);
        return r;
    }

    const XBERGAlefHandle result = xberg_extract(input, config_);
    if (result == 0) {
        r.error_code = last_error();
        xberg_extract_input_free(input);
        r.status = status_for(r.error_code);
        return r;
    }
    xberg_extract_input_free(input);

    // `results` is the only way out of an ExtractionResult in this ABI: there is
    // no accessor returning an ExtractedDocument handle from a result, so the
    // JSON array is parsed rather than avoided.
    char* results = xberg_extraction_result_results(result);
    if (results == nullptr) {
        r.error_code = last_error();
        xberg_extraction_result_free(result);
        r.status = status_for(r.error_code);
        return r;
    }

    // This path keeps the mime_type out-param because it is the shape the
    // non-streaming helper is tested against; it is not on the per-request path,
    // which is extract_to_file below.
    std::string mime_out;
    const bool parsed = detail::parse_first_result(results, r.content, mime_out);

    xberg_free_string(results);
    xberg_extraction_result_free(result);

    if (!parsed) {
        r.status = te_status::extract_failed;
        return r;
    }
    r.content_size = r.content.size();
    r.status = te_status::passed;
    return r;
}

extraction_result xberg_session::extract_to_file(std::span<const uint8_t> bytes,
                                                  std::string_view mime,
                                                  std::string_view filename,
                                                  std::FILE* content_out) {
    using clock = std::chrono::steady_clock;
    extraction_result r;

    if (bytes.empty() || mime.empty() || content_out == nullptr) {
        r.status = te_status::invalid_descriptor;
        return r;
    }

    char mime_buf[256];
    if (mime.size() >= sizeof mime_buf) {
        r.status = te_status::invalid_descriptor;
        return r;
    }
    std::memcpy(mime_buf, mime.data(), mime.size());
    mime_buf[mime.size()] = '\0';

    char name_buf[1024];
    const char* name_ptr = nullptr;
    if (!filename.empty() && filename.size() < sizeof name_buf) {
        std::memcpy(name_buf, filename.data(), filename.size());
        name_buf[filename.size()] = '\0';
        name_ptr = name_buf;
    }

    const auto t0 = clock::now();

    const XBERGAlefHandle input = xberg_extract_input_from_bytes(
        bytes.data(), bytes.size(), mime_buf, name_ptr);

    const auto t1 = clock::now();

    if (input == 0) {
        r.error_code = last_error();
        r.status     = status_for(r.error_code);
        return r;
    }

    const XBERGAlefHandle result = xberg_extract(input, config_);

    const auto t2 = clock::now();

    if (result == 0) {
        r.error_code = last_error();
        xberg_extract_input_free(input);
        r.status = status_for(r.error_code);
        return r;
    }
    xberg_extract_input_free(input);

    char* results = xberg_extraction_result_results(result);

    const auto t4 = clock::now();

    if (results == nullptr) {
        r.error_code = last_error();
        xberg_extraction_result_free(result);
        r.status = status_for(r.error_code);
        return r;
    }

    // Stream content directly to the file — no intermediate std::string, and
    // `results` is handed over as the pointer xberg returned so nothing measures
    // its length before the scanner walks it.
    std::size_t content_size = 0;
    bool write_partial = false;
    const bool parsed = detail::parse_first_result_to_file(
        results, content_out, content_size, write_partial, r.metadata);

    const auto t5 = clock::now();

    xberg_free_string(results);
    xberg_extraction_result_free(result);

    const auto t6 = clock::now();

    auto ms = [](auto a, auto b) {
        return std::chrono::duration_cast<std::chrono::milliseconds>(b - a).count();
    };
    TE_LOG_INFO("extract_to_file timing: "
                "input_from_bytes={}ms xberg_extract={}ms input_free+result_results={}ms "
                "parse+stream={}ms free={}ms total={}ms bytes={}",
                ms(t0, t1), ms(t1, t2), ms(t2, t4),
                ms(t4, t5), ms(t5, t6), ms(t0, t6), bytes.size());

    if (!parsed) {
        r.status = te_status::extract_failed;
        return r;
    }
    r.partial = write_partial;
    r.content_size = content_size;
    r.status = te_status::passed;
    return r;
}

}  // namespace s2
