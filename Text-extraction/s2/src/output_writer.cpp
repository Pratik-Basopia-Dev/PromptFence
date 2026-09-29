/// @file output_writer.cpp
/// @brief Writes extraction output to disk (tmpfs for RAM speed).
///
/// One file per request:
///   <request_id>.txt        — extracted UTF-8 text (content only)

#include "s2/output_writer.h"
#include "te/log.h"

#include <cerrno>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <stdexcept>
#include <string_view>
#include <system_error>

namespace s2 {
namespace {

/// Size of the stdio buffer attached to each streaming output file.
///
/// Without setvbuf glibc sizes the buffer to st_blksize, which is 4096 on
/// tmpfs: a 256 KB fwrite from json_unescape_to_file is then chopped into 64
/// write(2) calls, and the stdio buffer still costs a full memcpy on the way —
/// so the small buffer bought an extra copy and no batching.  At this size a
/// 12 MB extraction makes ~48 write calls instead of 3,072.
constexpr std::size_t kStdioBufSize = 256 * 1024;

/// Longest name suffix build_path() can append: the separator, a 20-digit
/// request id, ".txt.part", and the NUL.
constexpr std::size_t kMaxNameLen = sizeof("/18446744073709551615.txt.part");

}  // namespace

output_writer::output_writer(const output_config& cfg)
    : dir_(cfg.disk_dir) {
    if (dir_.empty())
        throw std::runtime_error("output.directory is required");

    // Checked once here so build_path() can be infallible and allocation-free
    // on every request that follows.
    if (dir_.size() + kMaxNameLen > kPathMax)
        throw std::runtime_error("output.directory is too long for an output path: '" +
                                 dir_ + "'");

    std::error_code ec;
    std::filesystem::create_directories(dir_, ec);
    if (ec && !std::filesystem::is_directory(dir_))
        throw std::runtime_error("cannot create output directory '" +
                                 dir_ + "': " + ec.message());

    TE_LOG_INFO("output_writer: dir={}", dir_);
}

void output_writer::build_path(char* buf, uint64_t id, const char* suffix) const noexcept {
    // snprintf into a caller-owned stack buffer replaces std::to_string plus
    // std::filesystem::path composition plus .string() — around twenty small
    // heap allocations per request purely to name files whose shape is fixed.
    // Truncation is impossible: the constructor proved dir_ leaves room.
    std::snprintf(buf, kPathMax, "%s/%llu%s", dir_.c_str(),
                  static_cast<unsigned long long>(id), suffix);
}

// -- Atomic file write: .part → fwrite → fclose → rename ---------------------

/// Open @p path for binary writing.
///
/// MSVC deprecates std::fopen and the build is /W4 /WX, so on Windows the
/// sanctioned spelling is fopen_s.  Wrapped here rather than defining
/// _CRT_SECURE_NO_WARNINGS, which would switch the same class of warning off for
/// every other call in the translation unit.
static std::FILE* open_for_write(const char* path) noexcept {
#ifdef _MSC_VER
    std::FILE* f = nullptr;
    if (::fopen_s(&f, path, "wb") != 0) return nullptr;
    return f;
#else
    return std::fopen(path, "wb");
#endif
}

/// fclose() flushes, and reports a failed flush in its own return value, so the
/// fflush that used to sit here distinguished nothing and has been removed.
static bool write_file_atomic(const char* final_path,
                              const char* part_path,
                              std::string_view data) {
    std::FILE* f = open_for_write(part_path);
    if (!f) return false;

    bool ok = true;
    if (!data.empty())
        ok = std::fwrite(data.data(), 1, data.size(), f) == data.size();
    if (std::fclose(f) != 0) ok = false;

    if (!ok) {
        std::error_code ec;
        std::filesystem::remove(part_path, ec);
        return false;
    }

    std::error_code ec;
    std::filesystem::rename(part_path, final_path, ec);
    if (ec) {
        std::filesystem::remove(part_path, ec);
        return false;
    }
    return true;
}

// -- write(): pre-unescaped content (non-streaming path) ---------------------

output_writer::write_result output_writer::write(uint64_t request_id,
                                                 std::string_view content,
                                                 std::string_view metadata) {
    char final_path[kPathMax];
    char part_path[kPathMax];
    build_path(final_path, request_id, ".txt");
    build_path(part_path, request_id, ".txt.part");

    if (!write_file_atomic(final_path, part_path, content)) {
        TE_LOG_ERROR("output_writer: content write failed for request {}",
                     request_id);
        return {0, te_status::output_failed};
    }

    if (!write_metadata(request_id, metadata)) {
        return {0, te_status::output_failed};
    }

    return {content.size(), te_status::passed};
}

/// Write <id>.meta.json next to the content.  Separate from the content write so
/// both paths publish the pair the same way, and so a metadata failure is
/// reported rather than leaving a content file with no companion.
bool output_writer::write_metadata(uint64_t request_id,
                                  std::string_view metadata) noexcept {
    char meta_final[kPathMax];
    char meta_part[kPathMax];
    build_path(meta_final, request_id, ".meta.json");
    build_path(meta_part, request_id, ".meta.json.part");

    if (!write_file_atomic(meta_final, meta_part, metadata)) {
        TE_LOG_ERROR("output_writer: metadata write failed for request {}",
                     request_id);
        return false;
    }
    return true;
}

// -- Streaming path: open → caller writes via FILE* → commit -----------------

std::FILE* output_writer::open_content(uint64_t request_id) {
    char part_path[kPathMax];
    build_path(part_path, request_id, ".txt.part");

    std::FILE* f = open_for_write(part_path);
    if (!f) return nullptr;

    // A setvbuf buffer has to outlive the FILE*, so a local array would dangle,
    // and 256 KB is far too much to put on a worker's stack anyway.  One buffer
    // per thread is correct because a thread closes its content file before
    // opening the next (see the contract on this function), and it means the
    // storage is paid for once per worker rather than once per request.
    thread_local char stdio_buf[kStdioBufSize];
    if (std::setvbuf(f, stdio_buf, _IOFBF, kStdioBufSize) != 0)
        TE_LOG_WARN("output_writer: setvbuf failed for request {}; falling back "
                    "to the default stdio buffer", request_id);

    return f;
}

output_writer::write_result output_writer::commit_content(
    uint64_t request_id,
    std::string_view metadata,
    std::FILE* content_file,
    uint64_t content_size) {

    char final_path[kPathMax];
    char part_path[kPathMax];
    build_path(final_path, request_id, ".txt");
    build_path(part_path, request_id, ".txt.part");

    // fclose flushes and reports a flush failure, so a preceding fflush would
    // only duplicate the check.
    const bool ok = std::fclose(content_file) == 0;

    if (!ok) {
        std::error_code ec;
        std::filesystem::remove(part_path, ec);
        TE_LOG_ERROR("output_writer: content flush/close failed for request {}",
                     request_id);
        return {0, te_status::output_failed};
    }

    // Atomic publish: .part → final
    std::error_code ec;
    std::filesystem::rename(part_path, final_path, ec);
    if (ec) {
        std::filesystem::remove(part_path, ec);
        TE_LOG_ERROR("output_writer: content rename failed for request {}",
                     request_id);
        return {0, te_status::output_failed};
    }

    // Metadata after the content is published: S3 treats <id>.txt as the thing
    // that exists, and a metadata failure must not leave a published content file
    // looking complete.
    if (!write_metadata(request_id, metadata)) {
        return {0, te_status::output_failed};
    }

    TE_LOG_DEBUG("output_writer: request={} content={} metadata={}",
                 request_id, content_size, metadata.size());
    return {content_size, te_status::passed};
}

}  // namespace s2
