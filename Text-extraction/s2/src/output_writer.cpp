/// @file output_writer.cpp
/// @brief Writes extraction output to disk (tmpfs for RAM speed).
///
/// One file per request:
///   <request_id>.txt        — extracted UTF-8 text (content only)

#include "s2/output_writer.h"
#include "te/log.h"

#include <cerrno>
#include <chrono>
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

/// True only for the names this writer creates: a decimal request id followed by
/// ".txt" or ".txt.part".
///
/// The retention sweep consults this before unlinking anything.  output.directory
/// is operator-supplied and could point somewhere shared by mistake, and a sweep
/// that deleted whatever it found there would turn a configuration typo into
/// data loss outside S2's own state.
bool is_output_name(std::string_view name) noexcept {
    std::size_t i = 0;
    while (i < name.size() && name[i] >= '0' && name[i] <= '9') ++i;
    if (i == 0) return false;
    const std::string_view rest = name.substr(i);
    return rest == ".txt" || rest == ".txt.part";
}

}  // namespace

output_writer::output_writer(const output_config& cfg)
    : dir_(cfg.disk_dir),
      retention_secs_(cfg.retention_secs),
      sweep_interval_secs_(cfg.sweep_interval_secs) {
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

    if (retention_secs_ != 0) {
        // The sweep runs on its own thread rather than piggybacking on a
        // request: it stats every file in the directory, and putting that on the
        // extraction path would add a variable number of syscalls to requests
        // that have nothing to do with the files being reaped.
        sweeper_ = std::thread(&output_writer::sweep_loop, this);
    }

    TE_LOG_INFO("output_writer: dir={} retention_secs={} sweep_interval_secs={}",
                dir_, retention_secs_, sweep_interval_secs_);
}

output_writer::~output_writer() {
    {
        std::lock_guard<std::mutex> lk(sweep_mu_);
        sweep_stop_ = true;
    }
    sweep_cv_.notify_all();
    if (sweeper_.joinable()) sweeper_.join();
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

/// fclose() flushes, and reports a failed flush in its own return value, so the
/// fflush that used to sit here distinguished nothing and has been removed.
static bool write_file_atomic(const char* final_path,
                              const char* part_path,
                              std::string_view data) {
    std::FILE* f = std::fopen(part_path, "wb");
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
                                                 std::string_view content) {
    char final_path[kPathMax];
    char part_path[kPathMax];
    build_path(final_path, request_id, ".txt");
    build_path(part_path, request_id, ".txt.part");

    if (!write_file_atomic(final_path, part_path, content)) {
        TE_LOG_ERROR("output_writer: content write failed for request {}",
                     request_id);
        return {0, te_status::output_failed};
    }

    return {content.size(), te_status::passed};
}

// -- Streaming path: open → caller writes via FILE* → commit -----------------

std::FILE* output_writer::open_content(uint64_t request_id) {
    char part_path[kPathMax];
    build_path(part_path, request_id, ".txt.part");

    std::FILE* f = std::fopen(part_path, "wb");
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

    TE_LOG_DEBUG("output_writer: request={} content={}", request_id, content_size);
    return {content_size, te_status::passed};
}

// -- Retention sweep ---------------------------------------------------------

std::size_t output_writer::sweep_once() noexcept {
    if (retention_secs_ == 0) return 0;

    // file_time_type's own clock avoids converting mtimes to a system epoch,
    // which C++17 gives no portable way to do.
    const auto cutoff = std::filesystem::file_time_type::clock::now() -
                        std::chrono::seconds(retention_secs_);

    std::size_t removed = 0;
    std::error_code ec;
    for (std::filesystem::directory_iterator it(dir_, ec), end;
         !ec && it != end; it.increment(ec)) {
        const std::filesystem::directory_entry& entry = *it;

        if (!is_output_name(entry.path().filename().string())) continue;

        std::error_code st_ec;
        if (!entry.is_regular_file(st_ec) || st_ec) continue;
        const auto mtime = entry.last_write_time(st_ec);
        if (st_ec) continue;
        // An age test also covers the .part of an extraction still in progress:
        // xberg's own extraction_timeout_secs is 30, well inside the retention
        // floor of 60, so a file this old is not being written any more.
        if (mtime >= cutoff) continue;

        std::error_code rm_ec;
        if (std::filesystem::remove(entry.path(), rm_ec) && !rm_ec) ++removed;
    }

    if (removed != 0)
        TE_LOG_INFO("output_writer: retention sweep removed {} files older than {}s",
                    removed, retention_secs_);
    return removed;
}

void output_writer::sweep_loop() noexcept {
    std::unique_lock<std::mutex> lk(sweep_mu_);
    for (;;) {
        sweep_cv_.wait_for(lk, std::chrono::seconds(sweep_interval_secs_),
                           [this] { return sweep_stop_; });
        if (sweep_stop_) return;
        // Released across the sweep so a shutdown does not wait behind a
        // directory walk.
        lk.unlock();
        sweep_once();
        lk.lock();
    }
}

}  // namespace s2
