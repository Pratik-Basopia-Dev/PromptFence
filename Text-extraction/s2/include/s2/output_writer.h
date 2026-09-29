/// @file output_writer.h
/// @brief Writes extraction results to disk.
///
/// One file per request:
///   <request_id>.txt        — extracted UTF-8 text
///
/// There used to be a second file, <request_id>.meta.json.  Nothing ever read
/// it — S1 opens only <id>.txt — so it cost a heap allocation, a set of path
/// strings and four syscalls per request, plus a second file in a tmpfs that is
/// already the tightest resource here.  It is gone.
///
/// On tmpfs, disk writes are RAM-speed — no need for a separate shm mode.
/// Thread-safe: each request writes to disjoint file paths.
///
/// Retention: S2 writes the output and S1 reads it, but neither unlinks it, so
/// the directory would grow until the mount is full.  S2 owns the directory and
/// knows what it wrote, so it carries the bound itself — see the sweep below.

#ifndef S2_OUTPUT_WRITER_H
#define S2_OUTPUT_WRITER_H

#include "s2/config.h"
#include "s2/request.h"

#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <mutex>
#include <string>
#include <string_view>
#include <thread>

namespace s2 {

class output_writer {
public:
    explicit output_writer(const output_config& cfg);

    /// Stops and joins the retention sweep.
    ~output_writer();

    output_writer(const output_writer&) = delete;
    output_writer& operator=(const output_writer&) = delete;

    struct write_result {
        uint64_t  size   = 0;   ///< Bytes of content written.
        te_status status = te_status::output_failed;

        [[nodiscard]] bool ok() const noexcept { return status == te_status::passed; }
    };

    /// Write pre-unescaped content for one request.
    /// Content is already a UTF-8 string (used by the non-streaming path).
    write_result write(uint64_t request_id, std::string_view content);

    /// Open a .part file for streaming content writes.
    /// Returns nullptr on failure.  Caller writes content via fwrite/json_unescape_to_file,
    /// then calls commit_content() to atomically publish the file.
    ///
    /// The returned handle carries a large stdio buffer that belongs to the
    /// calling thread, so a thread must close one content file before opening
    /// the next.  worker_pool::handle() already has that shape — open, extract,
    /// commit — and nothing else streams output.
    std::FILE* open_content(uint64_t request_id);

    /// Rename .part → final and return the result.  Closes content_file.
    write_result commit_content(uint64_t request_id,
                                std::FILE* content_file,
                                uint64_t content_size);

    /// Delete every output older than output.retention_secs.  Returns the number
    /// of files removed.  Called by the background sweep; exposed so a test can
    /// drive it without waiting for an interval to elapse.
    std::size_t sweep_once() noexcept;

    /// Output directory path.
    [[nodiscard]] const std::string& directory() const noexcept { return dir_; }

private:
    /// Longest path this class composes: the directory, a separator, a 20-digit
    /// request id, ".txt.part" and the NUL.  The constructor checks the
    /// directory against it, which is what lets the builders below be infallible
    /// and lets every path live in a stack buffer instead of the ~20 small heap
    /// allocations per request that std::filesystem::path composition cost.
    static constexpr std::size_t kPathMax = 4096;

    /// Compose "<dir_>/<id><suffix>" into @p buf, which must be kPathMax bytes.
    void build_path(char* buf, uint64_t id, const char* suffix) const noexcept;

    void sweep_loop() noexcept;

    std::string dir_;
    uint32_t    retention_secs_;
    uint32_t    sweep_interval_secs_;

    std::mutex              sweep_mu_;
    std::condition_variable sweep_cv_;
    bool                    sweep_stop_ = false;
    std::thread             sweeper_;
};

}  // namespace s2

#endif  // S2_OUTPUT_WRITER_H
