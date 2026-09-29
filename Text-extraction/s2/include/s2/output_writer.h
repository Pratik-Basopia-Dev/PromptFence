/// @file output_writer.h
/// @brief Writes extraction results to disk.
///
/// Two files per request:
///   <request_id>.txt        — extracted UTF-8 text
///   <request_id>.meta.json  — everything from the Xberg result except content
///
/// The metadata file has no reader inside S2 or S1 today, and that is by design:
/// S1 is specified to receive `{request_id, te_status}` and to never read S2's
/// output files.  S3 is its consumer and reads the output directory directly, so
/// this is a service interface waiting on its other end, not an unused artefact.
/// Do not delete it because nothing in this repo opens it.
///
/// On tmpfs, disk writes are RAM-speed — no need for a separate shm mode.
/// Thread-safe: each request writes to disjoint file paths.
///
/// Nothing here deletes an output.  S2 writes it and S1 reads it, so the
/// directory grows until the mount is full; bounding it is an open decision, not
/// an oversight.

#ifndef S2_OUTPUT_WRITER_H
#define S2_OUTPUT_WRITER_H

#include "s2/config.h"
#include "s2/request.h"

#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <string>
#include <string_view>

namespace s2 {

class output_writer {
public:
    explicit output_writer(const output_config& cfg);

    output_writer(const output_writer&) = delete;
    output_writer& operator=(const output_writer&) = delete;

    struct write_result {
        uint64_t  size   = 0;   ///< Bytes of content written.
        te_status status = te_status::output_failed;

        [[nodiscard]] bool ok() const noexcept { return status == te_status::passed; }
    };

    /// Write pre-unescaped content for one request.
    /// Content is already a UTF-8 string (used by the non-streaming path).
    write_result write(uint64_t request_id, std::string_view content,
                       std::string_view metadata);

    /// Open a .part file for streaming content writes.
    /// Returns nullptr on failure.  Caller writes content via fwrite/json_unescape_to_file,
    /// then calls commit_content() to atomically publish the file.
    ///
    /// The returned handle carries a large stdio buffer that belongs to the
    /// calling thread, so a thread must close one content file before opening
    /// the next.  worker_pool::handle() already has that shape — open, extract,
    /// commit — and nothing else streams output.
    std::FILE* open_content(uint64_t request_id);

    /// Rename .part → final, write the metadata file, and return the result.
    /// Closes content_file.
    write_result commit_content(uint64_t request_id,
                                std::string_view metadata,
                                std::FILE* content_file,
                                uint64_t content_size);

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

    /// Publish <id>.meta.json atomically.  Returns false and logs on failure.
    bool write_metadata(uint64_t request_id, std::string_view metadata) noexcept;

    std::string dir_;
};

}  // namespace s2

#endif  // S2_OUTPUT_WRITER_H
