/// @file output_writer.h
/// @brief Writes extraction results to disk.
///
/// Two files per request:
///   <request_id>.txt        — extracted UTF-8 text
///   <request_id>.meta.json  — metadata JSON
///
/// On tmpfs, disk writes are RAM-speed — no need for a separate shm mode.
/// Thread-safe: each request writes to disjoint file paths.

#ifndef S2_OUTPUT_WRITER_H
#define S2_OUTPUT_WRITER_H

#include "s2/config.h"
#include "s2/request.h"

#include <cstdint>
#include <cstdio>
#include <filesystem>
#include <string>
#include <string_view>

namespace s2 {

class output_writer {
public:
    explicit output_writer(const output_config& cfg);

    struct write_result {
        uint64_t  size   = 0;   ///< Bytes of content written.
        te_status status = te_status::output_failed;

        [[nodiscard]] bool ok() const noexcept { return status == te_status::passed; }
    };

    /// Write pre-unescaped content and metadata for one request.
    /// Content is already a UTF-8 string (used by the non-streaming path).
    write_result write(uint64_t request_id,
                       std::string_view content,
                       std::string_view metadata);

    /// Open a .part file for streaming content writes.
    /// Returns nullptr on failure.  Caller writes content via fwrite/json_unescape_to_file,
    /// then calls commit_content() to atomically publish the file.
    std::FILE* open_content(uint64_t request_id);

    /// Rename .part → final, write metadata, return result.
    /// Closes content_file.
    write_result commit_content(uint64_t request_id,
                                std::FILE* content_file,
                                uint64_t content_size,
                                std::string_view metadata);

    /// Output directory path.
    [[nodiscard]] const std::string& directory() const noexcept { return dir_; }

private:
    std::string dir_;

    [[nodiscard]] std::filesystem::path content_path(uint64_t id) const;
    [[nodiscard]] std::filesystem::path content_part_path(uint64_t id) const;
    [[nodiscard]] std::filesystem::path meta_path(uint64_t id) const;
};

}  // namespace s2

#endif  // S2_OUTPUT_WRITER_H
