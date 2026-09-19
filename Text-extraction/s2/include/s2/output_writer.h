/// @file output_writer.h
/// @brief Writes extraction results to shared memory or disk.
///
/// In shared-memory mode, output is written into the output shm region.
/// In disk mode, output is written as one UTF-8 file per request.
/// Thread-safe: each call operates on disjoint output locations.

#ifndef S2_OUTPUT_WRITER_H
#define S2_OUTPUT_WRITER_H

#include "s2/config.h"
#include "s2/request.h"
#include "s2/shared_memory.h"

#include <atomic>
#include <cstdint>
#include <memory>
#include <string_view>

namespace s2 {

class output_writer {
public:
    explicit output_writer(const output_config& cfg);

    /// Write extracted UTF-8 text for a request.
    /// Returns the output offset (shm mode) or 0 (disk mode) and size.
    struct write_result {
        uint64_t offset;
        uint64_t size;
        bool     ok;
    };

    write_result write(uint64_t request_id,
                       std::string_view content);

private:
    write_result write_shm(uint64_t request_id, std::string_view content);
    write_result write_disk(uint64_t request_id, std::string_view content);

    output_config cfg_;
    std::unique_ptr<shared_memory_region> shm_;

    // shm bump allocator — simple, thread-safe offset counter.
    std::atomic<uint64_t> shm_offset_{0};

    std::string disk_dir_;
};

}  // namespace s2

#endif  // S2_OUTPUT_WRITER_H
