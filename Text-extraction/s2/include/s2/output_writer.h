/// @file output_writer.h
/// @brief Writes extraction results to shared memory or disk.
///
/// One UTF-8 text file (or one shared-memory span) per request, named by
/// request_id.  Thread-safe: shm writes reserve disjoint spans atomically and
/// disk writes touch disjoint paths.

#ifndef S2_OUTPUT_WRITER_H
#define S2_OUTPUT_WRITER_H

#include "s2/config.h"
#include "s2/request.h"
#include "s2/shared_memory.h"

#include <atomic>
#include <cstdint>
#include <memory>
#include <string>
#include <string_view>

namespace s2 {

class output_writer {
public:
    explicit output_writer(const output_config& cfg);

    struct write_result {
        uint64_t  offset = 0;  ///< Offset into the output region; 0 in disk mode.
        uint64_t  size   = 0;
        te_status status  = te_status::output_failed;

        [[nodiscard]] bool ok() const noexcept { return status == te_status::passed; }
    };

    /// Write the extracted text for one request.
    /// Never throws: a worker must not lose its thread to a full disk.
    write_result write(uint64_t request_id, std::string_view content) noexcept;

    /// Bytes reserved in the output region so far (shm mode).
    [[nodiscard]] uint64_t used() const noexcept {
        return used_.load(std::memory_order_relaxed);
    }

private:
    write_result write_shm(uint64_t request_id, std::string_view content) noexcept;
    write_result write_disk(uint64_t request_id, std::string_view content) noexcept;

    output_config                         cfg_;
    std::unique_ptr<shared_memory_region> shm_;

    /// Bump allocator over the output region.  The region is write-once per run:
    /// space is never reclaimed, because nothing in the current protocol tells S2
    /// when S1 has finished consuming a span.  Exhaustion is therefore reported as
    /// output_failed rather than silently wrapping over live data.
    std::atomic<uint64_t> used_{0};
};

}  // namespace s2

#endif  // S2_OUTPUT_WRITER_H
