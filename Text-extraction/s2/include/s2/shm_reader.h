/// @file shm_reader.h
/// @brief Dedicated shared-memory reader thread.
///
/// Opens the input shared-memory region, watches for new request
/// descriptors from S1, validates them, and pushes lightweight
/// work_items into the internal concurrent queue.

#ifndef S2_SHM_READER_H
#define S2_SHM_READER_H

#include "s2/request_queue.h"
#include "s2/shared_memory.h"

#include <atomic>
#include <cstdint>
#include <thread>

namespace s2 {

/// Ring-buffer header at the start of input shared memory.
/// Written by both S1 (producer) and S2 (consumer).
struct alignas(64) ring_header {
    std::atomic<uint64_t> write_pos;  ///< Next slot S1 will write (mod capacity).
    uint8_t _pad1[56];
    std::atomic<uint64_t> read_pos;   ///< Next slot S2 will read (mod capacity).
    uint8_t _pad2[56];
    uint64_t capacity;                ///< Number of descriptor slots.
    uint8_t _pad3[56];
};

class shm_reader {
public:
    shm_reader(shared_memory_region& input_shm, request_queue& queue);

    /// Start the reader thread.
    void start();

    /// Signal shutdown and join the reader thread.
    void stop();

private:
    void run();

    shared_memory_region& shm_;
    request_queue&        queue_;
    std::atomic<bool>     running_{false};
    std::thread           thread_;
};

}  // namespace s2

#endif  // S2_SHM_READER_H
