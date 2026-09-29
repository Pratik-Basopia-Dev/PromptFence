/// @file shm_reader.h
/// @brief Dedicated shared-memory reader thread.
///
/// Input region layout, defined by this protocol and matched by S1:
///
///   [ring_header (192 B)] [request_descriptor × capacity] [data region ...]
///
/// S1 writes a descriptor into a slot and advances `write_pos`; S2 reads from
/// `read_pos`, validates, enqueues, and advances `read_pos`.  Everything in the
/// descriptor is treated as untrusted: a descriptor that does not validate is
/// rejected with a status rather than followed.

#ifndef S2_SHM_READER_H
#define S2_SHM_READER_H

#include "s2/payload_reclaimer.h"
#include "s2/request_queue.h"
#include "s2/shared_memory.h"
#include "s2/status_writer.h"

#include <atomic>
#include <cstdint>
#include <thread>

namespace s2 {

class shm_reader {
public:
    /// @param max_input_bytes Reject descriptors declaring more than this many
    ///        bytes, so one request cannot monopolise memory (0 = no extra cap
    ///        beyond the region size).
    shm_reader(shared_memory_region& input_shm,
               request_queue& queue,
               status_writer& status,
               payload_reclaimer& reclaimer,
               uint64_t max_input_bytes);

    ~shm_reader();

    shm_reader(const shm_reader&) = delete;
    shm_reader& operator=(const shm_reader&) = delete;

    /// Validate the ring geometry and start the reader thread.
    /// Throws if the region is too small or its capacity is inconsistent.
    void start();

    /// Signal shutdown and join the reader thread.  Idempotent.
    void stop() noexcept;

    /// Descriptors rejected by validation.
    [[nodiscard]] uint64_t rejected() const noexcept {
        return rejected_.load(std::memory_order_relaxed);
    }

private:
    void run() noexcept;
    void reject(uint64_t request_id, te_status why) noexcept;

    shared_memory_region& shm_;
    request_queue&        queue_;
    status_writer&        status_;
    payload_reclaimer&    reclaimer_;
    uint64_t              max_input_bytes_;

    ring_header*              hdr_        = nullptr;
    const request_descriptor* slots_      = nullptr;
    uint64_t                  capacity_   = 0;
    /// First byte that may hold payload: everything below it is control data.
    uint64_t                  data_floor_ = 0;

    std::atomic<bool>     running_{false};
    std::atomic<uint64_t> rejected_{0};
    std::thread           thread_;
};

}  // namespace s2

#endif  // S2_SHM_READER_H
