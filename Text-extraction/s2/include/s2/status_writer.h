/// @file status_writer.h
/// @brief Completion-status ring: S2 → S1.
///
/// This closes the last edge of the pipeline.  It is deliberately the same shape
/// as the input ring so both sides of the protocol are one structure:
///
///   [ring_header (192 B)] [completion_status slots × capacity]
///
/// S2 is the producer and advances `write_pos`; S1 is the consumer and advances
/// `read_pos`.  Only fixed 64-byte records cross it — never extracted text, so a
/// large output cannot be dragged through the control channel.
///
/// Every request that is admitted to the queue produces exactly one record,
/// whether it succeeded or failed, so S1 never waits forever on a request S2
/// silently dropped.

#ifndef S2_STATUS_WRITER_H
#define S2_STATUS_WRITER_H

#include "s2/request.h"
#include "s2/shared_memory.h"

#include <cstdint>
#include <mutex>

namespace s2 {

class status_writer {
public:
    /// @param name Region name; created by S2 if absent.
    /// @param size Region size; must hold the header plus at least one slot.
    status_writer(const std::string& name, std::size_t size);

    /// Publish one completion record.  Thread-safe: workers call it concurrently.
    ///
    /// Returns false when S1 has not drained the ring and it is full.  The record
    /// is dropped in that case, which is reported and counted rather than retried,
    /// because blocking a worker on a stalled consumer would convert S1 falling
    /// behind into S2 wedging.
    bool post(const completion_status& st) noexcept;

    /// Records dropped because the ring was full.
    [[nodiscard]] uint64_t dropped() const noexcept {
        return dropped_.load(std::memory_order_relaxed);
    }

private:
    shared_memory_region  shm_;
    ring_header*          hdr_      = nullptr;
    completion_status*    slots_    = nullptr;
    uint64_t              capacity_ = 0;
    std::mutex            publish_mu_;
    std::atomic<uint64_t> dropped_{0};
};

}  // namespace s2

#endif  // S2_STATUS_WRITER_H
