/// @file payload_reclaimer.h
/// @brief Tells the producer when an input payload's bytes are genuinely dead.
///
/// `read_pos` cannot answer that question.  The reader advances it as soon as a
/// descriptor is queued, but the worker then reads the payload in place for the
/// whole extraction — so a producer reclaiming against `read_pos` would hand back
/// bytes that are still being extracted.  Without a second signal the producer
/// can only ever move forward, which is why the data region used to exhaust
/// permanently after a region's worth of cumulative traffic.
///
/// This is that second signal.  Each request is marked live when the reader
/// admits it and cleared when the worker is finished with the bytes; what gets
/// published is the length of the completed prefix.
///
/// Releases arrive out of order because workers run concurrently, so the cursor
/// only advances across a contiguous prefix.  One slow extraction therefore pins
/// the region behind it — the same property the descriptor ring already has, and
/// bounded the same way, by S1's call timeout.

#ifndef S2_PAYLOAD_RECLAIMER_H
#define S2_PAYLOAD_RECLAIMER_H

#include "s2/request.h"

#include <cstdint>
#include <mutex>
#include <vector>

namespace s2 {

class payload_reclaimer {
public:
    /// @param hdr      The input ring header this publishes into.
    /// @param capacity Descriptor ring capacity.  The liveness table is indexed
    ///        the same way as the descriptor ring, so the producer must not run
    ///        more than this many requests ahead of the published cursor; S0
    ///        enforces that with its own guard.
    payload_reclaimer(ring_header& hdr, uint64_t capacity);

    payload_reclaimer(const payload_reclaimer&)            = delete;
    payload_reclaimer& operator=(const payload_reclaimer&) = delete;

    /// Mark the request at ring index @p index as still needing its payload.
    /// Called by the reader before the descriptor is handed to a worker.
    void admit(uint64_t index) noexcept;

    /// Report that nothing will read the payload for @p index again.  Safe from
    /// any worker thread, and safe for an index rejected before it reached a
    /// worker.
    void release(uint64_t index) noexcept;

    /// Republish the cursor without releasing anything.
    ///
    /// The cursor can only advance as far as `read_pos`, so a worker that
    /// finishes before the reader has advanced past its slot leaves progress
    /// unpublished.  The reader calls this after advancing, and while idle, so
    /// that progress is never stranded waiting for the next completion.
    void sync() noexcept;

    /// Published cursor, for tests and diagnostics.
    [[nodiscard]] uint64_t reclaimed() const noexcept {
        return hdr_.reclaim_pos.load(std::memory_order_relaxed);
    }

private:
    /// Advance the published cursor over the completed prefix.  Caller holds mu_.
    void publish_locked() noexcept;

    ring_header&      hdr_;
    uint64_t          capacity_;
    std::mutex        mu_;
    std::vector<bool> live_;  ///< Indexed by ring index % capacity_.
    uint64_t          reclaim_idx_ = 0;
};

}  // namespace s2

#endif  // S2_PAYLOAD_RECLAIMER_H
