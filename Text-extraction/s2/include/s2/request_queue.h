/// @file request_queue.h
/// @brief In-process MPMC queue between the shared-memory reader and workers.
///
/// Uses moodycamel::ConcurrentQueue — lock-free, bounded for backpressure.
/// This queue is in-process only; it is NOT placed in shared memory.

#ifndef S2_REQUEST_QUEUE_H
#define S2_REQUEST_QUEUE_H

#include "s2/request.h"
#include "concurrentqueue.h"

#include <cstddef>
#include <cstdint>

namespace s2 {

/// Lightweight work item passed through the queue.
/// Contains only the descriptor + a pointer to the shm base so workers
/// can resolve data_offset without copying.
struct work_item {
    request_descriptor desc;
    const uint8_t*     shm_base;   ///< Base of the input shared-memory region.
};

/// Bounded MPMC queue.  The reader enqueues; workers dequeue.
class request_queue {
public:
    explicit request_queue(std::size_t capacity = 4096);

    /// Enqueue a work item.  Returns false if queue is full (backpressure).
    bool try_enqueue(const work_item& item) noexcept;

    /// Dequeue a work item.  Returns false if queue is empty.
    bool try_dequeue(work_item& item) noexcept;

    /// Approximate size (for monitoring/logging).
    [[nodiscard]] std::size_t size_approx() const noexcept;

private:
    moodycamel::ConcurrentQueue<work_item> queue_;
};

}  // namespace s2

#endif  // S2_REQUEST_QUEUE_H
