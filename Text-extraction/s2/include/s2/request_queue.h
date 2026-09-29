/// @file request_queue.h
/// @brief In-process MPMC queue between the shared-memory reader and workers.
///
/// This queue lives in S2's own heap.  It is never placed in shared memory:
/// moodycamel's nodes are linked by process-local pointers, which would be
/// meaningless — and exploitable — in a second address space.

#ifndef S2_REQUEST_QUEUE_H
#define S2_REQUEST_QUEUE_H

#include "s2/request.h"
#include "blockingconcurrentqueue.h"

#include <cstddef>
#include <cstdint>

namespace s2 {

/// The work item is the descriptor and nothing else: 64 bytes, trivially
/// copyable, and it carries no pointer into the mapped region.  Workers resolve
/// offsets against the region they already hold a reference to, so the queue
/// cannot be the thing that outlives the mapping.
struct work_item {
    request_descriptor desc;
    /// Ring index this descriptor came from.  Carried so the worker can report
    /// the payload reclaimable once it is finished reading it — `read_pos` has
    /// already moved past this slot by then, so the index cannot be recovered
    /// from the ring.
    uint64_t index = 0;
};

/// MPMC queue.  The reader enqueues; every worker dequeues.
///
/// Workers block on the semaphore rather than polling, so an idle S2 consumes no
/// CPU and a newly enqueued request wakes a worker immediately instead of after
/// a fixed sleep.
class request_queue {
public:
    explicit request_queue(std::size_t capacity);

    /// Enqueue without allocating.  Returns false when the pre-allocated blocks
    /// are full, which is the backpressure signal to the reader.
    bool try_enqueue(const work_item& item) noexcept;

    /// Wait up to @p timeout_us for an item.  Returns false on timeout.
    bool wait_dequeue(work_item& item, std::int64_t timeout_us) noexcept;

    /// Non-blocking dequeue, used to drain the queue during shutdown.
    bool try_dequeue(work_item& item) noexcept;

    /// Approximate depth, for logging and tests only.
    [[nodiscard]] std::size_t size_approx() const noexcept;

private:
    moodycamel::BlockingConcurrentQueue<work_item> queue_;
};

}  // namespace s2

#endif  // S2_REQUEST_QUEUE_H
