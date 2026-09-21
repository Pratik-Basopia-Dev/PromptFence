/// @file request_queue.cpp
/// @brief In-process MPMC queue backed by moodycamel::BlockingConcurrentQueue.

#include "s2/request_queue.h"

namespace s2 {

request_queue::request_queue(std::size_t capacity)
    : queue_(capacity) {}

bool request_queue::try_enqueue(const work_item& item) noexcept {
    // try_enqueue never allocates: it fails instead of growing, which is what
    // turns a full queue into backpressure rather than unbounded memory growth.
    return queue_.try_enqueue(item);
}

bool request_queue::wait_dequeue(work_item& item, std::int64_t timeout_us) noexcept {
    return queue_.wait_dequeue_timed(item, timeout_us);
}

bool request_queue::try_dequeue(work_item& item) noexcept {
    return queue_.try_dequeue(item);
}

std::size_t request_queue::size_approx() const noexcept {
    return queue_.size_approx();
}

}  // namespace s2
