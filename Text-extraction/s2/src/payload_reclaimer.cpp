#include "s2/payload_reclaimer.h"

namespace s2 {

payload_reclaimer::payload_reclaimer(ring_header& hdr, uint64_t capacity)
    : hdr_(hdr), capacity_(capacity == 0 ? 1 : capacity), live_(capacity_, false) {}

void payload_reclaimer::admit(uint64_t index) noexcept {
    const std::lock_guard<std::mutex> lock(mu_);
    live_[index % capacity_] = true;
}

void payload_reclaimer::release(uint64_t index) noexcept {
    const std::lock_guard<std::mutex> lock(mu_);
    live_[index % capacity_] = false;
    publish_locked();
}

void payload_reclaimer::sync() noexcept {
    const std::lock_guard<std::mutex> lock(mu_);
    publish_locked();
}

void payload_reclaimer::publish_locked() noexcept {
    // Walk forward over requests that are done and stop at the first one still in
    // flight: that is the oldest payload the producer must not overwrite.
    //
    // Bounded by read_pos rather than write_pos because a slot the reader has not
    // admitted yet has a stale liveness bit, and treating it as done would
    // release a payload the producer has already written but S2 has not looked at.
    const uint64_t read_pos = hdr_.read_pos.load(std::memory_order_relaxed);
    uint64_t       idx      = reclaim_idx_;
    while (idx < read_pos && !live_[idx % capacity_]) {
        ++idx;
    }
    if (idx == reclaim_idx_) return;  // nothing new to publish
    reclaim_idx_ = idx;
    hdr_.reclaim_pos.store(idx, std::memory_order_release);
}

}  // namespace s2
