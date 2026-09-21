/// @file status_writer.cpp
/// @brief Completion-status ring: S2 → S1.

#include "s2/status_writer.h"
#include "te/log.h"

#include <new>
#include <stdexcept>

namespace s2 {

status_writer::status_writer(const std::string& name, std::size_t size)
    : shm_(name, size, shared_memory_region::open_mode::open_or_create) {
    if (shm_.size() < sizeof(ring_header) + sizeof(completion_status))
        throw std::runtime_error(
            "status shared memory '" + name + "' too small for header plus one slot");

    hdr_ = reinterpret_cast<ring_header*>(shm_.base());
    slots_ = reinterpret_cast<completion_status*>(shm_.base() + sizeof(ring_header));
    capacity_ = (shm_.size() - sizeof(ring_header)) / sizeof(completion_status);

    if (shm_.owns()) {
        // We created the region, so we define its layout. Placement-new the
        // atomics rather than assigning through them: assigning to an atomic that
        // has never been constructed is undefined behaviour.
        new (&hdr_->write_pos) std::atomic<uint64_t>(0);
        new (&hdr_->read_pos)  std::atomic<uint64_t>(0);
        hdr_->capacity = capacity_;
    } else if (hdr_->capacity != capacity_) {
        // S1 created it with a different geometry; refuse rather than write into
        // slots the peer indexes differently.
        throw std::runtime_error("status ring capacity disagrees with region size");
    }

    TE_LOG_INFO("status_writer: ring '{}' capacity={}", name, capacity_);
}

bool status_writer::post(const completion_status& st) noexcept {
    // `write_pos` is the promise that every slot below it is fully written, so a
    // slot cannot be claimed before it is filled: a producer that claimed an
    // index and then advanced the counter would advertise a neighbour's
    // half-written slot to S1.  Publication is therefore serialised.
    //
    // The lock is process-local, which is sufficient because S2 is the only
    // producer, and it is uncontended in practice: it is held for a 64-byte copy
    // once per request, against extractions measured in milliseconds.
    const std::lock_guard<std::mutex> lock(publish_mu_);

    const uint64_t rp = hdr_->read_pos.load(std::memory_order_acquire);
    const uint64_t wp = hdr_->write_pos.load(std::memory_order_relaxed);

    if (wp - rp >= capacity_) {
        dropped_.fetch_add(1, std::memory_order_relaxed);
        return false;
    }

    slots_[wp % capacity_] = st;

    // Release pairs with S1's acquire load of write_pos: it is what makes the
    // slot contents visible before the index that advertises them.
    hdr_->write_pos.store(wp + 1, std::memory_order_release);
    return true;
}

}  // namespace s2
