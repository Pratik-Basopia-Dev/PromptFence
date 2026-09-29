/// @file shm_reader.cpp
/// @brief Shared-memory reader — polls the input ring for new descriptors.

#include "s2/shm_reader.h"
#include "te/log.h"

#include <chrono>
#include <cstring>
#include <stdexcept>

namespace s2 {
namespace {

/// How long the reader sleeps when the ring is empty.  The wait is here rather
/// than in the workers: one thread polling at this interval costs far less than
/// every worker doing so, and workers are woken by the queue's semaphore the
/// instant something lands.
constexpr auto kIdlePoll = std::chrono::microseconds(100);

/// Backoff while the internal queue is full, i.e. while workers are saturated.
constexpr auto kFullPoll = std::chrono::microseconds(200);

}  // namespace

shm_reader::shm_reader(shared_memory_region& input_shm,
                       request_queue& queue,
                       status_writer& status,
                       payload_reclaimer& reclaimer,
                       uint64_t max_input_bytes)
    : shm_(input_shm),
      queue_(queue),
      status_(status),
      reclaimer_(reclaimer),
      max_input_bytes_(max_input_bytes) {}

shm_reader::~shm_reader() {
    // Never let a joinable thread reach std::thread's destructor: that calls
    // std::terminate.
    stop();
}

void shm_reader::start() {
    // Geometry is validated once, here, before anything dereferences the region.
    if (shm_.size() < sizeof(ring_header))
        throw std::runtime_error("input shared memory smaller than ring header");

    hdr_ = reinterpret_cast<ring_header*>(shm_.base());

    // capacity is written by S1 and is therefore untrusted: it decides where the
    // slot array ends, so an unchecked value would read past the mapping.
    const uint64_t capacity = hdr_->capacity;
    if (capacity == 0)
        throw std::runtime_error("input ring capacity is 0");

    const uint64_t avail = shm_.size() - sizeof(ring_header);
    if (capacity > avail / sizeof(request_descriptor))
        throw std::runtime_error("input ring capacity exceeds the mapped region");

    capacity_ = capacity;
    slots_ = reinterpret_cast<const request_descriptor*>(shm_.base() + sizeof(ring_header));
    // Payload must live above the control structures, so a descriptor cannot
    // point S2 at its own ring header or slot array.
    data_floor_ = sizeof(ring_header) + capacity_ * sizeof(request_descriptor);

    running_.store(true, std::memory_order_release);
    thread_ = std::thread(&shm_reader::run, this);
    TE_LOG_INFO("shm_reader started: capacity={} data_floor={} region={}",
                capacity_, data_floor_, shm_.size());
}

void shm_reader::stop() noexcept {
    running_.store(false, std::memory_order_release);
    if (thread_.joinable()) {
        thread_.join();
        TE_LOG_INFO("shm_reader stopped: rejected={}", rejected());
    }
}

void shm_reader::reject(uint64_t request_id, te_status why) noexcept {
    rejected_.fetch_add(1, std::memory_order_relaxed);
    completion_status st{};
    st.request_id = request_id;
    st.status     = why;
    if (!status_.post(st))
        TE_LOG_ERROR("shm_reader: status ring full, rejection for request {} dropped",
                     request_id);
}

void shm_reader::run() noexcept {
    while (running_.load(std::memory_order_acquire)) {
        const uint64_t wp = hdr_->write_pos.load(std::memory_order_acquire);
        const uint64_t rp = hdr_->read_pos.load(std::memory_order_relaxed);

        if (rp == wp) {
            // Nothing to admit, but a worker may have finished a slot the cursor
            // could not be advanced past yet, so give it somewhere to land.
            reclaimer_.sync();
            std::this_thread::sleep_for(kIdlePoll);
            continue;
        }
        if (rp > wp) {
            // S1 restarted and reset its counter, or the region is corrupt.
            // Resynchronise rather than treating the huge unsigned difference as
            // a backlog of pending work.
            TE_LOG_WARN("shm_reader: read_pos {} ahead of write_pos {}, resyncing", rp, wp);
            hdr_->read_pos.store(wp, std::memory_order_release);
            continue;
        }
        if (wp - rp >= capacity_) {
            // S1 outran us and wrapped past unread slots; those descriptors are
            // gone. Skip to the oldest slot still present instead of reading
            // entries that have already been overwritten.
            const uint64_t lost = (wp - rp) - capacity_;
            TE_LOG_WARN("shm_reader: ring overrun, {} descriptors lost", lost);
            hdr_->read_pos.store(wp - capacity_, std::memory_order_release);
            continue;
        }

        // Copy the descriptor out before validating it, so the checks cannot be
        // invalidated by S1 mutating the slot between test and use.
        request_descriptor desc;
        std::memcpy(&desc, &slots_[rp % capacity_], sizeof(desc));

        const auto advance = [&] {
            hdr_->read_pos.store(rp + 1, std::memory_order_release);
            // The reclaim cursor cannot pass read_pos, so republish now that it
            // has moved — otherwise a worker that already finished this slot
            // would leave its progress unpublished until the next completion.
            reclaimer_.sync();
        };

        if (desc.data_size == 0 ||
            !shm_.in_bounds(desc.data_offset, desc.data_size) ||
            desc.data_offset < data_floor_) {
            TE_LOG_WARN("shm_reader: request {} data out of bounds offset={} size={}",
                        desc.request_id, desc.data_offset, desc.data_size);
            reject(desc.request_id, te_status::invalid_descriptor);
            advance();
            continue;
        }

        if (max_input_bytes_ != 0 && desc.data_size > max_input_bytes_) {
            TE_LOG_WARN("shm_reader: request {} is {} bytes, over the {} byte limit",
                        desc.request_id, desc.data_size, max_input_bytes_);
            reject(desc.request_id, te_status::too_large);
            advance();
            continue;
        }

        // MIME fields are ignored — S2 detects MIME from the raw bytes (X7 fix).
        // No validation needed; workers never read mime_offset/mime_len.

        // The filename was previously unchecked here and only length-checked in
        // the worker, which left its offset free to address anything within 4 GiB
        // of the region base.
        if (desc.filename_len != 0 &&
            (!shm_.in_bounds(desc.filename_offset, desc.filename_len) ||
             desc.filename_offset < data_floor_)) {
            TE_LOG_WARN("shm_reader: request {} filename out of bounds offset={} len={}",
                        desc.request_id, desc.filename_offset, desc.filename_len);
            reject(desc.request_id, te_status::invalid_descriptor);
            advance();
            continue;
        }

        // Mark the payload in use before it can be dequeued: a worker may release
        // it the instant it is visible, and releasing something never admitted
        // would let the producer reuse bytes still being read.
        reclaimer_.admit(rp);

        work_item item{desc, rp};
        bool queued = false;
        while (running_.load(std::memory_order_acquire)) {
            if (queue_.try_enqueue(item)) { queued = true; break; }
            // Full queue means workers are saturated. Hold the descriptor in the
            // ring — read_pos is not advanced — so backpressure reaches S1
            // instead of requests being dropped.
            std::this_thread::sleep_for(kFullPoll);
        }
        if (!queued) {
            // Shutdown while waiting for space: tell S1 rather than leaving the
            // request unanswered, and leave read_pos alone so a restarted S2
            // picks it up again. Release what we admitted — no worker will take
            // it now, and a stuck cursor would outlive this process only to
            // confuse a producer that is still running.
            reclaimer_.release(rp);
            reject(desc.request_id, te_status::shutdown);
            break;
        }

        advance();
    }
}

}  // namespace s2
