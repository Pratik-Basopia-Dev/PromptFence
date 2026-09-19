/// @file shm_reader.cpp
/// @brief Shared-memory reader — polls the input ring for new descriptors.
///
/// Input shm layout:
///   [ring_header (192 bytes)] [descriptor slots ...] [data region ...]
///
/// S1 writes descriptors into the ring and advances write_pos.
/// S2 reads from read_pos, validates, enqueues, and advances read_pos.
/// Uses a short sleep between polls to avoid busy-spinning.

#include "s2/shm_reader.h"
#include "te/log.h"

#include <chrono>
#include <cstring>

namespace s2 {

shm_reader::shm_reader(shared_memory_region& input_shm, request_queue& queue)
    : shm_(input_shm), queue_(queue) {}

void shm_reader::start() {
    running_.store(true, std::memory_order_release);
    thread_ = std::thread(&shm_reader::run, this);
    TE_LOG_INFO("shm_reader started");
}

void shm_reader::stop() {
    running_.store(false, std::memory_order_release);
    if (thread_.joinable()) {
        thread_.join();
    }
    TE_LOG_INFO("shm_reader stopped");
}

void shm_reader::run() {
    auto* hdr = reinterpret_cast<ring_header*>(shm_.base());

    // Descriptor slots start right after the header.
    const auto* slots_base = shm_.base() + sizeof(ring_header);
    const uint64_t capacity = hdr->capacity;

    if (capacity == 0) {
        TE_LOG_ERROR("shm_reader: ring capacity is 0, cannot read");
        return;
    }

    TE_LOG_INFO("shm_reader: ring capacity={}", capacity);

    while (running_.load(std::memory_order_acquire)) {
        uint64_t wp = hdr->write_pos.load(std::memory_order_acquire);
        uint64_t rp = hdr->read_pos.load(std::memory_order_relaxed);

        if (rp >= wp) {
            // Nothing new — yield CPU briefly.
            std::this_thread::sleep_for(std::chrono::microseconds(100));
            continue;
        }

        // Read the descriptor at the current slot.
        uint64_t slot = rp % capacity;
        const auto* desc_ptr = reinterpret_cast<const request_descriptor*>(
            slots_base + slot * sizeof(request_descriptor));

        request_descriptor desc;
        std::memcpy(&desc, desc_ptr, sizeof(desc));

        // Validate bounds.
        if (!shm_.in_bounds(desc.data_offset, desc.data_size)) {
            TE_LOG_WARN("shm_reader: request {} has out-of-bounds data offset={} size={}",
                        desc.request_id, desc.data_offset, desc.data_size);
            hdr->read_pos.store(rp + 1, std::memory_order_release);
            continue;
        }

        // Validate MIME bounds.
        if (desc.mime_len == 0 || !shm_.in_bounds(desc.mime_offset, desc.mime_len)) {
            TE_LOG_WARN("shm_reader: request {} has invalid mime offset={} len={}",
                        desc.request_id, desc.mime_offset, desc.mime_len);
            hdr->read_pos.store(rp + 1, std::memory_order_release);
            continue;
        }

        // Enqueue — backpressure: retry with short sleep.
        work_item item{desc, shm_.base()};
        while (running_.load(std::memory_order_acquire) && !queue_.try_enqueue(item)) {
            std::this_thread::sleep_for(std::chrono::microseconds(50));
        }

        hdr->read_pos.store(rp + 1, std::memory_order_release);
        TE_LOG_DEBUG("shm_reader: enqueued request {} bytes={}",
                     desc.request_id, desc.data_size);
    }
}

}  // namespace s2
