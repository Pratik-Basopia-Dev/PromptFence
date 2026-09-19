/// @file worker_pool.cpp
/// @brief Worker pool — each worker dequeues, extracts via xberg, writes output.

#include "s2/worker_pool.h"
#include "s2/xberg_processor.h"
#include "te/log.h"

#include <chrono>

namespace s2 {

worker_pool::worker_pool(uint32_t num_workers,
                         request_queue& queue,
                         output_writer& writer,
                         const xberg_config& xberg_cfg)
    : num_workers_(num_workers),
      queue_(queue),
      writer_(writer),
      xberg_json_(xberg_cfg.json) {}

void worker_pool::start() {
    running_.store(true, std::memory_order_release);
    threads_.reserve(num_workers_);
    for (uint32_t i = 0; i < num_workers_; ++i) {
        threads_.emplace_back(&worker_pool::worker_loop, this, i);
    }
    TE_LOG_INFO("worker_pool started with {} workers", num_workers_);
}

void worker_pool::stop() {
    running_.store(false, std::memory_order_release);
    for (auto& t : threads_) {
        if (t.joinable()) t.join();
    }
    threads_.clear();
    TE_LOG_INFO("worker_pool stopped, processed={}", processed_.load());
}

void worker_pool::worker_loop(uint32_t worker_id) {
    TE_LOG_DEBUG("worker {} started", worker_id);

    while (running_.load(std::memory_order_acquire)) {
        work_item item;
        if (!queue_.try_dequeue(item)) {
            // No work — brief sleep to avoid busy-spin.
            std::this_thread::sleep_for(std::chrono::microseconds(100));
            continue;
        }

        const auto& desc = item.desc;
        TE_LOG_DEBUG("worker {}: processing request {} bytes={}",
                     worker_id, desc.request_id, desc.data_size);

        // Resolve MIME from shared memory.
        std::string_view mime(
            reinterpret_cast<const char*>(item.shm_base + desc.mime_offset),
            desc.mime_len);

        // Resolve optional filename.
        const char* filename = nullptr;
        // Stack buffer for NUL-terminated filename.
        char fname_buf[1024];
        if (desc.filename_len > 0 && desc.filename_len < sizeof(fname_buf)) {
            std::memcpy(fname_buf,
                        item.shm_base + desc.filename_offset,
                        desc.filename_len);
            fname_buf[desc.filename_len] = '\0';
            filename = fname_buf;
        }

        // Resolve file bytes — zero-copy, read directly from shm.
        std::span<const uint8_t> bytes(
            item.shm_base + desc.data_offset,
            desc.data_size);

        // Extract.
        auto result = xberg_process(bytes, mime, filename, xberg_json_);

        if (result.ok) {
            // Write output.
            auto wr = writer_.write(desc.request_id, result.content);
            if (!wr.ok) {
                TE_LOG_ERROR("worker {}: output write failed for request {}",
                             worker_id, desc.request_id);
            }
            // TODO: post completion_status to status region.
        } else {
            TE_LOG_WARN("worker {}: extraction failed for request {} code={}",
                        worker_id, desc.request_id, result.error_code);
            // TODO: post failed completion_status.
        }

        processed_.fetch_add(1, std::memory_order_relaxed);
    }

    TE_LOG_DEBUG("worker {} stopped", worker_id);
}

}  // namespace s2
