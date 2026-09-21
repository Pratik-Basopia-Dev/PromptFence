/// @file worker_pool.h
/// @brief Configurable worker pool that consumes requests from the queue.
///
/// Each worker: dequeue → resolve the span in shared memory → extract via Xberg
/// → write output → post a completion status.  Threads are created once in
/// start() and reused for every request; nothing per-request is allocated except
/// the extracted text itself.

#ifndef S2_WORKER_POOL_H
#define S2_WORKER_POOL_H

#include "s2/config.h"
#include "s2/output_writer.h"
#include "s2/request_queue.h"
#include "s2/shared_memory.h"
#include "s2/status_writer.h"

#include <atomic>
#include <cstdint>
#include <string>
#include <thread>
#include <vector>

namespace s2 {

class worker_pool {
public:
    worker_pool(uint32_t num_workers,
                request_queue& queue,
                const shared_memory_region& input_shm,
                output_writer& writer,
                status_writer& status,
                std::string xberg_json);

    ~worker_pool();

    worker_pool(const worker_pool&) = delete;
    worker_pool& operator=(const worker_pool&) = delete;

    /// Start all workers.  Each builds its own Xberg config, so an invalid
    /// configuration surfaces here rather than on the first request.
    void start();

    /// Stop accepting new work, drain what is already queued, and join.
    /// Idempotent.
    void stop() noexcept;

    [[nodiscard]] uint64_t processed() const noexcept {
        return processed_.load(std::memory_order_relaxed);
    }
    [[nodiscard]] uint64_t failed() const noexcept {
        return failed_.load(std::memory_order_relaxed);
    }

private:
    void worker_loop(uint32_t worker_id) noexcept;
    void handle(const request_descriptor& desc, class xberg_session& session) noexcept;

    uint32_t                    num_workers_;
    request_queue&              queue_;
    const shared_memory_region& shm_;
    output_writer&              writer_;
    status_writer&              status_;
    std::string                 xberg_json_;

    std::atomic<bool>        running_{false};
    std::atomic<uint64_t>    processed_{0};
    std::atomic<uint64_t>    failed_{0};
    std::vector<std::thread> threads_;
};

}  // namespace s2

#endif  // S2_WORKER_POOL_H
