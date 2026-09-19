/// @file worker_pool.h
/// @brief Configurable worker pool that consumes requests from the queue.
///
/// Each worker: dequeue → resolve shm data → xberg extract → write output
/// → post completion status.  Workers are independent and thread-safe.

#ifndef S2_WORKER_POOL_H
#define S2_WORKER_POOL_H

#include "s2/config.h"
#include "s2/output_writer.h"
#include "s2/request_queue.h"

#include <atomic>
#include <cstdint>
#include <vector>
#include <thread>

namespace s2 {

class worker_pool {
public:
    worker_pool(uint32_t num_workers,
                request_queue& queue,
                output_writer& writer,
                const xberg_config& xberg_cfg);

    /// Start all workers.
    void start();

    /// Signal shutdown and join all workers.
    void stop();

    /// Number of requests processed so far.
    [[nodiscard]] uint64_t processed() const noexcept { return processed_.load(); }

private:
    void worker_loop(uint32_t worker_id);

    uint32_t               num_workers_;
    request_queue&         queue_;
    output_writer&         writer_;
    std::string            xberg_json_;
    std::atomic<bool>      running_{false};
    std::atomic<uint64_t>  processed_{0};
    std::vector<std::thread> threads_;
};

}  // namespace s2

#endif  // S2_WORKER_POOL_H
