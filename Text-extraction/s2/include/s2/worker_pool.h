/// @file worker_pool.h
/// @brief Configurable worker pool that consumes requests from the queue.
///
/// Each worker: dequeue → resolve the span in shared memory → extract via Xberg
/// → write output → post a completion status.  Threads are created once in
/// start() and reused for every request, and S2 itself allocates nothing per
/// request: the text streams from Xberg's buffer to the output file through a
/// per-thread buffer, and output paths are composed in a stack buffer.  The one
/// remaining per-request allocation is the results JSON inside Xberg, which the
/// ABI gives no way to avoid.

#ifndef S2_WORKER_POOL_H
#define S2_WORKER_POOL_H

#include "s2/config.h"
#include "s2/output_writer.h"
#include "s2/payload_reclaimer.h"
#include "s2/request_queue.h"
#include "s2/shared_memory.h"
#include "s2/status_writer.h"

#include <atomic>
#include <cstdint>
#include <string>
#include <thread>
#include <vector>

namespace s2 {

#ifdef _MSC_VER
#pragma warning(push)
#pragma warning(disable : 4324)  // structure was padded due to alignment specifier
#endif

class worker_pool {
public:
    worker_pool(uint32_t num_workers,
                request_queue& queue,
                const shared_memory_region& input_shm,
                output_writer& writer,
                status_writer& status,
                payload_reclaimer& reclaimer,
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
    payload_reclaimer&          reclaimer_;
    std::string                 xberg_json_;

    // Each of these gets its own cache line.  Every worker increments
    // processed_ on every request and failed_ on every failure, and reads
    // running_ on every idle tick; packed together they shared one line, so each
    // increment invalidated the line the other counters live on and every worker
    // paid a coherence round trip for a counter it did not touch.  request.h
    // already spaces the cross-process structures this way — the process-local
    // hot counters now match.
    alignas(64) std::atomic<bool>     running_{false};
    alignas(64) std::atomic<uint64_t> processed_{0};
    alignas(64) std::atomic<uint64_t> failed_{0};
    std::vector<std::thread>          threads_;
};

#ifdef _MSC_VER
#pragma warning(pop)
#endif

}  // namespace s2

#endif  // S2_WORKER_POOL_H
