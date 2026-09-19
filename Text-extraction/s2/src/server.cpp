/// @file server.cpp
/// @brief Top-level S2 server — wires components and manages lifecycle.

#include "s2/server.h"
#include "te/log.h"

#include <csignal>
#include <atomic>
#include <condition_variable>
#include <mutex>

namespace s2 {

// Global shutdown signal for the signal handler.
static std::atomic<bool> g_shutdown{false};
static std::mutex        g_shutdown_mu;
static std::condition_variable g_shutdown_cv;

static void signal_handler(int sig) {
    (void)sig;
    g_shutdown.store(true, std::memory_order_release);
    g_shutdown_cv.notify_all();
}

server::server(server_config cfg)
    : cfg_(std::move(cfg)),
      queue_(4096) {}

void server::run() {
    TE_LOG_INFO("S2 server starting: workers={} input_shm={} output={}",
                cfg_.workers, cfg_.input_shm.name,
                cfg_.output.mode == output_config::mode_t::shared_memory ? "shm" : "disk");

    // 1. Open input shared memory.
    input_shm_ = std::make_unique<shared_memory_region>(
        cfg_.input_shm.name, cfg_.input_shm.size, true);

    // 2. Create output writer.
    writer_ = std::make_unique<output_writer>(cfg_.output);

    // 3. Create and start shared-memory reader.
    reader_ = std::make_unique<shm_reader>(*input_shm_, queue_);
    reader_->start();

    // 4. Create and start worker pool.
    workers_ = std::make_unique<worker_pool>(
        cfg_.workers, queue_, *writer_, cfg_.xberg);
    workers_->start();

    // 5. Install signal handlers for graceful shutdown.
    std::signal(SIGINT,  signal_handler);
    std::signal(SIGTERM, signal_handler);

    TE_LOG_INFO("S2 server running — waiting for shutdown signal");

    // 6. Block until shutdown.
    {
        std::unique_lock<std::mutex> lock(g_shutdown_mu);
        g_shutdown_cv.wait(lock, [] { return g_shutdown.load(); });
    }

    TE_LOG_INFO("S2 server shutting down...");
    stop();
    TE_LOG_INFO("S2 server stopped");
}

void server::stop() noexcept {
    // Order matters: stop reader first (no new enqueues), then drain workers.
    if (reader_)  reader_->stop();
    if (workers_) workers_->stop();

    // Cleanup shared memory.
    input_shm_.reset();
    writer_.reset();
}

}  // namespace s2
