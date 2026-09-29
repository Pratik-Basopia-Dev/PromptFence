/// @file server.cpp
/// @brief Top-level S2 server — wires components and manages lifecycle.

#include "s2/server.h"
#include "s2/tmpfs.h"
#include "te/log.h"

#include <chrono>
#include <csignal>
#include <cstdlib>
#include <exception>
#include <filesystem>
#include <thread>

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#endif

namespace s2 {
namespace {

/// The only mutable global, and it exists because a signal handler cannot be
/// given context. It is `volatile sig_atomic_t` because that is the sole type a
/// handler may portably touch.
volatile std::sig_atomic_t g_signalled = 0;

extern "C" void on_signal(int) {
    // Assigning the flag is the whole handler. The previous version called
    // condition_variable::notify_all() here, which locks a mutex and allocates:
    // neither is async-signal-safe, and a signal delivered while the same mutex
    // was held could deadlock the process during shutdown.
    g_signalled = 1;
}

/// How often run() checks the shutdown flag. Polling a flag is the price of
/// keeping the handler trivial; 100 ms is imperceptible for a shutdown and costs
/// ten wake-ups a second on one thread.
constexpr auto kShutdownPoll = std::chrono::milliseconds(100);

}  // namespace

server::server(server_config cfg)
    : cfg_(std::move(cfg)),
      queue_(cfg_.queue.capacity) {}

server::~server() {
    shutdown();
}

void server::run() {
    TE_LOG_INFO("S2 server starting: workers={} input={} status={} output={}",
                cfg_.workers, cfg_.input_shm.name, cfg_.status_shm.name,
                cfg_.output.disk_dir);

    g_signalled = 0;

    // ---- tmpfs: RAM-backed storage for shm regions + xberg temp I/O ----
    // Both path and size are required when enabled (validated in config.cpp).
    if (cfg_.tmpfs.enabled) {
        if (cfg_.tmpfs.auto_mount) {
            // mount_tmpfs logs its own outcome — mounted, already RAM-backed,
            // or warned-and-continuing. Do not claim "mounted" on top of it.
            tmpfs_path_ = mount_tmpfs(cfg_.tmpfs.path, cfg_.tmpfs.size);
        } else {
            ensure_tmpfs(cfg_.tmpfs.path, cfg_.tmpfs.size);
        }
    }

    // Redirect xberg's internal temp I/O (OCR scratch, disk spill for docs
    // > 50 MB) to the tmpfs mount.  Xberg reads TMPDIR (Unix) / TEMP (Windows).
    if (!cfg_.tmpfs.xberg_temp_dir.empty()) {
        std::error_code tec;
        std::filesystem::create_directories(cfg_.tmpfs.xberg_temp_dir, tec);
#ifdef _WIN32
        SetEnvironmentVariableA("TEMP", cfg_.tmpfs.xberg_temp_dir.c_str());
        SetEnvironmentVariableA("TMP",  cfg_.tmpfs.xberg_temp_dir.c_str());
#else
        ::setenv("TMPDIR", cfg_.tmpfs.xberg_temp_dir.c_str(), 1);
#endif
        TE_LOG_INFO("xberg temp dir overridden to '{}'", cfg_.tmpfs.xberg_temp_dir);
    }

    // Open the input region, or create it if it doesn't exist yet.
    // In production S0 creates it first; in testing S2 may start first.
    input_shm_ = std::make_unique<shared_memory_region>(
        cfg_.input_shm.name, cfg_.input_shm.size,
        shared_memory_region::open_mode::open_or_create);

    // Guard: region must be large enough to hold the ring header.
    if (input_shm_->size() < sizeof(ring_header))
        throw std::runtime_error("input region too small for ring header");

    // If we created the region (capacity == 0), initialize the ring header.
    auto* hdr = reinterpret_cast<ring_header*>(input_shm_->base());
    if (hdr->capacity == 0) {
        const uint64_t cap = std::min<uint64_t>(4096,
            (input_shm_->size() - sizeof(ring_header)) / sizeof(request_descriptor));
        new (&hdr->write_pos) std::atomic<uint64_t>(0);
        new (&hdr->read_pos)  std::atomic<uint64_t>(0);
        hdr->capacity = cap;
        TE_LOG_INFO("initialized input ring: capacity={}", cap);
    }

    // capacity is producer-supplied, and the reclaimer sizes a table from it, so
    // it has to be sanity-checked here rather than at the reader's own geometry
    // check further down — by then the allocation would already have happened.
    const uint64_t max_slots =
        (input_shm_->size() - sizeof(ring_header)) / sizeof(request_descriptor);
    if (hdr->capacity == 0 || hdr->capacity > max_slots) {
        throw std::runtime_error(
            "input ring capacity " + std::to_string(hdr->capacity) +
            " does not fit the region (max " + std::to_string(max_slots) + ")");
    }

    // Owns the payload-reclamation cursor for this ring. Created here because the
    // header and its capacity are settled by now, and both the workers (which
    // release) and the reader (which admits) need the same instance.
    reclaimer_ = std::make_unique<payload_reclaimer>(*hdr, hdr->capacity);

    status_ = std::make_unique<status_writer>(cfg_.status_shm.name, cfg_.status_shm.size);
    writer_ = std::make_unique<output_writer>(cfg_.output);

    // Workers start before the reader so no request can sit in the queue waiting
    // for a consumer that does not exist yet.
    workers_ = std::make_unique<worker_pool>(
        cfg_.workers, queue_, *input_shm_, *writer_, *status_, *reclaimer_,
        cfg_.xberg.json);
    workers_->start();

    reader_ = std::make_unique<shm_reader>(
        *input_shm_, queue_, *status_, *reclaimer_, cfg_.limits.max_input_bytes);
    reader_->start();

    std::signal(SIGINT, on_signal);
    std::signal(SIGTERM, on_signal);

    TE_LOG_INFO("S2 server running");

    while (g_signalled == 0)
        std::this_thread::sleep_for(kShutdownPoll);

    TE_LOG_INFO("S2 server shutting down");
    shutdown();
    TE_LOG_INFO("S2 server stopped");
}

void server::stop() noexcept {
    g_signalled = 1;
}

void server::shutdown() noexcept {
    // Order is the point: stop the reader first so nothing new is enqueued, then
    // let the workers drain what was already accepted, and only then release the
    // mapping and the writers they were using.
    try {
        if (reader_)  reader_->stop();
        if (workers_) workers_->stop();
    } catch (const std::exception& e) {
        TE_LOG_ERROR("shutdown error: {}", e.what());
    } catch (...) {
        TE_LOG_ERROR("unknown shutdown error");
    }

    reader_.reset();
    workers_.reset();
    // After both users are gone, and before the mapping it publishes into.
    reclaimer_.reset();
    writer_.reset();
    status_.reset();
    input_shm_.reset();

    // Unmount RAM-backed storage last — after all mappings are released.
    if (!tmpfs_path_.empty()) {
        unmount_tmpfs(tmpfs_path_);
        tmpfs_path_.clear();
    }
}

}  // namespace s2
