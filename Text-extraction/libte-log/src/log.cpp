/// @file log.cpp
/// @brief Implementation of te::log — async rotating logger via spdlog.
///
/// Follows spdlog's official examples:
///   - rotating_logger_mt for file rotation (thread-safe, size-based)
///   - async_factory for background disk writes (low-latency hot path)
///   - stdout_color_sink_mt for stderr output, only when there is no file sink
///
/// Thread-safety: init() uses std::call_once; get() returns a raw pointer to a
/// logger that lives until shutdown().  spdlog's _mt sinks handle the rest.

#include "te/log.h"

#include "spdlog/async.h"
#include "spdlog/sinks/rotating_file_sink.h"
#include "spdlog/sinks/stdout_color_sinks.h"

#include <filesystem>
#include <mutex>
#include <vector>

namespace te::log {

namespace {
std::shared_ptr<spdlog::logger> g_logger;
std::once_flag                  g_init_flag;
}  // namespace

void init(const config& cfg) {
    std::call_once(g_init_flag, [&] {
        // Init spdlog thread pool for async logging.
        spdlog::init_thread_pool(cfg.async_queue_size, cfg.async_threads);

        std::vector<spdlog::sink_ptr> sinks;

        // Add rotating file sink if log_dir is set.
        if (!cfg.log_dir.empty()) {
            std::filesystem::create_directories(cfg.log_dir);
            auto path = (std::filesystem::path(cfg.log_dir) / cfg.filename).string();
            auto file = std::make_shared<spdlog::sinks::rotating_file_sink_mt>(
                path, cfg.max_size, cfg.max_files);
            file->set_level(cfg.level);
            sinks.push_back(file);
        }

        // The stderr sink used to be unconditional, which meant the file sink was
        // never the only sink and a file-logging deployment paid a per-message
        // fflush to an unbuffered stream on top of the file it asked for. It is
        // now added only when it is the only way to see anything, or when asked
        // for explicitly.
        if (sinks.empty() || cfg.stderr_with_file_sink) {
            auto console = std::make_shared<spdlog::sinks::stderr_color_sink_mt>();
            console->set_level(cfg.level);
            sinks.push_back(console);
        }

        // Create async logger with the sinks.
        //
        // The overflow policy stays `block`. `overrun_oldest` would drop the
        // oldest records silently, and in a DLP agent the records worth dropping
        // last are exactly the ones a full queue coincides with: a burst of
        // extraction failures or a limit_exceeded storm. Losing those with no
        // trace would hide a security-relevant event, which is the one outcome
        // this must not have. The failure mode `block` was criticised for — a
        // slow stderr reader stalling every worker behind enqueue — is addressed
        // above by not attaching stderr when a file sink exists; a rotating file
        // sink on tmpfs does not block for long enough to fill an 8192-entry
        // queue.
        g_logger = std::make_shared<spdlog::async_logger>(
            "te",
            sinks.begin(), sinks.end(),
            spdlog::thread_pool(),
            spdlog::async_overflow_policy::block);

        g_logger->set_level(cfg.level);
        g_logger->set_pattern(cfg.pattern);

        // Register so spdlog::get("te") also works.
        spdlog::register_logger(g_logger);

        // Flush on warn or above.  Kept deliberately: this is a DLP component,
        // and a warn or error is precisely the record that must survive the crash
        // or SIGKILL that follows it.  The cost is bounded now that stderr is not
        // a sink by default — the flush is an fflush of the rotating file sink
        // into the page cache, not an fsync and not a per-message write to an
        // unbuffered stream.
        g_logger->flush_on(spdlog::level::warn);
    });
}

spdlog::logger* get() noexcept {
    return g_logger.get();
}

void shutdown() noexcept {
    if (g_logger) {
        g_logger->flush();
    }
    spdlog::shutdown();
    g_logger.reset();
}

}  // namespace te::log
