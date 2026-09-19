/// @file log.cpp
/// @brief Implementation of te::log — async rotating logger via spdlog.
///
/// Follows spdlog's official examples:
///   - rotating_logger_mt for file rotation (thread-safe, size-based)
///   - async_factory for background disk writes (low-latency hot path)
///   - stdout_color_sink_mt for stderr output
///   - multi-sink logger combining both when log_dir is set
///
/// Thread-safety: init() uses std::call_once; get() returns a shared_ptr
/// that is safe to copy across threads.  spdlog's _mt sinks handle the rest.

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

        // Always add stderr with color.
        auto console = std::make_shared<spdlog::sinks::stderr_color_sink_mt>();
        console->set_level(cfg.level);
        sinks.push_back(console);

        // Add rotating file sink if log_dir is set.
        if (!cfg.log_dir.empty()) {
            std::filesystem::create_directories(cfg.log_dir);
            auto path = (std::filesystem::path(cfg.log_dir) / cfg.filename).string();
            auto file = std::make_shared<spdlog::sinks::rotating_file_sink_mt>(
                path, cfg.max_size, cfg.max_files);
            file->set_level(cfg.level);
            sinks.push_back(file);
        }

        // Create async logger with the sinks.
        g_logger = std::make_shared<spdlog::async_logger>(
            "te",
            sinks.begin(), sinks.end(),
            spdlog::thread_pool(),
            spdlog::async_overflow_policy::block);

        g_logger->set_level(cfg.level);
        g_logger->set_pattern(cfg.pattern);

        // Register so spdlog::get("te") also works.
        spdlog::register_logger(g_logger);

        // Flush on warn or above.
        g_logger->flush_on(spdlog::level::warn);
    });
}

std::shared_ptr<spdlog::logger> get() noexcept {
    return g_logger;
}

void shutdown() noexcept {
    if (g_logger) {
        g_logger->flush();
    }
    spdlog::shutdown();
    g_logger.reset();
}

}  // namespace te::log
