/// @file log.h
/// @brief Shared logging for all TE C++ libraries.
///
/// Usage:
/// @code
///   #include "te/log.h"
///
///   // Initialize once at startup (e.g. in main() or daemon init).
///   te::log::init({
///       .level       = spdlog::level::info,
///       .log_dir     = "/var/log/te",       // omit for stderr-only
///       .max_size    = 10 * 1024 * 1024,    // 10 MB per file
///       .max_files   = 5,                   // keep 5 rotated files
///   });
///
///   // Log from anywhere — thread-safe, low-latency.
///   TE_LOG_INFO("detect mime={} bytes={}", mime, len);
///   TE_LOG_WARN("extraction timeout job={}", job_id);
///   TE_LOG_ERROR("xberg error code={}", ec);
///
///   // Shutdown before exit (flushes pending writes).
///   te::log::shutdown();
/// @endcode
///
/// Design:
///   - Thread-safe: spdlog's _mt sinks + async logger.
///   - Log rotation: rotating_file_sink with configurable size/count.
///   - Low-latency: async logging (background thread writes to disk).
///   - Low footprint: header-only macros compile to a single pointer
///     check + format call.  spdlog is used header-only via 3p/.
///   - Configurable: level, pattern, file path, rotation params.
///   - SAFETY: macros never log document content — only job IDs, MIME
///     types, byte counts, status codes, and timings.
///
/// The TE_LOG_* macros expand to spdlog calls on the "te" logger.
/// If init() was never called, they safely no-op.

#ifndef TE_LOG_H
#define TE_LOG_H

#include "spdlog/spdlog.h"
#include "spdlog/logger.h"

#include <cstddef>
#include <memory>
#include <string>
#include <string_view>

namespace te::log {

/// Logging configuration.
struct config {
    spdlog::level::level_enum level = spdlog::level::info;

    /// Directory for log files.  Empty = stderr only (no file sink).
    std::string log_dir;

    /// Base filename (inside log_dir).  Default: "te.log".
    std::string filename = "te.log";

    /// Max bytes per log file before rotation.  Default: 10 MB.
    std::size_t max_size = 10 * 1024 * 1024;

    /// Max rotated files to keep.  Default: 5.
    std::size_t max_files = 5;

    /// Log pattern (spdlog format).
    /// Default: "[%Y-%m-%d %H:%M:%S.%e] [%l] [tid %t] %v"
    std::string pattern = "[%Y-%m-%d %H:%M:%S.%e] [%l] [tid %t] %v";

    /// Async queue size (power of 2).  Default: 8192.
    std::size_t async_queue_size = 8192;

    /// Number of background threads.  Default: 1.
    std::size_t async_threads = 1;
};

/// Initialize the "te" logger.  Call once at startup.
/// Safe to call multiple times — subsequent calls are no-ops.
void init(const config& cfg = {});

/// Get the shared logger.  Returns nullptr if init() was never called.
std::shared_ptr<spdlog::logger> get() noexcept;

/// Flush and shut down.  Call before exit.
void shutdown() noexcept;

}  // namespace te::log

// ---------------------------------------------------------------------------
// Convenience macros — safe no-op if logger is null.
// ---------------------------------------------------------------------------

#define TE_LOG_TRACE(...)    do { auto _l = te::log::get(); if (_l) _l->trace(__VA_ARGS__);    } while(0)
#define TE_LOG_DEBUG(...)    do { auto _l = te::log::get(); if (_l) _l->debug(__VA_ARGS__);    } while(0)
#define TE_LOG_INFO(...)     do { auto _l = te::log::get(); if (_l) _l->info(__VA_ARGS__);     } while(0)
#define TE_LOG_WARN(...)     do { auto _l = te::log::get(); if (_l) _l->warn(__VA_ARGS__);     } while(0)
#define TE_LOG_ERROR(...)    do { auto _l = te::log::get(); if (_l) _l->error(__VA_ARGS__);    } while(0)
#define TE_LOG_CRITICAL(...) do { auto _l = te::log::get(); if (_l) _l->critical(__VA_ARGS__); } while(0)

#endif  // TE_LOG_H
