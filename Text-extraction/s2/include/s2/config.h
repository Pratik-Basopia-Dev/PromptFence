/// @file config.h
/// @brief S2 server configuration — loaded from YAML, validated at startup.

#ifndef S2_CONFIG_H
#define S2_CONFIG_H

#include <cstddef>
#include <cstdint>
#include <string>

namespace s2 {

struct shm_config {
    std::string name;
    std::size_t size = 0;     ///< Bytes; used when S2 creates the region.
};

/// Central tmpfs configuration — one block controls all RAM-backed storage.
///
/// When enabled, S2 mounts a single RAM-backed filesystem that hosts both
/// the shared-memory region files AND xberg's internal temp I/O (OCR
/// scratch images, disk spill for documents > 50 MB).
///
/// Platform mechanisms:
///   Linux:   mount(2) tmpfs      — needs CAP_SYS_ADMIN
///   macOS:   hdiutil RAM disk    — no root needed
///   Windows: page-file VHD       — no admin needed
struct tmpfs_config {
    bool enabled = false;      ///< Verify + warn if path is not on tmpfs.
    bool auto_mount = false;   ///< Mount a RAM-backed filesystem if not already tmpfs.

    /// Mount point for the RAM-backed filesystem.  Required when enabled.
    /// All shm region files should have their parent directory under this path.
    std::string path;

    /// Total size of the tmpfs mount in bytes.  Must be > 0 when enabled.
    /// Must be large enough to hold all shm region files + xberg temp headroom.
    std::size_t size = 0;

    /// Subdirectory under the tmpfs mount for xberg's internal temp I/O.
    /// S2 sets TMPDIR (Unix) / TEMP (Windows) to this path before starting
    /// workers.  Empty = no override (xberg uses system default /tmp or %TEMP%).
    std::string xberg_temp_dir;
};

struct output_config {
    /// Output directory for extracted text files.  On tmpfs this is RAM-speed.
    std::string disk_dir;
};

struct queue_config {
    /// Slots pre-allocated in the internal queue.  This is the backpressure
    /// point: once it is full the reader stops draining the input ring.
    std::size_t capacity = 4096;
};

struct limits_config {
    /// Largest input S2 will accept, as declared by the descriptor.  0 disables
    /// the check and falls back to the input region's size.
    uint64_t max_input_bytes = 64ull * 1024 * 1024;
};

struct log_config {
    std::string level = "info";
    std::string dir;                        ///< Empty = stderr only.
    std::string filename  = "pfextractd.log";
    std::size_t max_size  = 10 * 1024 * 1024;
    std::size_t max_files = 5;
};

struct xberg_config {
    /// The YAML `xberg:` block rendered as JSON and passed verbatim to
    /// xberg_extraction_config_from_json.  S2 keeps no second schema: Xberg
    /// rejects unknown fields, so its own parser is what validates the options
    /// and names any that are wrong.
    std::string json;
};

struct server_config {
    uint32_t      workers = 4;
    shm_config    input_shm;
    shm_config    status_shm;
    output_config output;
    queue_config  queue;
    limits_config limits;
    tmpfs_config  tmpfs;       ///< Central RAM-backed storage configuration.
    xberg_config  xberg;
    log_config    logging;

    /// Load from a YAML file.  Throws on parse error.
    static server_config load(const std::string& path);

    /// Validate every field, including handing the Xberg block to Xberg itself.
    /// Throws std::runtime_error with a specific message on the first problem.
    void validate() const;
};

}  // namespace s2

#endif  // S2_CONFIG_H
