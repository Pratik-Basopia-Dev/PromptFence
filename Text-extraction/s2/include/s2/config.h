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

    /// Bytes of the mount reserved for extracted output files.
    ///
    /// The mount holds four things and only one of them was ever counted: the
    /// input region, the status region, xberg's temp directory, and every
    /// committed <id>.txt.  Naming the last two explicitly is what lets
    /// validate() reject a budget that cannot hold what the rest of the config
    /// permits, instead of discovering it as a run of failed fwrites that set
    /// stop_te on clean traffic.  The default is the steady-state working set
    /// the retention sweep (output.retention_secs) is expected to keep, not a
    /// worst case: a single request may legitimately emit more, which is why
    /// there is also headroom above the sum.
    std::size_t output_reserve = 128ull * 1024 * 1024;

    /// Bytes of the mount reserved for xberg's temp directory — OCR scratch
    /// images and the disk spill it uses for documents above its internal
    /// 50 MB threshold.  Unused when xberg_temp_dir is empty, because then the
    /// temp I/O lands outside this mount.
    std::size_t xberg_temp_reserve = 64ull * 1024 * 1024;
};

struct output_config {
    /// Output directory for extracted text files.  On tmpfs this is RAM-speed.
    std::string disk_dir;

    /// Age in seconds after which a committed output file is deleted by the
    /// background sweep.  0 disables the sweep entirely.
    ///
    /// S2 writes <id>.txt and S1 reads it; neither side unlinks it, so without
    /// a bound the directory grows until the tmpfs is full.  S2 is the party
    /// that can fix that alone: it owns the directory and knows what it wrote.
    ///
    /// The window must comfortably exceed S1's call_timeout_ms (30 s in
    /// promptfence.yaml) or the sweep would delete a file S1 is still entitled
    /// to read.  The default is 10x that, so a request that consumed its whole
    /// deadline still has 4.5 minutes of slack.
    uint32_t retention_secs = 300;

    /// How often the sweep runs.  Must be > 0 and <= retention_secs when
    /// retention is enabled, so no file can outlive its window by more than one
    /// interval.
    uint32_t sweep_interval_secs = 30;
};

struct queue_config {
    /// Slots pre-allocated in the internal queue.  This is the backpressure
    /// point: once it is full the reader stops draining the input ring.
    ///
    /// 0 means "derive from server.workers", which is the default: depth beyond
    /// what keeps the workers fed converts directly into queueing delay that
    /// outlives S1's deadline.  See kQueueSlotsPerWorker in config.cpp.
    std::size_t capacity = 0;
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
