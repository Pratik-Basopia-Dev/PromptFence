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
    std::size_t size = 0;   ///< Bytes; used when S2 creates the region.
    bool        tmpfs = false; ///< If true, verify/mount tmpfs at parent dir on startup.
};

struct output_config {
    enum class mode_t { shared_memory, disk };
    mode_t       mode = mode_t::shared_memory;
    shm_config   shm;
    std::string  disk_dir;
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
