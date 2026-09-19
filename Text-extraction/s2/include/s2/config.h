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
    std::size_t size = 0;  // bytes
};

struct output_config {
    enum class mode_t { shared_memory, disk };
    mode_t      mode = mode_t::shared_memory;
    shm_config  shm;
    std::string disk_dir;
};

struct log_config {
    std::string level     = "info";
    std::string file;                       // empty = stderr only
    std::size_t max_size  = 10 * 1024 * 1024;
    std::size_t max_files = 5;
};

struct xberg_config {
    /// Raw JSON string passed directly to xberg_extraction_config_from_json.
    /// Built from the YAML xberg section — no second abstraction layer.
    std::string json;
};

struct server_config {
    uint32_t     workers = 4;
    shm_config   input_shm;
    output_config output;
    xberg_config  xberg;
    log_config    logging;

    /// Load from YAML file.  Throws on parse/validation error.
    static server_config load(const std::string& path);

    /// Validate all fields.  Throws with a clear message on failure.
    void validate() const;
};

}  // namespace s2

#endif  // S2_CONFIG_H
