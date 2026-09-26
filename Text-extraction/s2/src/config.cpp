/// @file config.cpp
/// @brief YAML config loading and startup validation.

#include "s2/config.h"
#include "s2/request.h"
#include "s2/shared_memory.h"
#include "s2/xberg_processor.h"
#include "te/log.h"
#include "yaml-cpp/yaml.h"

#include <cmath>
#include <sstream>
#include <stdexcept>
#include <thread>

namespace s2 {
namespace {

void json_escape(std::ostringstream& ss, const std::string& s) {
    ss << '"';
    for (const unsigned char c : s) {
        switch (c) {
            case '"':  ss << "\\\""; break;
            case '\\': ss << "\\\\"; break;
            case '\b': ss << "\\b";  break;
            case '\f': ss << "\\f";  break;
            case '\n': ss << "\\n";  break;
            case '\r': ss << "\\r";  break;
            case '\t': ss << "\\t";  break;
            default:
                // Control characters are not legal raw in a JSON string; the
                // previous converter emitted them literally, producing JSON that
                // Xberg rejected for a reason that pointed nowhere useful.
                if (c < 0x20) {
                    static const char* hex = "0123456789abcdef";
                    ss << "\\u00" << hex[(c >> 4) & 0xF] << hex[c & 0xF];
                } else {
                    ss << static_cast<char>(c);
                }
        }
    }
    ss << '"';
}

/// Render a YAML node as JSON for Xberg.
///
/// Scalar typing is delegated to yaml-cpp's own conversions rather than scanning
/// characters: the hand-rolled scan this replaces emitted `007` and `1e5` as bare
/// JSON numbers, both of which are invalid.
void yaml_to_json(std::ostringstream& ss, const YAML::Node& node) {
    if (node.IsMap()) {
        ss << '{';
        bool first = true;
        for (const auto& kv : node) {
            if (!first) ss << ',';
            first = false;
            json_escape(ss, kv.first.as<std::string>());
            ss << ':';
            yaml_to_json(ss, kv.second);
        }
        ss << '}';
        return;
    }
    if (node.IsSequence()) {
        ss << '[';
        bool first = true;
        for (const auto& item : node) {
            if (!first) ss << ',';
            first = false;
            yaml_to_json(ss, item);
        }
        ss << ']';
        return;
    }
    if (!node.IsScalar()) {  // null or undefined
        ss << "null";
        return;
    }

    bool b = false;
    if (YAML::convert<bool>::decode(node, b)) { ss << (b ? "true" : "false"); return; }
    std::int64_t i = 0;
    if (YAML::convert<std::int64_t>::decode(node, i)) { ss << i; return; }
    double d = 0;
    if (YAML::convert<double>::decode(node, d) && std::isfinite(d)) { ss << d; return; }

    const auto s = node.as<std::string>();
    if (s == "null" || s == "~") { ss << "null"; return; }
    json_escape(ss, s);
}

/// Xberg's own default for use_cache is true, which would persist decrypted
/// document text to disk. Nothing in a DLP agent may rely on remembering to set
/// it, so the fallback used when no xberg block is present spells it out.
constexpr const char* kDefaultXbergJson =
    R"({"use_cache":false,"extraction_timeout_secs":30,)"
    R"("disable_ocr":false,"ocr_strategy":{"mode":"auto"}})";

}  // namespace

server_config server_config::load(const std::string& path) {
    const YAML::Node root = YAML::LoadFile(path);
    server_config cfg;

    if (const auto srv = root["server"])
        cfg.workers = srv["workers"].as<uint32_t>(cfg.workers);

    if (const auto in = root["input"])
        if (const auto shm = in["shared_memory"]) {
            cfg.input_shm.name  = shm["name"].as<std::string>("");
            cfg.input_shm.size  = shm["size"].as<std::size_t>(0);
            cfg.input_shm.tmpfs = shm["tmpfs"].as<bool>(false);
        }

    if (const auto st = root["status"])
        if (const auto shm = st["shared_memory"]) {
            cfg.status_shm.name  = shm["name"].as<std::string>("");
            cfg.status_shm.size  = shm["size"].as<std::size_t>(0);
            cfg.status_shm.tmpfs = shm["tmpfs"].as<bool>(false);
        }

    if (const auto out = root["output"]) {
        const auto mode = out["mode"].as<std::string>("shared_memory");
        if (mode == "disk") {
            cfg.output.mode = output_config::mode_t::disk;
        } else if (mode == "shared_memory") {
            cfg.output.mode = output_config::mode_t::shared_memory;
        } else {
            throw std::runtime_error(
                "output.mode must be 'shared_memory' or 'disk', got '" + mode + "'");
        }
        if (const auto shm = out["shared_memory"]) {
            cfg.output.shm.name  = shm["name"].as<std::string>("");
            cfg.output.shm.size  = shm["size"].as<std::size_t>(0);
            cfg.output.shm.tmpfs = shm["tmpfs"].as<bool>(false);
        }
        if (const auto disk = out["disk"])
            cfg.output.disk_dir = disk["directory"].as<std::string>("");
    }

    if (const auto q = root["queue"])
        cfg.queue.capacity = q["capacity"].as<std::size_t>(cfg.queue.capacity);

    if (const auto lim = root["limits"])
        cfg.limits.max_input_bytes =
            lim["max_input_bytes"].as<uint64_t>(cfg.limits.max_input_bytes);

    if (const auto xb = root["xberg"]) {
        if (!xb.IsMap())
            throw std::runtime_error("xberg must be a mapping");
        // Xberg's own default for use_cache is true, so leaving it unset would
        // silently enable the extraction cache and write decrypted document text
        // to disk. Refuse it outright and default it off when unspecified.
        if (const auto uc = xb["use_cache"]; uc && uc.as<bool>(false))
            throw std::runtime_error(
                "xberg.use_cache must be false: the extraction cache would write "
                "decrypted document text to disk");
        YAML::Node effective = YAML::Clone(xb);
        if (!xb["use_cache"]) effective["use_cache"] = false;
        std::ostringstream ss;
        yaml_to_json(ss, effective);
        cfg.xberg.json = ss.str();
    } else {
        cfg.xberg.json = kDefaultXbergJson;
    }

    if (const auto log = root["logging"]) {
        cfg.logging.level     = log["level"].as<std::string>(cfg.logging.level);
        cfg.logging.dir       = log["directory"].as<std::string>("");
        cfg.logging.filename  = log["filename"].as<std::string>(cfg.logging.filename);
        cfg.logging.max_size  = log["max_file_size"].as<std::size_t>(cfg.logging.max_size);
        cfg.logging.max_files = log["max_backup_files"].as<std::size_t>(cfg.logging.max_files);
    }

    return cfg;
}

void server_config::validate() const {
    if (workers == 0 || workers > 1024)
        throw std::runtime_error("server.workers must be 1..1024");

    shared_memory_region::validate_path(input_shm.name);
    if (input_shm.size < sizeof(ring_header) + sizeof(request_descriptor))
        throw std::runtime_error(
            "input.shared_memory.size must hold the ring header plus one descriptor");

    shared_memory_region::validate_path(status_shm.name);
    if (status_shm.size < sizeof(ring_header) + sizeof(completion_status))
        throw std::runtime_error(
            "status.shared_memory.size must hold the ring header plus one slot");

    if (status_shm.name == input_shm.name)
        throw std::runtime_error("status and input shared memory must not share a name");

    if (output.mode == output_config::mode_t::shared_memory) {
        shared_memory_region::validate_path(output.shm.name);
        if (output.shm.size == 0)
            throw std::runtime_error("output.shared_memory.size must be > 0 in shm mode");
        if (output.shm.name == input_shm.name || output.shm.name == status_shm.name)
            throw std::runtime_error(
                "output shared memory must not share a name with the input or status region");
    } else if (output.disk_dir.empty()) {
        throw std::runtime_error("output.disk.directory is required in disk mode");
    }

    if (queue.capacity == 0)
        throw std::runtime_error("queue.capacity must be > 0");

    if (limits.max_input_bytes != 0 && limits.max_input_bytes > input_shm.size)
        throw std::runtime_error(
            "limits.max_input_bytes exceeds input.shared_memory.size");

    if (logging.max_files == 0)
        throw std::runtime_error("logging.max_backup_files must be > 0");
    if (logging.max_size < 4096)
        throw std::runtime_error("logging.max_file_size must be at least 4096");

    // Hand the Xberg block to Xberg. It rejects unknown fields, so this is what
    // guarantees every option we expose is a real, currently supported one —
    // without S2 maintaining a duplicate list that would drift from the library.
    // Constructing the session also proves the config validates, which turns a
    // typo into a startup failure instead of a failure on every request.
    try {
        const xberg_session probe(xberg.json);
        (void)probe;
    } catch (const std::exception& e) {
        throw std::runtime_error(std::string("xberg config rejected: ") + e.what());
    }

    const auto hw = std::thread::hardware_concurrency();
    if (hw != 0 && workers > hw * 4)
        TE_LOG_WARN("server.workers={} is more than 4x the {} detected cores",
                    workers, hw);

    TE_LOG_INFO("config validated: workers={} queue={} max_input={} output={}",
                workers, queue.capacity, limits.max_input_bytes,
                output.mode == output_config::mode_t::shared_memory ? "shm" : "disk");
}

}  // namespace s2
