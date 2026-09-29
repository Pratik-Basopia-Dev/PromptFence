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

/// Queue slots per worker when queue.capacity is not set explicitly.
///
/// The queue exists to keep every worker fed across the gap between one
/// dequeue and the next; depth beyond that converts one-for-one into waiting
/// time.  At a realistic 200 ms per document, four workers and the previous
/// 4096 slots put the last admitted request 205 s from being looked at, while
/// S1 abandons it after call_timeout_ms (30 s) — so S2 spent an extraction and
/// an output file on a result nobody would read.  Four per worker is one in
/// flight plus three staged, and everything above that stays in the input ring
/// as an undrained descriptor, which is where the backpressure belongs: S0 sees
/// it there, and the payload is not pinned by a queue slot S2 will not reach in
/// time.
constexpr std::size_t kQueueSlotsPerWorker = 4;

/// Floor on output.retention_secs.
///
/// S1's call_timeout_ms is 30 s, so a request can legitimately still be waiting
/// for its output 30 s after S2 committed it.  Anything at or below that would
/// make the sweep race a reader that has not given up yet; 2x is the smallest
/// window that cannot.
constexpr uint32_t kMinRetentionSecs = 60;

}  // namespace

server_config server_config::load(const std::string& path) {
    const YAML::Node root = YAML::LoadFile(path);
    server_config cfg;

    if (const auto srv = root["server"])
        cfg.workers = srv["workers"].as<uint32_t>(cfg.workers);

    if (const auto in = root["input"])
        if (const auto shm = in["shared_memory"]) {
            cfg.input_shm.name = shm["name"].as<std::string>("");
            cfg.input_shm.size = shm["size"].as<std::size_t>(0);
        }

    if (const auto st = root["status"])
        if (const auto shm = st["shared_memory"]) {
            cfg.status_shm.name = shm["name"].as<std::string>("");
            cfg.status_shm.size = shm["size"].as<std::size_t>(0);
        }

    if (const auto out = root["output"]) {
        cfg.output.disk_dir = out["directory"].as<std::string>("");
        cfg.output.retention_secs =
            out["retention_secs"].as<uint32_t>(cfg.output.retention_secs);
        cfg.output.sweep_interval_secs =
            out["sweep_interval_secs"].as<uint32_t>(cfg.output.sweep_interval_secs);
    }

    if (const auto q = root["queue"])
        cfg.queue.capacity = q["capacity"].as<std::size_t>(cfg.queue.capacity);

    // Resolve the derived queue depth here rather than in validate(), so every
    // consumer — including a caller that skips validate() — sees a real slot
    // count and nothing has to re-derive it.
    if (cfg.queue.capacity == 0)
        cfg.queue.capacity = kQueueSlotsPerWorker * cfg.workers;

    if (const auto lim = root["limits"])
        cfg.limits.max_input_bytes =
            lim["max_input_bytes"].as<uint64_t>(cfg.limits.max_input_bytes);

    // ---- tmpfs: central RAM-backed storage config ----
    if (const auto tf = root["tmpfs"]) {
        cfg.tmpfs.enabled      = tf["enabled"].as<bool>(false);
        cfg.tmpfs.auto_mount   = tf["auto_mount"].as<bool>(false);
        cfg.tmpfs.path         = tf["path"].as<std::string>("");
        cfg.tmpfs.size         = tf["size"].as<std::size_t>(0);
        cfg.tmpfs.xberg_temp_dir = tf["xberg_temp_dir"].as<std::string>("");
        cfg.tmpfs.output_reserve =
            tf["output_reserve"].as<std::size_t>(cfg.tmpfs.output_reserve);
        cfg.tmpfs.xberg_temp_reserve =
            tf["xberg_temp_reserve"].as<std::size_t>(cfg.tmpfs.xberg_temp_reserve);
    }

    if (const auto xb = root["xberg"]) {
        if (!xb.IsMap())
            throw std::runtime_error("xberg must be a mapping");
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

    if (output.disk_dir.empty())
        throw std::runtime_error("output.directory is required");

    // Nothing else unlinks the output, so a disabled sweep is a deliberate
    // choice (tests, or a deployment where something outside S2 reaps the
    // directory) rather than the default.  When it is on, the window has to be
    // wider than the reader's own deadline.
    if (output.retention_secs != 0) {
        if (output.retention_secs < kMinRetentionSecs)
            throw std::runtime_error(
                "output.retention_secs must be at least 60: S1 waits up to "
                "call_timeout_ms (30s) for an output, so a shorter window "
                "would let the sweep delete a file a live request still needs");
        if (output.sweep_interval_secs == 0)
            throw std::runtime_error(
                "output.sweep_interval_secs must be > 0 when retention is enabled");
        if (output.sweep_interval_secs > output.retention_secs)
            throw std::runtime_error(
                "output.sweep_interval_secs must not exceed "
                "output.retention_secs, or files outlive their window by a "
                "whole interval");
    }

    // queue.capacity == 0 means "derive from workers" and load() has already
    // resolved it; reaching here with 0 means a hand-built config, which would
    // give moodycamel a zero-slot queue.
    if (queue.capacity == 0)
        throw std::runtime_error("queue.capacity must be > 0");

    if (limits.max_input_bytes != 0 && limits.max_input_bytes > input_shm.size)
        throw std::runtime_error(
            "limits.max_input_bytes exceeds input.shared_memory.size");

    if (logging.max_files == 0)
        throw std::runtime_error("logging.max_backup_files must be > 0");
    if (logging.max_size < 4096)
        throw std::runtime_error("logging.max_file_size must be at least 4096");

    // ---- tmpfs validation ----
    if (tmpfs.auto_mount && !tmpfs.enabled)
        throw std::runtime_error(
            "tmpfs.auto_mount requires tmpfs.enabled to be true");

    if (tmpfs.enabled) {
        if (tmpfs.path.empty())
            throw std::runtime_error(
                "tmpfs.path is required when tmpfs.enabled is true");
        if (tmpfs.size == 0)
            throw std::runtime_error(
                "tmpfs.size must be > 0 when tmpfs.enabled is true");
    }

    if (!tmpfs.path.empty())
        shared_memory_region::validate_path(tmpfs.path);

    if (!tmpfs.xberg_temp_dir.empty())
        shared_memory_region::validate_path(tmpfs.xberg_temp_dir);

    // Checked after the path shapes above: a malformed path is a more specific
    // complaint than an arithmetic one, and reporting it first points at the
    // actual typo.
    if (tmpfs.enabled) {
        // The RAM-backed budget has to hold everything the rest of the config
        // permits to be resident at once, not just the regions:
        //
        //   input region + status region + output reserve + xberg temp reserve
        //
        // The two regions are exact — they are files of a fixed size that S2 or
        // S0 creates up front and that become fully resident, since the input
        // ring's data area is written across its whole length over a process
        // lifetime.  The two reserves are declared rather than derived: the real
        // ceilings live inside xberg's own config (max_content_size, the 50 MB
        // disk-spill threshold) which S2 passes through as opaque JSON and
        // cannot read.  Declaring them is what makes this check honest — the
        // number that fails here is the same number the operator sized the
        // mount against.
        //
        // Sizing it wrong used to surface as fwrite failures inside
        // json_unescape_to_file, which set stop_te and made every subsequent
        // document report truncated on clean traffic.  That is a permanent DLP
        // degradation from an arithmetic mistake, so it belongs at startup.
        const std::size_t regions = input_shm.size + status_shm.size;
        const std::size_t xberg_temp =
            tmpfs.xberg_temp_dir.empty() ? 0 : tmpfs.xberg_temp_reserve;
        const std::size_t required = regions + tmpfs.output_reserve + xberg_temp;
        if (required > tmpfs.size)
            throw std::runtime_error(
                "tmpfs.size (" + std::to_string(tmpfs.size) +
                ") is smaller than what this config permits in flight: input(" +
                std::to_string(input_shm.size) + ") + status(" +
                std::to_string(status_shm.size) + ") + output_reserve(" +
                std::to_string(tmpfs.output_reserve) + ") + xberg_temp(" +
                std::to_string(xberg_temp) + ") = " + std::to_string(required));

        TE_LOG_INFO("tmpfs budget: size={} required={} headroom={}",
                    tmpfs.size, required, tmpfs.size - required);
    }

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
                workers, queue.capacity, limits.max_input_bytes, output.disk_dir);
}

}  // namespace s2
