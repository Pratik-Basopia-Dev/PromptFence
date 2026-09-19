/// @file config.cpp
/// @brief YAML config loading and validation.

#include "s2/config.h"
#include "te/log.h"
#include "yaml-cpp/yaml.h"

#include <stdexcept>
#include <sstream>

namespace s2 {

static std::string yaml_to_json(const YAML::Node& node) {
    // Convert a YAML node to a JSON string for xberg_extraction_config_from_json.
    std::ostringstream ss;
    if (node.IsMap()) {
        ss << '{';
        bool first = true;
        for (auto it = node.begin(); it != node.end(); ++it) {
            if (!first) ss << ',';
            first = false;
            ss << '"' << it->first.as<std::string>() << '"' << ':';
            ss << yaml_to_json(it->second);
        }
        ss << '}';
    } else if (node.IsSequence()) {
        ss << '[';
        bool first = true;
        for (const auto& item : node) {
            if (!first) ss << ',';
            first = false;
            ss << yaml_to_json(item);
        }
        ss << ']';
    } else if (node.IsNull()) {
        ss << "null";
    } else {
        auto s = node.as<std::string>();
        // Detect booleans and numbers.
        if (s == "true" || s == "false" || s == "null") {
            ss << s;
        } else {
            // Try as number.
            bool is_num = !s.empty();
            bool has_dot = false;
            for (std::size_t i = 0; i < s.size(); ++i) {
                char c = s[i];
                if (c == '-' && i == 0) continue;
                if (c == '.' && !has_dot) { has_dot = true; continue; }
                if (c < '0' || c > '9') { is_num = false; break; }
            }
            if (is_num && !s.empty() && s != "-") {
                ss << s;
            } else {
                // String — escape quotes.
                ss << '"';
                for (char c : s) {
                    if (c == '"') ss << '\\';
                    if (c == '\\') ss << '\\';
                    ss << c;
                }
                ss << '"';
            }
        }
    }
    return ss.str();
}

server_config server_config::load(const std::string& path) {
    YAML::Node root = YAML::LoadFile(path);
    server_config cfg;

    // server.workers
    if (auto srv = root["server"]) {
        cfg.workers = srv["workers"].as<uint32_t>(cfg.workers);
    }

    // input.shared_memory
    if (auto in = root["input"]) {
        if (auto shm = in["shared_memory"]) {
            cfg.input_shm.name = shm["name"].as<std::string>("");
            cfg.input_shm.size = shm["size"].as<std::size_t>(0);
        }
    }

    // output
    if (auto out = root["output"]) {
        auto mode_str = out["mode"].as<std::string>("shared_memory");
        if (mode_str == "disk") {
            cfg.output.mode = output_config::mode_t::disk;
        } else {
            cfg.output.mode = output_config::mode_t::shared_memory;
        }
        if (auto shm = out["shared_memory"]) {
            cfg.output.shm.name = shm["name"].as<std::string>("");
            cfg.output.shm.size = shm["size"].as<std::size_t>(0);
        }
        if (auto disk = out["disk"]) {
            cfg.output.disk_dir = disk["directory"].as<std::string>("");
        }
    }

    // xberg — convert entire YAML sub-tree to JSON for xberg.
    if (auto xb = root["xberg"]) {
        cfg.xberg.json = yaml_to_json(xb);
    } else {
        // Safe defaults: no cache, OCR auto, 30s timeout.
        cfg.xberg.json = R"({"use_cache":false,"extraction_timeout_secs":30,"disable_ocr":false,"ocr_strategy":{"mode":"auto"}})";
    }

    // logging
    if (auto log = root["logging"]) {
        cfg.logging.level     = log["level"].as<std::string>(cfg.logging.level);
        cfg.logging.file      = log["file"].as<std::string>("");
        cfg.logging.max_size  = log["max_file_size"].as<std::size_t>(cfg.logging.max_size);
        cfg.logging.max_files = log["max_backup_files"].as<std::size_t>(cfg.logging.max_files);
    }

    return cfg;
}

void server_config::validate() const {
    if (workers == 0 || workers > 256)
        throw std::runtime_error("server.workers must be 1..256");

    if (input_shm.name.empty())
        throw std::runtime_error("input.shared_memory.name is required");
    if (input_shm.size == 0)
        throw std::runtime_error("input.shared_memory.size must be > 0");

    if (output.mode == output_config::mode_t::shared_memory) {
        if (output.shm.name.empty())
            throw std::runtime_error("output.shared_memory.name is required in shm mode");
        if (output.shm.size == 0)
            throw std::runtime_error("output.shared_memory.size must be > 0 in shm mode");
    } else {
        if (output.disk_dir.empty())
            throw std::runtime_error("output.disk.directory is required in disk mode");
    }

    if (xberg.json.empty())
        throw std::runtime_error("xberg config is empty");

    TE_LOG_INFO("config validated: workers={} input_shm={} ({}B) output={}",
                workers, input_shm.name, input_shm.size,
                output.mode == output_config::mode_t::shared_memory ? "shm" : "disk");
}

}  // namespace s2
