/// @file main.cpp
/// @brief S2 server entry point — load config, init logging, run server.
///
/// Usage: pfextractd <config.yaml>

#include "s2/config.h"
#include "s2/server.h"
#include "te/log.h"

#include <exception>
#include <iostream>
#include <string>

namespace {

spdlog::level::level_enum to_level(const std::string& s) {
    if (s == "trace")    return spdlog::level::trace;
    if (s == "debug")    return spdlog::level::debug;
    if (s == "info")     return spdlog::level::info;
    if (s == "warn")     return spdlog::level::warn;
    if (s == "error")    return spdlog::level::err;
    if (s == "critical") return spdlog::level::critical;
    throw std::runtime_error("logging.level must be one of "
                             "trace|debug|info|warn|error|critical, got '" + s + "'");
}

}  // namespace

int main(int argc, char* argv[]) {
    if (argc < 2) {
        std::cerr << "usage: pfextractd <config.yaml>\n";
        return 1;
    }

    // Logging comes up before validation so that validation failures are logged,
    // but after parsing because parsing is what supplies the log settings.
    try {
        auto cfg = s2::server_config::load(argv[1]);

        te::log::config log_cfg;
        log_cfg.level     = to_level(cfg.logging.level);
        log_cfg.log_dir   = cfg.logging.dir;
        log_cfg.filename  = cfg.logging.filename;
        log_cfg.max_size  = cfg.logging.max_size;
        log_cfg.max_files = cfg.logging.max_files;
        te::log::init(log_cfg);

        TE_LOG_INFO("pfextractd starting config={}", argv[1]);

        cfg.validate();

        s2::server srv(std::move(cfg));
        srv.run();

        te::log::shutdown();
        return 0;

    } catch (const std::exception& e) {
        // The logger may or may not be up; stderr always is.
        TE_LOG_CRITICAL("fatal: {}", e.what());
        std::cerr << "fatal: " << e.what() << '\n';
        te::log::shutdown();
        return 1;
    }
}
