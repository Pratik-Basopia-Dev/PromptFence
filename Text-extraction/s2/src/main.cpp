/// @file main.cpp
/// @brief S2 server entry point — load config, init logging, run server.
///
/// Usage: pfextractd <config.yaml>

#include "s2/config.h"
#include "s2/server.h"
#include "te/log.h"

#include <cstdlib>
#include <exception>
#include <iostream>

int main(int argc, char* argv[]) {
    if (argc < 2) {
        std::cerr << "usage: pfextractd <config.yaml>\n";
        return 1;
    }

    try {
        // 1. Load and validate configuration.
        auto cfg = s2::server_config::load(argv[1]);
        cfg.validate();

        // 2. Initialize logging.
        te::log::config log_cfg;
        log_cfg.log_dir  = cfg.logging.file;
        log_cfg.max_size = cfg.logging.max_size;
        log_cfg.max_files = cfg.logging.max_files;

        // Map level string to spdlog level.
        if (cfg.logging.level == "trace")    log_cfg.level = spdlog::level::trace;
        else if (cfg.logging.level == "debug") log_cfg.level = spdlog::level::debug;
        else if (cfg.logging.level == "warn")  log_cfg.level = spdlog::level::warn;
        else if (cfg.logging.level == "error") log_cfg.level = spdlog::level::err;
        else                                   log_cfg.level = spdlog::level::info;

        te::log::init(log_cfg);

        TE_LOG_INFO("pfextractd starting config={}", argv[1]);

        // 3. Run server (blocks until SIGINT/SIGTERM).
        s2::server srv(std::move(cfg));
        srv.run();

        te::log::shutdown();
        return 0;

    } catch (const std::exception& e) {
        std::cerr << "fatal: " << e.what() << '\n';
        te::log::shutdown();
        return 1;
    }
}
