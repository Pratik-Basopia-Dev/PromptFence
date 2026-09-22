/// @file output_writer.cpp
/// @brief Writes extraction output to shared memory or disk.
///
/// Two files per request:
///   <request_id>.txt        — extracted UTF-8 text (content only)
///   <request_id>.meta.json  — metadata JSON (everything except content)

#include "s2/output_writer.h"
#include "te/log.h"

#include <cerrno>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <stdexcept>
#include <system_error>

namespace s2 {

output_writer::output_writer(const output_config& cfg)
    : cfg_(cfg) {
    if (cfg_.mode == output_config::mode_t::shared_memory) {
        shm_ = std::make_unique<shared_memory_region>(
            cfg_.shm.name, cfg_.shm.size,
            shared_memory_region::open_mode::open_or_create);
        TE_LOG_INFO("output_writer: shm mode name={} size={}",
                    cfg_.shm.name, shm_->size());
    } else {
        std::error_code ec;
        std::filesystem::create_directories(cfg_.disk_dir, ec);
        if (ec && !std::filesystem::is_directory(cfg_.disk_dir))
            throw std::runtime_error("cannot create output directory '" +
                                     cfg_.disk_dir + "': " + ec.message());
        TE_LOG_INFO("output_writer: disk mode dir={}", cfg_.disk_dir);
    }
}

output_writer::write_result output_writer::write(uint64_t request_id,
                                                  std::string_view content,
                                                  std::string_view metadata) noexcept {
    if (cfg_.mode == output_config::mode_t::shared_memory)
        return write_shm(request_id, content, metadata);
    return write_disk(request_id, content, metadata);
}

// -- Shared-memory mode: content only (metadata is small, goes to status) ----

output_writer::write_result output_writer::write_shm(uint64_t request_id,
                                                      std::string_view content,
                                                      std::string_view /*metadata*/) noexcept {
    const uint64_t size = content.size();
    const uint64_t cap  = shm_->size();

    uint64_t offset = used_.load(std::memory_order_relaxed);
    for (;;) {
        if (size > cap - offset) {
            TE_LOG_ERROR("output_writer: region full, request {} needs {} of {} free",
                         request_id, size, cap - offset);
            return {0, 0, te_status::output_failed};
        }
        if (used_.compare_exchange_weak(offset, offset + size,
                                        std::memory_order_relaxed,
                                        std::memory_order_relaxed))
            break;
    }

    std::memcpy(shm_->base() + offset, content.data(), size);
    return {offset, size, te_status::passed};
}

// -- Disk mode: two files per request ----------------------------------------

/// Write one file atomically: .part → fwrite → fflush → fclose → rename.
static bool write_file_atomic(const std::filesystem::path& final_path,
                               std::string_view data) noexcept {
    auto part_path = final_path;
    part_path += ".part";

    std::FILE* f = std::fopen(part_path.string().c_str(), "wb");
    if (!f) return false;

    bool ok = true;
    if (!data.empty())
        ok = std::fwrite(data.data(), 1, data.size(), f) == data.size();
    if (ok) ok = std::fflush(f) == 0;
    if (std::fclose(f) != 0) ok = false;

    if (!ok) {
        std::error_code ec;
        std::filesystem::remove(part_path, ec);
        return false;
    }

    std::error_code ec;
    std::filesystem::rename(part_path, final_path, ec);
    if (ec) {
        std::filesystem::remove(part_path, ec);
        return false;
    }
    return true;
}

output_writer::write_result output_writer::write_disk(uint64_t request_id,
                                                       std::string_view content,
                                                       std::string_view metadata) noexcept {
    const auto dir = std::filesystem::path(cfg_.disk_dir);
    const auto id  = std::to_string(request_id);

    // 1. Write content file.
    const auto content_path = dir / (id + ".txt");
    if (!write_file_atomic(content_path, content)) {
        TE_LOG_ERROR("output_writer: content write failed for request {} ({})",
                     request_id, std::strerror(errno));
        return {0, 0, te_status::output_failed};
    }

    // 2. Write metadata file.
    const auto meta_path = dir / (id + ".meta.json");
    if (!write_file_atomic(meta_path, metadata)) {
        TE_LOG_ERROR("output_writer: metadata write failed for request {} ({})",
                     request_id, std::strerror(errno));
        // Content was written; metadata failed — report as failed so S1 knows
        // the result is incomplete.
        return {0, 0, te_status::output_failed};
    }

    TE_LOG_DEBUG("output_writer: disk write request={} content={} meta={}",
                 request_id, content.size(), metadata.size());
    return {0, content.size(), te_status::passed};
}

}  // namespace s2
