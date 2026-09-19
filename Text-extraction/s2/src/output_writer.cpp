/// @file output_writer.cpp
/// @brief Writes extraction output to shared memory or disk.

#include "s2/output_writer.h"
#include "te/log.h"

#include <cstring>
#include <filesystem>
#include <fstream>

namespace s2 {

output_writer::output_writer(const output_config& cfg)
    : cfg_(cfg) {
    if (cfg_.mode == output_config::mode_t::shared_memory) {
        shm_ = std::make_unique<shared_memory_region>(
            cfg_.shm.name, cfg_.shm.size, true);
        TE_LOG_INFO("output_writer: shm mode name={} size={}",
                    cfg_.shm.name, cfg_.shm.size);
    } else {
        disk_dir_ = cfg_.disk_dir;
        std::filesystem::create_directories(disk_dir_);
        TE_LOG_INFO("output_writer: disk mode dir={}", disk_dir_);
    }
}

output_writer::write_result output_writer::write(uint64_t request_id,
                                                  std::string_view content) {
    if (cfg_.mode == output_config::mode_t::shared_memory) {
        return write_shm(request_id, content);
    }
    return write_disk(request_id, content);
}

output_writer::write_result output_writer::write_shm(uint64_t request_id,
                                                      std::string_view content) {
    if (!shm_) return {0, 0, false};

    // Atomic bump allocator — simple, thread-safe.
    uint64_t size = content.size();
    uint64_t offset = shm_offset_.fetch_add(size, std::memory_order_relaxed);

    if (offset + size > shm_->size()) {
        TE_LOG_ERROR("output_writer: shm full, request {} needs {} at offset {}",
                     request_id, size, offset);
        return {0, 0, false};
    }

    std::memcpy(shm_->base() + offset, content.data(), size);
    TE_LOG_DEBUG("output_writer: shm write request={} offset={} size={}",
                 request_id, offset, size);
    return {offset, size, true};
}

output_writer::write_result output_writer::write_disk(uint64_t request_id,
                                                       std::string_view content) {
    auto path = std::filesystem::path(disk_dir_) /
                (std::to_string(request_id) + ".txt");

    std::ofstream out(path, std::ios::binary);
    if (!out) {
        TE_LOG_ERROR("output_writer: cannot open {} for request {}",
                     path.string(), request_id);
        return {0, 0, false};
    }

    out.write(content.data(), static_cast<std::streamsize>(content.size()));
    out.close();

    TE_LOG_DEBUG("output_writer: disk write request={} path={} size={}",
                 request_id, path.string(), content.size());
    return {0, content.size(), true};
}

}  // namespace s2
