/// @file output_writer.cpp
/// @brief Writes extraction output to shared memory or disk.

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
                                                std::string_view content) noexcept {
    if (cfg_.mode == output_config::mode_t::shared_memory)
        return write_shm(request_id, content);
    return write_disk(request_id, content);
}

output_writer::write_result output_writer::write_shm(uint64_t request_id,
                                                    std::string_view content) noexcept {
    const uint64_t size = content.size();
    const uint64_t cap  = shm_->size();

    // Reserve with compare-exchange rather than an unconditional fetch_add.
    // fetch_add consumed the space even when the check that followed it failed,
    // so a run of oversized writes would push the counter past the region and,
    // once it had grown enough for `offset + size` to overflow, let the bounds
    // check pass and the memcpy land outside the mapping.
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

output_writer::write_result output_writer::write_disk(uint64_t request_id,
                                                     std::string_view content) noexcept {
    // request_id is an integer, so the filename cannot contain a separator or a
    // traversal component regardless of what S1 sent.
    const auto dir   = std::filesystem::path(cfg_.disk_dir);
    const auto final_path = dir / (std::to_string(request_id) + ".txt");
    const auto part_path  = dir / (std::to_string(request_id) + ".txt.part");

    // Write to a .part name and rename it into place, so a reader never observes
    // a half-written file and a failure leaves no file that looks complete.
    std::FILE* f = std::fopen(part_path.string().c_str(), "wb");
    if (f == nullptr) {
        TE_LOG_ERROR("output_writer: cannot open output for request {} ({})",
                     request_id, std::strerror(errno));
        return {0, 0, te_status::output_failed};
    }

    bool failed = false;
    if (!content.empty()) {
        // A short write means the filesystem is full; the previous code did not
        // check, so a truncated file was reported as success.
        failed = std::fwrite(content.data(), 1, content.size(), f) != content.size();
    }
    if (!failed) failed = std::fflush(f) != 0;
    if (failed)
        TE_LOG_ERROR("output_writer: write failed for request {} ({})",
                     request_id, std::strerror(errno));
    if (std::fclose(f) != 0 && !failed) {
        failed = true;
        TE_LOG_ERROR("output_writer: close failed for request {} ({})",
                     request_id, std::strerror(errno));
    }

    std::error_code ec;
    if (failed) {
        std::filesystem::remove(part_path, ec);
        return {0, 0, te_status::output_failed};
    }

    std::filesystem::rename(part_path, final_path, ec);
    if (ec) {
        TE_LOG_ERROR("output_writer: cannot publish output for request {}: {}",
                     request_id, ec.message());
        std::filesystem::remove(part_path, ec);
        return {0, 0, te_status::output_failed};
    }

    return {0, content.size(), te_status::passed};
}

}  // namespace s2
