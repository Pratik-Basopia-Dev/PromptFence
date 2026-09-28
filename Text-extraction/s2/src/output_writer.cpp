/// @file output_writer.cpp
/// @brief Writes extraction output to disk (tmpfs for RAM speed).
///
/// Two files per request:
///   <request_id>.txt        — extracted UTF-8 text (content only)
///   <request_id>.meta.json  — metadata JSON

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
    : dir_(cfg.disk_dir) {
    if (dir_.empty())
        throw std::runtime_error("output.directory is required");
    std::error_code ec;
    std::filesystem::create_directories(dir_, ec);
    if (ec && !std::filesystem::is_directory(dir_))
        throw std::runtime_error("cannot create output directory '" +
                                 dir_ + "': " + ec.message());
    TE_LOG_INFO("output_writer: dir={}", dir_);
}

std::filesystem::path output_writer::content_path(uint64_t id) const {
    return std::filesystem::path(dir_) / (std::to_string(id) + ".txt");
}

std::filesystem::path output_writer::content_part_path(uint64_t id) const {
    return std::filesystem::path(dir_) / (std::to_string(id) + ".txt.part");
}

std::filesystem::path output_writer::meta_path(uint64_t id) const {
    return std::filesystem::path(dir_) / (std::to_string(id) + ".meta.json");
}

// -- Atomic file write: .part → fwrite → fflush → fclose → rename -----------

static bool write_file_atomic(const std::filesystem::path& final_path,
                               std::string_view data) {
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

// -- write(): pre-unescaped content (non-streaming path) ---------------------

output_writer::write_result output_writer::write(uint64_t request_id,
                                                  std::string_view content,
                                                  std::string_view metadata) {
    if (!write_file_atomic(content_path(request_id), content)) {
        TE_LOG_ERROR("output_writer: content write failed for request {}",
                     request_id);
        return {0, te_status::output_failed};
    }

    if (!write_file_atomic(meta_path(request_id), metadata)) {
        TE_LOG_ERROR("output_writer: metadata write failed for request {}",
                     request_id);
        return {0, te_status::output_failed};
    }

    return {content.size(), te_status::passed};
}

// -- Streaming path: open → caller writes via FILE* → commit -----------------

std::FILE* output_writer::open_content(uint64_t request_id) {
    return std::fopen(content_part_path(request_id).string().c_str(), "wb");
}

output_writer::write_result output_writer::commit_content(
    uint64_t request_id,
    std::FILE* content_file,
    uint64_t content_size,
    std::string_view metadata) {

    bool ok = std::fflush(content_file) == 0;
    if (std::fclose(content_file) != 0) ok = false;

    if (!ok) {
        std::error_code ec;
        std::filesystem::remove(content_part_path(request_id), ec);
        TE_LOG_ERROR("output_writer: content flush/close failed for request {}",
                     request_id);
        return {0, te_status::output_failed};
    }

    // Atomic publish: .part → final
    std::error_code ec;
    std::filesystem::rename(content_part_path(request_id),
                            content_path(request_id), ec);
    if (ec) {
        std::filesystem::remove(content_part_path(request_id), ec);
        TE_LOG_ERROR("output_writer: content rename failed for request {}",
                     request_id);
        return {0, te_status::output_failed};
    }

    // Write metadata.
    if (!write_file_atomic(meta_path(request_id), metadata)) {
        TE_LOG_ERROR("output_writer: metadata write failed for request {}",
                     request_id);
        return {0, te_status::output_failed};
    }

    TE_LOG_DEBUG("output_writer: request={} content={} meta={}",
                 request_id, content_size, metadata.size());
    return {content_size, te_status::passed};
}

}  // namespace s2
