/// @file shared_memory.cpp
/// @brief RAII file-backed shared-memory region via Boost.Interprocess.
///
/// All regions are backed by regular files mmapped with MAP_SHARED.
/// On tmpfs (/tmp on most Linux) this is pure RAM; on real disk it
/// pages through the OS buffer cache.  One code path, cross-platform.

#include "s2/shared_memory.h"
#include "te/log.h"

#include <cstdio>
#include <filesystem>
#include <fstream>
#include <stdexcept>

namespace bi = boost::interprocess;

namespace s2 {

void shared_memory_region::validate_path(const std::string& path) {
    if (path.empty())
        throw std::invalid_argument("shared-memory path must not be empty");
    if (path == "." || path == "..")
        throw std::invalid_argument("shared-memory path must not be '.' or '..'");
    if (path.find("..") != std::string::npos)
        throw std::invalid_argument(
            "shared-memory path must not contain '..': " + path);
}

// -- File operations ---------------------------------------------------------

static bi::mapped_region open_existing(const std::string& path) {
    bi::file_mapping fm(path.c_str(), bi::read_write);
    return bi::mapped_region(fm, bi::read_write);
}

static bi::mapped_region create_file(const std::string& path, std::size_t size) {
    const auto parent = std::filesystem::path(path).parent_path();
    if (!parent.empty())
        std::filesystem::create_directories(parent);

    {
        std::ofstream f(path, std::ios::binary | std::ios::trunc);
        if (!f)
            throw std::runtime_error("cannot create shared-memory file '" + path + "'");
    }
    std::filesystem::resize_file(path, size);

#ifndef _WIN32
    std::filesystem::permissions(path,
        std::filesystem::perms::owner_read | std::filesystem::perms::owner_write,
        std::filesystem::perm_options::replace);
#endif

    bi::file_mapping fm(path.c_str(), bi::read_write);
    return bi::mapped_region(fm, bi::read_write);
}

// -- Constructor -------------------------------------------------------------

shared_memory_region::shared_memory_region(const std::string& path,
                                           std::size_t size,
                                           open_mode mode)
    : name_(path) {
    validate_path(path);

    bool opened = false;
    try {
        region_ = open_existing(path);
        opened = true;
    } catch (const std::exception&) {
        if (mode == open_mode::open_existing)
            throw;
    }

    if (!opened) {
        if (size == 0)
            throw std::invalid_argument(
                "cannot create shared memory '" + path + "' with size 0");
        region_ = create_file(path, size);
        created_ = true;
    }

    if (region_.get_size() == 0)
        throw std::runtime_error("shared memory '" + path + "' mapped with size 0");

    TE_LOG_INFO("shm '{}' {} size={}", name_,
                created_ ? "created" : "opened", region_.get_size());
}

shared_memory_region::shared_memory_region(shared_memory_region&& o) noexcept
    : name_(std::move(o.name_)),
      created_(o.created_),
      region_(std::move(o.region_)) {
    o.created_ = false;
}

shared_memory_region&
shared_memory_region::operator=(shared_memory_region&& o) noexcept {
    if (this != &o) {
        // Unmap before removing — Windows holds the file open while mapped.
        if (created_) {
            region_ = bi::mapped_region();  // unmap first
            std::remove(name_.c_str());
        }
        name_    = std::move(o.name_);
        created_ = o.created_;
        region_  = std::move(o.region_);
        o.created_ = false;
    }
    return *this;
}

shared_memory_region::~shared_memory_region() {
    if (created_) {
        // Unmap before removing — on Windows, DeleteFile fails while a
        // handle is open (ERROR_SHARING_VIOLATION).
        region_ = bi::mapped_region();  // unmap first
        std::remove(name_.c_str());
        TE_LOG_INFO("shm '{}' removed", name_);
    }
}

void shared_memory_region::remove(const std::string& path) noexcept {
    std::remove(path.c_str());
}

}  // namespace s2
