/// @file shared_memory.cpp
/// @brief RAII shared-memory region — file-backed or POSIX shm.

#include "s2/shared_memory.h"
#include "te/log.h"

#include <boost/interprocess/permissions.hpp>

#include <cstdio>
#include <filesystem>
#include <fstream>
#include <stdexcept>

namespace bi = boost::interprocess;

namespace s2 {

bool shared_memory_region::is_file_path(const std::string& name) noexcept {
    return name.find('/') != std::string::npos ||
           name.find('\\') != std::string::npos;
}

void shared_memory_region::validate_name(const std::string& name) {
    if (name.empty())
        throw std::invalid_argument("shared-memory name must not be empty");

    // ".." is always a traversal attack, whether bare or in a path.
    if (name == ".." || name == ".")
        throw std::invalid_argument(
            "shared-memory name must not be '.' or '..': " + name);

    if (is_file_path(name)) {
        if (name.find("..") != std::string::npos)
            throw std::invalid_argument(
                "shared-memory file path must not contain '..': " + name);
        return;
    }

    // Bare POSIX shm name: only safe characters.
    for (unsigned char c : name) {
        const bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                        (c >= '0' && c <= '9') || c == '_' || c == '-' || c == '.';
        if (!ok)
            throw std::invalid_argument(
                "shared-memory name may only contain [A-Za-z0-9_.-]: " + name);
    }
}

// -- File-backed path --------------------------------------------------------

static bi::mapped_region open_file_existing(const std::string& path) {
    bi::file_mapping fm(path.c_str(), bi::read_write);
    return bi::mapped_region(fm, bi::read_write);
}

static bi::mapped_region create_file(const std::string& path, std::size_t size) {
    // Ensure the parent directory exists.
    const auto parent = std::filesystem::path(path).parent_path();
    if (!parent.empty())
        std::filesystem::create_directories(parent);

    // Create the file and size it.  The file must exist before file_mapping can
    // open it, and it must be the right size before mapping.
    {
        std::ofstream f(path, std::ios::binary | std::ios::trunc);
        if (!f)
            throw std::runtime_error("cannot create shared-memory file '" + path + "'");
    }
    std::filesystem::resize_file(path, size);
#ifndef _WIN32
    std::filesystem::permissions(path, std::filesystem::perms::owner_read |
                                       std::filesystem::perms::owner_write,
                                 std::filesystem::perm_options::replace);
#endif

    bi::file_mapping fm(path.c_str(), bi::read_write);
    return bi::mapped_region(fm, bi::read_write);
}

// -- POSIX shm path ----------------------------------------------------------

static bi::mapped_region open_shm_existing(const std::string& name) {
    bi::shared_memory_object shm(bi::open_only, name.c_str(), bi::read_write);
    return bi::mapped_region(shm, bi::read_write);
}

static bi::mapped_region create_shm(const std::string& name, std::size_t size) {
    bi::permissions perms;
    perms.set_unrestricted();
#ifndef _WIN32
    perms.set_permissions(0600);
#endif
    bi::shared_memory_object shm(bi::create_only, name.c_str(),
                                 bi::read_write, perms);
    shm.truncate(static_cast<bi::offset_t>(size));
    return bi::mapped_region(shm, bi::read_write);
}

// -- Constructor -------------------------------------------------------------

shared_memory_region::shared_memory_region(const std::string& name,
                                           std::size_t size,
                                           open_mode mode)
    : name_(name), file_mode_(is_file_path(name)) {
    validate_name(name);

    // Try to open an existing region first.
    bool opened = false;
    try {
        region_ = file_mode_ ? open_file_existing(name) : open_shm_existing(name);
        opened = true;
    } catch (const std::exception&) {
        if (mode == open_mode::open_existing)
            throw;
    }

    if (!opened) {
        if (size == 0)
            throw std::invalid_argument(
                "cannot create shared memory '" + name + "' with size 0");
        region_ = file_mode_ ? create_file(name, size) : create_shm(name, size);
        created_ = true;
    }

    if (region_.get_size() == 0)
        throw std::runtime_error("shared memory '" + name + "' mapped with size 0");

    TE_LOG_INFO("shm '{}' {} size={} mode={}", name_,
                created_ ? "created" : "opened", region_.get_size(),
                file_mode_ ? "file" : "posix");
}

shared_memory_region::shared_memory_region(shared_memory_region&& o) noexcept
    : name_(std::move(o.name_)),
      created_(o.created_),
      file_mode_(o.file_mode_),
      backing_(std::move(o.backing_)),
      region_(std::move(o.region_)) {
    o.created_ = false;
}

shared_memory_region&
shared_memory_region::operator=(shared_memory_region&& o) noexcept {
    if (this != &o) {
        // Clean up the current region if we own it.
        if (created_) {
            if (file_mode_)
                std::remove(name_.c_str());
            else
                bi::shared_memory_object::remove(name_.c_str());
        }
        name_      = std::move(o.name_);
        created_   = o.created_;
        file_mode_ = o.file_mode_;
        backing_   = std::move(o.backing_);
        region_    = std::move(o.region_);
        o.created_ = false;
    }
    return *this;
}

shared_memory_region::~shared_memory_region() {
    if (created_) {
        if (file_mode_)
            std::remove(name_.c_str());
        else
            bi::shared_memory_object::remove(name_.c_str());
        TE_LOG_INFO("shm '{}' removed", name_);
    }
}

void shared_memory_region::remove(const std::string& name) noexcept {
    if (is_file_path(name))
        std::remove(name.c_str());
    else
        bi::shared_memory_object::remove(name.c_str());
}

}  // namespace s2
