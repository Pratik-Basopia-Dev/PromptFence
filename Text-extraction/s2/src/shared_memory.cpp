/// @file shared_memory.cpp
/// @brief RAII shared-memory region using Boost.Interprocess.

#include "s2/shared_memory.h"
#include "te/log.h"

#include <boost/interprocess/permissions.hpp>

#include <stdexcept>

namespace bi = boost::interprocess;

namespace s2 {

void shared_memory_region::validate_name(const std::string& name) {
    if (name.empty())
        throw std::invalid_argument("shared-memory name must not be empty");
    // Boost maps the name into /dev/shm on Linux and into a shared directory on
    // Windows, so anything other than a bare component can redirect the mapping.
    if (name.find('/') != std::string::npos ||
        name.find('\\') != std::string::npos ||
        name == "." || name == "..")
        throw std::invalid_argument(
            "shared-memory name must be a single path component: " + name);
    for (unsigned char c : name) {
        const bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                        (c >= '0' && c <= '9') || c == '_' || c == '-' || c == '.';
        if (!ok)
            throw std::invalid_argument(
                "shared-memory name may only contain [A-Za-z0-9_.-]: " + name);
    }
}

shared_memory_region::shared_memory_region(const std::string& name,
                                           std::size_t size,
                                           open_mode mode)
    : name_(name) {
    validate_name(name);

    // Owner-only. Boost's default is world-accessible, which would let any
    // local account read the document bytes in flight.
    bi::permissions perms;
    perms.set_unrestricted();
#ifndef _WIN32
    perms.set_permissions(0600);
#endif

    try {
        shm_ = bi::shared_memory_object(bi::open_only, name.c_str(), bi::read_write);
    } catch (const bi::interprocess_exception&) {
        if (mode == open_mode::open_existing)
            throw;  // Caller requires the peer to have created it already.
        if (size == 0)
            throw std::invalid_argument(
                "cannot create shared memory '" + name + "' with size 0");
        // Only a region we create ourselves may be sized.  Truncating a region
        // the peer has already mapped can fault its accesses.
        shm_ = bi::shared_memory_object(bi::create_only, name.c_str(),
                                        bi::read_write, perms);
        shm_.truncate(static_cast<bi::offset_t>(size));
        created_ = true;
    }

    region_ = bi::mapped_region(shm_, bi::read_write);

    if (region_.get_size() == 0)
        throw std::runtime_error("shared memory '" + name + "' mapped with size 0");

    TE_LOG_INFO("shm '{}' {} size={}", name_,
                created_ ? "created" : "opened", region_.get_size());
}

shared_memory_region::shared_memory_region(shared_memory_region&& o) noexcept
    : name_(std::move(o.name_)),
      created_(o.created_),
      shm_(std::move(o.shm_)),
      region_(std::move(o.region_)) {
    o.created_ = false;
}

shared_memory_region&
shared_memory_region::operator=(shared_memory_region&& o) noexcept {
    if (this != &o) {
        if (created_)
            bi::shared_memory_object::remove(name_.c_str());
        name_    = std::move(o.name_);
        created_ = o.created_;
        shm_     = std::move(o.shm_);
        region_  = std::move(o.region_);
        o.created_ = false;
    }
    return *this;
}

shared_memory_region::~shared_memory_region() {
    // A region we created is ours to remove; one we merely opened belongs to the
    // peer and must survive our exit.
    if (created_) {
        bi::shared_memory_object::remove(name_.c_str());
        TE_LOG_INFO("shm '{}' removed", name_);
    }
}

void shared_memory_region::remove(const std::string& name) noexcept {
    bi::shared_memory_object::remove(name.c_str());
}

}  // namespace s2
