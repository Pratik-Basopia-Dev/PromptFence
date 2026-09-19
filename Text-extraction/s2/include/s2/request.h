/// @file request.h
/// @brief Shared-memory request descriptor and completion status.
///
/// The descriptor is a fixed-layout POD placed in shared memory by S1.
/// It contains only lightweight metadata — the actual file bytes stay
/// in shared memory at base + data_offset.

#ifndef S2_REQUEST_H
#define S2_REQUEST_H

#include <cstdint>

namespace s2 {

/// Fixed-layout descriptor written by S1 into the input shared-memory ring.
/// POD — no pointers, no vtable, no padding surprises.
struct alignas(64) request_descriptor {
    uint64_t request_id;     ///< Unique monotonic ID assigned by S1.
    uint64_t data_offset;    ///< Offset from shm base to file bytes.
    uint64_t data_size;      ///< Size of file bytes.
    uint32_t flags;          ///< Reserved (0 for now).
    uint32_t mime_offset;    ///< Offset from shm base to NUL-terminated MIME.
    uint32_t mime_len;       ///< Length of MIME string (excl NUL).
    uint32_t filename_offset;///< Offset to NUL-terminated filename (0 = none).
    uint32_t filename_len;   ///< Length of filename (excl NUL).
    uint32_t _pad;           ///< Pad to 64 bytes.
};

static_assert(sizeof(request_descriptor) == 64,
              "request_descriptor must be exactly 64 bytes (one cache line)");

/// Extraction outcome written by S2 into the output/status region.
enum class te_status : uint32_t {
    passed = 0,   ///< Extraction succeeded; output is available.
    failed = 1,   ///< Extraction failed; error_code has details.
};

/// Lightweight completion result — returned to S1 via status region.
struct alignas(64) completion_status {
    uint64_t  request_id;
    te_status status;
    int32_t   error_code;    ///< xberg error code on failure, 0 on success.
    uint64_t  output_offset; ///< Offset in output shm (or 0 for disk mode).
    uint64_t  output_size;   ///< Bytes of extracted UTF-8 text.
    uint32_t  _pad[4];       ///< Pad to 64 bytes.
};

static_assert(sizeof(completion_status) == 64,
              "completion_status must be exactly 64 bytes");

}  // namespace s2

#endif  // S2_REQUEST_H
