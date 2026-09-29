/// @file request.h
/// @brief Shared-memory ring layout, request descriptor, and completion status.
///
/// Every structure here is a fixed-layout POD placed in shared memory and read
/// or written by two processes.  None of them may contain a pointer, a virtual
/// table, or a std::string: an address is only meaningful in the process that
/// produced it, so payloads are addressed by offset from the region base.

#ifndef S2_REQUEST_H
#define S2_REQUEST_H

#include <atomic>
#include <cstdint>

namespace s2 {

/// Cross-process atomics only work if the compiler implements them without a
/// side table keyed on the object's address; a lock-based fallback would use a
/// different table in each process and silently corrupt the ring.
static_assert(std::atomic<uint64_t>::is_always_lock_free,
              "shared-memory rings require lock-free 64-bit atomics");

/// Header at the start of a shared-memory ring, written by both processes.
///
/// `write_pos` and `read_pos` are free-running counters, not wrapped indices:
/// the slot is `pos % capacity`, and the difference between the two counters is
/// the queue depth.  Each counter sits on its own cache line so the producer
/// and the consumer never contend on the same line.
#ifdef _MSC_VER
#pragma warning(push)
#pragma warning(disable : 4324)
#endif
struct alignas(64) ring_header {
    std::atomic<uint64_t> write_pos;  ///< Next slot the producer will write.
    uint8_t _pad1[56];
    std::atomic<uint64_t> read_pos;   ///< Next slot the consumer will read.
    uint8_t _pad2[56];
    uint64_t capacity;                ///< Number of slots; set by the creator.

    /// Payload reclamation, published by S2 and consumed by the producer.
    ///
    /// `read_pos` cannot serve this purpose: the reader advances it as soon as a
    /// descriptor is queued, while the worker goes on reading the payload in
    /// place for the whole extraction.  A producer that reclaimed against
    /// `read_pos` would overwrite bytes still being extracted.  This is the
    /// separate, later signal that the bytes are genuinely dead.
    ///
    /// It counts requests whose payload S2 will never read again, in submit
    /// order, so it trails `read_pos` by whatever is queued or in flight.  A
    /// count rather than an offset deliberately: the producer chose the offsets
    /// and can map an index back to one itself, whereas an offset published from
    /// here would be ambiguous at the point the data region wraps.
    ///
    /// Zero means nothing has been reclaimed yet, which is also what an S2
    /// predating this field leaves behind — so a producer seeing zero simply does
    /// not reuse anything, exactly as it behaved before this existed.
    std::atomic<uint64_t> reclaim_pos;
    uint8_t _pad3[48];
};

static_assert(sizeof(ring_header) == 192, "ring_header must be three cache lines");
#ifdef _MSC_VER
#pragma warning(pop)
#endif

/// Descriptor written by S1 into the input ring.
///
/// Every offset and length in here is attacker-influenced as far as S2 is
/// concerned and must be range-checked against the mapped region before use.
#ifdef _MSC_VER
#pragma warning(push)
#pragma warning(disable : 4324)  // structure was padded due to alignment specifier
#endif
struct alignas(64) request_descriptor {
    uint64_t request_id;     ///< Unique monotonic ID assigned by S1.
    uint64_t data_offset;    ///< Offset from shm base to file bytes.
    uint64_t data_size;      ///< Size of file bytes.
    uint32_t flags;          ///< Reserved (0 for now).
    uint32_t mime_offset;    ///< Offset from shm base to the MIME string.
    uint32_t mime_len;       ///< Length of the MIME string (no NUL required).
    uint32_t filename_offset;///< Offset to the filename (0 with len 0 = none).
    uint32_t filename_len;   ///< Length of the filename (no NUL required).
    uint32_t _pad = 0;       ///< Pad to 64 bytes — zero-init to avoid info leak.
};

static_assert(sizeof(request_descriptor) == 64,
              "request_descriptor must be exactly 64 bytes (one cache line)");
#ifdef _MSC_VER
#pragma warning(pop)
#endif

/// Why a request did not produce usable text.
///
/// These are observations, never policy: S2 reports what happened and S1
/// decides what to do about it.  `passed` is the only value that means output
/// is available.
enum class te_status : uint32_t {
    passed             = 0,  ///< Extraction succeeded; output is available.
    invalid_descriptor = 1,  ///< Offsets or lengths outside the input region.
    too_large          = 2,  ///< Over limits.max_input_bytes; never parsed.
    unsupported_format = 3,  ///< Xberg has no extractor for this input.
    extract_failed     = 4,  ///< Xberg parsed the input but extraction failed.
    timeout            = 5,  ///< Xberg hit extraction_timeout_secs.
    limit_exceeded      = 6, ///< Hit an Xberg security_limits ceiling.
    output_failed      = 7,  ///< Extraction worked; writing the output did not.
    shutdown           = 8,  ///< Accepted but not run: S2 was stopping.
    internal_error     = 9,  ///< Unexpected exception in a worker.
};

/// Completion record written by S2 into the status ring and read by S1.
///
/// Carries no document content — only the id, the outcome, and where to find
/// the output.  Bulk text never crosses this channel.
#ifdef _MSC_VER
#pragma warning(push)
#pragma warning(disable : 4324)
#endif
struct alignas(64) completion_status {
    uint64_t  request_id;
    te_status status;
    int32_t   error_code;    ///< Xberg error code on failure, 0 otherwise.
    uint64_t  output_size;   ///< Bytes of extracted UTF-8 text written to file.
    uint32_t  flags = 0;     ///< Bit 0: stop_te (content was truncated / partial data).
    uint32_t  _pad[9] = {};  ///< Pad to 64 bytes — zero-init to avoid info leak.

    static constexpr uint32_t kFlagStopTe = 1u << 0;

    void set_stop_te() noexcept { flags |= kFlagStopTe; }
    [[nodiscard]] bool stop_te() const noexcept { return (flags & kFlagStopTe) != 0; }
};

static_assert(sizeof(completion_status) == 64,
              "completion_status must be exactly 64 bytes");
#ifdef _MSC_VER
#pragma warning(pop)
#endif

}  // namespace s2

#endif  // S2_REQUEST_H
