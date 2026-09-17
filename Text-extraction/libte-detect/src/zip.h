// Allocation-free ZIP central-directory enumeration. Internal; not installed.
#ifndef TE_DETECT_ZIP_H
#define TE_DETECT_ZIP_H

#include <cstddef>
#include <cstdint>
#include <span>
#include <string_view>

namespace te::detect::internal {

/// Upper bound on entries visited in one walk. A header may declare four
/// billion; visiting them all to answer "is this a docx" is a denial-of-service
/// vector, and the answer never needs more than the first few dozen names.
inline constexpr std::uint64_t kMaxEntriesVisited = 4096;

/// Backwards-scan candidates for the end-of-central-directory record. The four
/// bytes PK\x05\x06 occur inside compressed data by chance, so more than one
/// candidate may need rejecting before the real record is found.
inline constexpr int kMaxEocdCandidates = 8;

enum class ZipStatus : std::uint8_t {
  Ok,           ///< A consistent end record and central directory were walked.
  NoEndRecord,  ///< No valid EOCD. Not a zip, or the buffer is a prefix (§10.2).
  Truncated,    ///< Structure points outside the buffer, or entries ran out early.
  Malformed,    ///< Structure is internally inconsistent (bad signature, bad Zip64).
};

/// One central-directory entry.
///
/// LIFETIME: `name` aliases the buffer passed to walk_central_directory. It is
/// NOT static storage. Nothing derived from it may reach a public `Verdict`,
/// whose views must outlive `head` (Global Constraints). Callers compare `name`
/// against literals during the walk and keep only bools and enums. This is why
/// zip.h is internal and never installed.
struct ZipEntry {
  std::string_view name{};
  std::uint16_t    flags{};
  std::uint16_t    method{};  ///< 0 = STORED, 8 = DEFLATE.
  std::uint64_t    compressed_size{};
  std::uint64_t    uncompressed_size{};
  bool             is_encrypted{};  ///< General-purpose bit 0 or bit 6.
};

/// Outcome of a walk. `declared_entries` and `visited_entries` are both
/// reported on purpose: a disagreement is the truncation signal, and collapsing
/// them into one number would make it undetectable.
struct ZipInfo {
  ZipStatus     status{ZipStatus::NoEndRecord};
  std::uint64_t declared_entries{};
  std::uint64_t visited_entries{};
  bool          any_entry_encrypted{};
  bool          entry_limit_hit{};  ///< kMaxEntriesVisited reached; status stays Ok.
};

/// Visitor. Return false to stop the walk; stopping is not an error. Declared
/// noexcept so no exception can cross the walker and leave the loop half-done.
/// A capture-free lambda converts to this type implicitly.
using ZipEntryFn = bool (*)(const ZipEntry& entry, void* user) noexcept;

/// Locate the end record, then walk the central directory, calling `visit` for
/// each entry. `visit` may be nullptr when only the counts are wanted.
///
/// `buf` must span the end of the file. A prefix yields ZipStatus::NoEndRecord;
/// the function never falls back to guessing from local file headers, because a
/// guess and a fact are indistinguishable to the caller.
///
/// Allocates nothing. Never reads outside `buf`.
ZipInfo walk_central_directory(std::span<const std::byte> buf, ZipEntryFn visit,
                               void* user) noexcept;

}  // namespace te::detect::internal

#endif  // TE_DETECT_ZIP_H
