// Content-based identification from a byte prefix. Internal; not installed.
#ifndef TE_DETECT_SIGNATURE_H
#define TE_DETECT_SIGNATURE_H

#include <te/detect.h>

#include <cstddef>
#include <span>

namespace te::detect::internal {

/// The most specific format whose magic bytes `head` carries, or
/// Format::Unknown. A prefix of a signature never matches: an answer is
/// returned only when every pattern byte was present and equal.
///
/// ZIP local-file, empty-archive, and spanned-archive headers all report
/// Format::ArchiveZip. Discriminating a document from a bare archive requires
/// the central directory, which is container.cpp's job, not this function's.
Format match_signature(std::span<const std::byte> head) noexcept;

}  // namespace te::detect::internal

#endif  // TE_DETECT_SIGNATURE_H
