// extension -> {Format, mime}. Internal; not installed.
//
// The table is the fine-grained half of the type system: Format says how to
// redact, this table says what the file is. Sorted by extension and searched
// with std::lower_bound, asserted sorted at compile time.
#ifndef TE_DETECT_EXTENSION_TABLE_H
#define TE_DETECT_EXTENSION_TABLE_H

#include <te/detect.h>

#include <cstddef>
#include <span>
#include <string_view>

namespace te::detect::internal {

/// Longest extension the library will consider. The longest real entry is
/// "markdown" (8); the headroom is for future entries, not for arbitrary input.
inline constexpr std::size_t kMaxExtensionLen = 16;

struct ExtensionEntry {
  std::string_view extension;  ///< Lowercase, no leading dot.
  std::string_view mime;       ///< Static, NUL-terminated.
  Format           format;
};

/// Binary search. `lowercase_ext` must already be lowercase and dot-free;
/// use extension_from_hint() to produce it. Returns nullptr when absent.
const ExtensionEntry* lookup_extension(std::string_view lowercase_ext) noexcept;

/// The whole table, for invariant tests. Not part of the public surface.
std::span<const ExtensionEntry> all_extensions() noexcept;

/// Extract the final dot-separated component of `hint` — which may be a bare
/// extension, a ".ext", a filename, or a full path with either separator — and
/// lowercase it into `scratch`.
///
/// Returns a view into `scratch`, or {} when there is no usable extension:
/// no dot, an empty or over-long candidate, a dot that belongs to a directory
/// component, a dotfile such as ".gitignore", or a non-alphanumeric character
/// in the candidate.
///
/// Allocates nothing. The array-reference parameter makes the buffer size a
/// compile-time fact, so the function cannot be handed a short buffer.
std::string_view extension_from_hint(std::string_view hint,
                                     char (&scratch)[kMaxExtensionLen]) noexcept;

}  // namespace te::detect::internal

#endif  // TE_DETECT_EXTENSION_TABLE_H
