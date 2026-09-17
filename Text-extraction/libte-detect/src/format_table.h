// Format -> {mime, canonical extension, is_container}. Internal; not installed.
#ifndef TE_DETECT_FORMAT_TABLE_H
#define TE_DETECT_FORMAT_TABLE_H

#include <te/detect.h>

#include <string_view>

namespace te::detect::internal {

struct FormatInfo {
  std::string_view mime;
  std::string_view extension;  ///< Canonical; empty only for Unknown.
  bool             is_container;
};

/// Total function: every Format has a row. An out-of-range value yields the
/// Unknown row rather than reading past the table.
const FormatInfo& info_of(Format f) noexcept;

}  // namespace te::detect::internal

#endif  // TE_DETECT_FORMAT_TABLE_H
