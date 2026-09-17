#include <te/detect.h>

namespace te::detect {

Verdict identify(std::span<const std::byte> head,
                 std::string_view           filename_hint) noexcept {
  static_cast<void>(head);
  static_cast<void>(filename_hint);
  return Verdict{};
}

}  // namespace te::detect
