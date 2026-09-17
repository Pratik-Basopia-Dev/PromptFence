#include <te/detect.h>

#include <gtest/gtest.h>

#include <cstddef>
#include <span>

namespace {

TEST(Identify, EmptyInputIsUnknown) {
  const te::detect::Verdict v = te::detect::identify({}, {});
  EXPECT_EQ(v.format, te::detect::Format::Unknown);
  EXPECT_FALSE(v.is_container);
  EXPECT_FALSE(v.is_encrypted);
  EXPECT_FALSE(v.is_signed);
}

TEST(Identify, IsNoexcept) {
  static_assert(noexcept(te::detect::identify({}, {})),
                "identify must be noexcept: S0 calls it on a hot path and has no "
                "handler for an exception thrown out of type detection");
}

}  // namespace
