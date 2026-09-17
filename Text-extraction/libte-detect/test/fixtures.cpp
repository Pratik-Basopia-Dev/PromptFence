#include "fixtures.h"

namespace te::detect::test {

std::vector<std::byte> bytes_of(std::initializer_list<int> vals) {
  std::vector<std::byte> out;
  out.reserve(vals.size());
  for (const int v : vals) {
    out.push_back(static_cast<std::byte>(static_cast<unsigned char>(v)));
  }
  return out;
}

std::vector<std::byte> bytes_of(std::string_view s) {
  std::vector<std::byte> out;
  out.reserve(s.size());
  for (const char c : s) {
    out.push_back(static_cast<std::byte>(static_cast<unsigned char>(c)));
  }
  return out;
}

std::vector<std::byte> concat(std::initializer_list<std::vector<std::byte>> parts) {
  std::vector<std::byte> out;
  std::size_t total = 0;
  for (const auto& p : parts) total += p.size();
  out.reserve(total);
  for (const auto& p : parts) out.insert(out.end(), p.begin(), p.end());
  return out;
}

std::vector<std::byte> repeat(std::byte fill, std::size_t n) {
  return std::vector<std::byte>(n, fill);
}

}  // namespace te::detect::test
