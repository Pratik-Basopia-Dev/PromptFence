// Implementation of the test byte builders and the in-memory ZIP writer.
//
// Test-only, and the one place in the tree allowed to allocate freely. CRC-32 is
// written as zero throughout because the walker never validates it; if that ever
// changes, this file must grow a real CRC and the test relying on it will say so.
#include "fixtures.h"

namespace te::detect::test {

// --- Byte buffers --------------------------------------------------------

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

// --- ZIP construction ----------------------------------------------------
namespace {

void put_u16(std::vector<std::byte>& out, std::uint16_t v) {
  out.push_back(static_cast<std::byte>(v & 0xFFU));
  out.push_back(static_cast<std::byte>((v >> 8) & 0xFFU));
}

void put_u32(std::vector<std::byte>& out, std::uint32_t v) {
  for (int i = 0; i < 4; ++i) {
    out.push_back(static_cast<std::byte>((v >> (8 * i)) & 0xFFU));
  }
}

void put_str(std::vector<std::byte>& out, const std::string& s) {
  for (const char c : s) {
    out.push_back(static_cast<std::byte>(static_cast<unsigned char>(c)));
  }
}

std::vector<std::byte> build(const std::vector<ZipMember>& members, const std::string& comment) {
  std::vector<std::byte> out;
  std::vector<std::uint32_t> local_offsets;
  local_offsets.reserve(members.size());

  for (const ZipMember& m : members) {
    local_offsets.push_back(static_cast<std::uint32_t>(out.size()));
    put_u32(out, 0x04034B50U);                                    // local header sig
    put_u16(out, 20);                                             // version needed
    put_u16(out, m.flags);
    put_u16(out, m.method);
    put_u16(out, 0);                                              // mod time
    put_u16(out, 0);                                              // mod date
    put_u32(out, 0);                                              // crc-32: unchecked
    put_u32(out, static_cast<std::uint32_t>(m.content.size()));    // compressed size
    put_u32(out, static_cast<std::uint32_t>(m.content.size()));    // uncompressed size
    put_u16(out, static_cast<std::uint16_t>(m.name.size()));
    put_u16(out, static_cast<std::uint16_t>(m.extra.size()));     // extra length
    put_str(out, m.name);
    put_str(out, m.extra);
    put_str(out, m.content);
  }

  const auto cd_offset = static_cast<std::uint32_t>(out.size());
  for (std::size_t i = 0; i < members.size(); ++i) {
    const ZipMember& m = members[i];
    put_u32(out, 0x02014B50U);                                    // central header sig
    put_u16(out, 20);                                             // version made by
    put_u16(out, 20);                                             // version needed
    put_u16(out, m.flags);
    put_u16(out, m.method);
    put_u16(out, 0);
    put_u16(out, 0);
    put_u32(out, 0);
    put_u32(out, static_cast<std::uint32_t>(m.content.size()));
    put_u32(out, static_cast<std::uint32_t>(m.content.size()));
    put_u16(out, static_cast<std::uint16_t>(m.name.size()));
    put_u16(out, static_cast<std::uint16_t>(m.extra.size()));     // extra length
    put_u16(out, static_cast<std::uint16_t>(m.comment.size()));   // comment length
    put_u16(out, 0);                                              // disk number start
    put_u16(out, 0);                                              // internal attrs
    put_u32(out, 0);                                              // external attrs
    put_u32(out, local_offsets[i]);
    put_str(out, m.name);
    put_str(out, m.extra);
    put_str(out, m.comment);
  }
  const auto cd_size = static_cast<std::uint32_t>(out.size() - cd_offset);

  put_u32(out, 0x06054B50U);                                      // EOCD sig
  put_u16(out, 0);                                                // this disk
  put_u16(out, 0);                                                // cd start disk
  put_u16(out, static_cast<std::uint16_t>(members.size()));       // entries this disk
  put_u16(out, static_cast<std::uint16_t>(members.size()));       // total entries
  put_u32(out, cd_size);
  put_u32(out, cd_offset);
  put_u16(out, static_cast<std::uint16_t>(comment.size()));
  put_str(out, comment);
  return out;
}

void put_u64(std::vector<std::byte>& out, std::uint64_t v) {
  for (int i = 0; i < 8; ++i) {
    out.push_back(static_cast<std::byte>((v >> (8 * i)) & 0xFFU));
  }
}

}  // namespace

std::vector<std::byte> build_zip(const std::vector<ZipMember>& members) {
  return build(members, "");
}

std::vector<std::byte> build_zip_with_eocd_comment(const std::vector<ZipMember>& members,
                                                   const std::string& comment) {
  return build(members, comment);
}

void corrupt_u32(std::vector<std::byte>& buf, std::size_t offset, std::uint32_t value) {
  for (int i = 0; i < 4; ++i) {
    buf.at(offset + static_cast<std::size_t>(i)) =
        static_cast<std::byte>((value >> (8 * i)) & 0xFFU);
  }
}

void corrupt_u16(std::vector<std::byte>& buf, std::size_t offset, std::uint16_t value) {
  buf.at(offset) = static_cast<std::byte>(value & 0xFFU);
  buf.at(offset + 1) = static_cast<std::byte>((value >> 8) & 0xFFU);
}

std::vector<std::byte> build_zip64(const std::vector<ZipMember>& members) {
  // Build the basic structure first (local headers + central directory).
  std::vector<std::byte> out;
  std::vector<std::uint32_t> local_offsets;
  local_offsets.reserve(members.size());

  for (const ZipMember& m : members) {
    local_offsets.push_back(static_cast<std::uint32_t>(out.size()));
    put_u32(out, 0x04034B50U);
    put_u16(out, 20);
    put_u16(out, m.flags);
    put_u16(out, m.method);
    put_u16(out, 0);
    put_u16(out, 0);
    put_u32(out, 0);
    put_u32(out, static_cast<std::uint32_t>(m.content.size()));
    put_u32(out, static_cast<std::uint32_t>(m.content.size()));
    put_u16(out, static_cast<std::uint16_t>(m.name.size()));
    put_u16(out, static_cast<std::uint16_t>(m.extra.size()));
    put_str(out, m.name);
    put_str(out, m.extra);
    put_str(out, m.content);
  }

  const auto cd_offset = static_cast<std::uint64_t>(out.size());
  for (std::size_t i = 0; i < members.size(); ++i) {
    const ZipMember& m = members[i];
    put_u32(out, 0x02014B50U);
    put_u16(out, 20);
    put_u16(out, 20);
    put_u16(out, m.flags);
    put_u16(out, m.method);
    put_u16(out, 0);
    put_u16(out, 0);
    put_u32(out, 0);
    put_u32(out, static_cast<std::uint32_t>(m.content.size()));
    put_u32(out, static_cast<std::uint32_t>(m.content.size()));
    put_u16(out, static_cast<std::uint16_t>(m.name.size()));
    put_u16(out, static_cast<std::uint16_t>(m.extra.size()));
    put_u16(out, static_cast<std::uint16_t>(m.comment.size()));
    put_u16(out, 0);
    put_u16(out, 0);
    put_u32(out, 0);
    put_u32(out, local_offsets[i]);
    put_str(out, m.name);
    put_str(out, m.extra);
    put_str(out, m.comment);
  }
  const auto cd_size = static_cast<std::uint64_t>(out.size()) - cd_offset;

  // Zip64 End of Central Directory Record (APPNOTE 4.3.14.1).
  const auto zip64_eocd_offset = static_cast<std::uint64_t>(out.size());
  put_u32(out, 0x06064B50U);                                      // zip64 EOCD sig
  put_u64(out, 44);                                                // size of zip64 EOCD minus 12
  put_u16(out, 45);                                                // version made by
  put_u16(out, 45);                                                // version needed
  put_u32(out, 0);                                                 // this disk
  put_u32(out, 0);                                                 // cd start disk
  put_u64(out, static_cast<std::uint64_t>(members.size()));        // entries this disk
  put_u64(out, static_cast<std::uint64_t>(members.size()));        // total entries
  put_u64(out, cd_size);
  put_u64(out, cd_offset);

  // Zip64 End of Central Directory Locator (APPNOTE 4.3.15).
  put_u32(out, 0x07064B50U);                                      // zip64 locator sig
  put_u32(out, 0);                                                 // zip64 EOCD disk
  put_u64(out, zip64_eocd_offset);
  put_u32(out, 1);                                                 // total disks

  // Regular 32-bit EOCD with saturated fields.
  put_u32(out, 0x06054B50U);
  put_u16(out, 0);
  put_u16(out, 0);
  put_u16(out, 0xFFFFU);                                           // entries this disk: saturated
  put_u16(out, 0xFFFFU);                                           // total entries: saturated
  put_u32(out, 0xFFFFFFFFU);                                       // cd size: saturated
  put_u32(out, 0xFFFFFFFFU);                                       // cd offset: saturated
  put_u16(out, 0);                                                 // comment length

  return out;
}

}  // namespace te::detect::test
