// Writes the seed corpus for te_detect_fuzz from the test suite's own byte
// builders, so the seeds are reproducible from source rather than being opaque
// blobs someone once committed.
//
// Not part of the library and not linked into it: this file opens files, which
// the library may never do. It exists because a coverage-guided fuzzer starting
// from nothing essentially never satisfies eocd_is_plausible, so the central
// directory walk, the Zip64 record and the CFB directory scan are unreachable for
// it without seeds.
//
// Every seed is prefixed with one 0x00 byte: the harness consumes byte 0 as the
// filename-hint length selector, and 0 selects an empty hint, so the rest of the
// file reaches identify() as `head` unchanged.
//
// Usage: te_detect_make_corpus <output-directory>
#include "fixtures.h"

#include <cstddef>
#include <cstdio>
#include <string>
#include <vector>

namespace {

using te::detect::test::ZipMember;
using te::detect::test::build_zip;
using te::detect::test::build_zip64;
using te::detect::test::bytes_of;
using te::detect::test::concat;
using te::detect::test::repeat;

int g_failures = 0;

/// One seed file, with the harness's leading selector byte prepended.
void write_seed(const std::string& dir, const char* name,
                const std::vector<std::byte>& body) {
  const std::string path = dir + "/" + name;
  std::FILE* f = std::fopen(path.c_str(), "wb");
  if (f == nullptr) {
    std::fprintf(stderr, "cannot open %s\n", path.c_str());
    ++g_failures;
    return;
  }
  const unsigned char selector = 0;
  bool ok = std::fwrite(&selector, 1, 1, f) == 1;
  if (!body.empty()) {
    ok = ok && std::fwrite(body.data(), 1, body.size(), f) == body.size();
  }
  if (std::fclose(f) != 0 || !ok) {
    std::fprintf(stderr, "cannot write %s\n", path.c_str());
    ++g_failures;
    return;
  }
  std::printf("%s (%zu bytes)\n", path.c_str(), body.size() + 1);
}

/// A CFB header plus one 128-byte directory entry naming a stream, laid out as
/// [MS-CFB] 2.6.1 requires: UTF-16LE name at +0, its byte length at +64, object
/// type at +66. Duplicated from the CFB test rather than shared, because the test
/// helper is a static in that translation unit.
std::vector<std::byte> cfb_dir_entry(const std::string& name) {
  auto buf = concat({bytes_of({0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1}),
                     repeat(std::byte{0}, 512 - 8 + 128)});
  std::size_t w = 512;
  for (const char c : name) {
    buf[w++] = static_cast<std::byte>(static_cast<unsigned char>(c));
    buf[w++] = std::byte{0};
  }
  const int len = static_cast<int>(name.size()) * 2 + 2;
  buf[512 + 64] = static_cast<std::byte>(len & 0xFF);
  buf[512 + 65] = static_cast<std::byte>((len >> 8) & 0xFF);
  buf[512 + 66] = std::byte{2};
  return buf;
}

}  // namespace

int main(int argc, char** argv) {
  if (argc != 2) {
    std::fprintf(stderr, "usage: %s <output-directory>\n", argv[0]);
    return 2;
  }
  const std::string dir = argv[1];

  // ZIP family: the shapes whose discrimination logic is the deepest code here.
  write_seed(dir, "zip-ooxml-word.bin",
             build_zip({{"[Content_Types].xml", "<Types/>"},
                        {"_rels/.rels", "<r/>"},
                        {"word/document.xml", "<d/>"}}));
  write_seed(dir, "zip-ooxml-excel-signed.bin",
             build_zip({{"[Content_Types].xml", "<Types/>"},
                        {"xl/workbook.xml", "<w/>"},
                        {"_xmlsignatures/sig1.xml", "<s/>"}}));
  write_seed(dir, "zip-ooxml-encrypted-entry.bin",
             build_zip({{"[Content_Types].xml", "<Types/>", 0, 0},
                        {"word/document.xml", "<d/>", 8, 0x0001}}));
  write_seed(dir, "zip-odf-text.bin",
             build_zip({{"mimetype", "application/vnd.oasis.opendocument.text", 0, 0, "", ""},
                        {"content.xml", "<c/>"},
                        {"META-INF/manifest.xml", "<m/>"}}));
  write_seed(dir, "zip-epub.bin",
             build_zip({{"mimetype", "application/epub+zip", 0, 0, "", ""},
                        {"META-INF/container.xml", "<c/>"},
                        {"OEBPS/content.opf", "<p/>"}}));
  write_seed(dir, "zip-plain.bin", build_zip({{"a.txt", "hello"}, {"b/c.txt", "world"}}));
  write_seed(dir, "zip64.bin", build_zip64({{"a.txt", "x"}, {"b.txt", "y"}, {"c.txt", "z"}}));

  // A bare end-of-central-directory record: 22 bytes, zero entries.
  write_seed(dir, "zip-eocd-only.bin",
             concat({bytes_of({'P', 'K', 0x05, 0x06}), repeat(std::byte{0}, 18)}));

  // Compound files, with and without the encrypted-package stream.
  write_seed(dir, "cfb-encrypted-package.bin", cfb_dir_entry("EncryptedPackage"));
  write_seed(dir, "cfb-word-document.bin", cfb_dir_entry("WordDocument"));

  // tar's magic is the one signature that lives far from offset 0.
  write_seed(dir, "tar-ustar.bin",
             concat({repeat(std::byte{0}, 257), bytes_of("ustar  \0"), repeat(std::byte{0}, 247)}));

  // Corroborated short magic, so the corroborators have a starting point to
  // mutate away from, and the text path's own shapes.
  write_seed(dir, "bmp-header.bin",
             concat({bytes_of({'B', 'M', 0x46, 0, 0, 0, 0, 0, 0, 0, 0x36, 0, 0, 0, 40, 0, 0, 0}),
                     repeat(std::byte{0}, 52)}));
  write_seed(dir, "bzip2-header.bin",
             concat({bytes_of("BZh9"), bytes_of({0x31, 0x41, 0x59, 0x26, 0x53, 0x59})}));
  write_seed(dir, "png-header.bin", bytes_of({0x89, 'P', 'N', 'G', 0x0D, 0x0A, 0x1A, 0x0A}));
  write_seed(dir, "pdf-header.bin", bytes_of("%PDF-1.7\n%\xE2\xE3\xCF\xD3\n"));
  write_seed(dir, "svg.bin", bytes_of("<?xml version=\"1.0\"?>\n<svg xmlns=\"...\"/>\n"));
  write_seed(dir, "html.bin", bytes_of("<!DOCTYPE html>\n<html><body>hi</body></html>\n"));
  write_seed(dir, "utf8-overlong.bin", bytes_of("caf\xC0\xA9 and \xED\xA0\x80\n"));

  return g_failures == 0 ? 0 : 1;
}
