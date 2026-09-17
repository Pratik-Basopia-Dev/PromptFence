# Seed corpus

This directory is the libFuzzer corpus for `te_detect_fuzz`. It is empty on
purpose: nothing here is committed except this file.

Drop seeds here, one per format family, then run:

```bash
./build-fuzz/libte-detect/fuzz/te_detect_fuzz \
  libte-detect/fuzz/corpus -max_total_time=60 -print_final_stats=1
```

Do not commit customer documents. Seeds must be synthetic or public-domain, and
must not contain content that would be sensitive if it appeared in a crash
report — a libFuzzer crash artifact is the input bytes verbatim, and the
"no document content in logs" rule applies to CI artifacts too.

Useful seeds, all constructible from the test suite's own builders in
`test/fixtures.h` (`build_zip`, `build_zip64`, `bytes_of`, `concat`, `repeat`):

- a three-part OOXML archive (`[Content_Types].xml`, `_rels/.rels`, `word/document.xml`)
- an ODF archive whose first entry is a STORED `mimetype`
- an eight-byte PNG header, a three-byte JPEG header, a `%PDF-` header
- a CFB header followed by `EncryptedPackage` in UTF-16LE
- a tar header with `ustar` at offset 257
- a text file containing an overlong UTF-8 encoding

Note on the input encoding the harness uses: byte 0 of each input selects how
many of the remaining bytes become the `filename_hint`, and the rest is `head`.
A raw document file dropped here therefore has its first byte consumed as that
selector. That is deliberate — it lets one corpus drive the hint parser and the
content parsers together — but it means a seed is most useful with one leading
`\x00` byte prepended, which selects an empty hint and passes the file through
unchanged.
