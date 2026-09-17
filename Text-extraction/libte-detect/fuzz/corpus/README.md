# Seed corpus

This directory is the libFuzzer corpus for `te_detect_fuzz`. The `.bin` files here
are committed seeds, generated from the test suite's own byte builders by
`fuzz/make_corpus.cpp` — nothing here came from a real document, and nothing here
was hand-edited:

```bash
cmake -S . -B build-corpus -DCMAKE_BUILD_TYPE=Debug -DTE_DETECT_FUZZ=ON \
  -DTE_BUILD_TESTS=OFF -DCMAKE_CXX_COMPILER=g++-11
cmake --build build-corpus --target te_detect_make_corpus -j"$(nproc)"
./build-corpus/libte-detect/fuzz/te_detect_make_corpus libte-detect/fuzz/corpus
```

Then run:

```bash
./build-fuzz/libte-detect/fuzz/te_detect_fuzz \
  libte-detect/fuzz/corpus -max_total_time=60 -print_final_stats=1
```

**Why seeds are not optional here.** A random tail after `PK\x05\x06` essentially
never satisfies `eocd_is_plausible`, so from an empty corpus the central-directory
walk, the Zip64 record, the `mimetype` content read and the CFB directory scan are
all unreachable — the fuzzer explores the signature table and the UTF-8 validator
and stops. The 18 seeds cover, verified one by one through `identify()`: OOXML Word
and a signed Excel package, an archive with an encrypted entry, an ODF `mimetype`
whose content is read, an EPUB, a plain zip, a Zip64 archive, a bare 22-byte end
record, a CFB with an `EncryptedPackage` directory entry and one without, a tar
header at offset 257, corroborated BMP and bzip2 headers, PNG, PDF, SVG, HTML, and
an overlong UTF-8 sequence.

**The leading `\x00` byte matters.** Byte 0 of each input selects how many trailing
bytes become the `filename_hint`; 0 selects an empty hint and passes the remainder
through as `head` unchanged. `make_corpus.cpp` prepends it. A raw document file
dropped in here by hand would instead lose its first byte to the selector.

Do not commit customer documents. Seeds must be synthetic or public-domain, and
must not contain content that would be sensitive if it appeared in a crash
report — a libFuzzer crash artifact is the input bytes verbatim, and the
"no document content in logs" rule applies to CI artifacts too.
