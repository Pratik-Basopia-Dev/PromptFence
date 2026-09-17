#!/usr/bin/env bash
# Gate: libte-detect cannot perform I/O, allocate, or log -- even by accident.
#
# The library is linked into a process behind a seccomp allowlist that denies
# filesystem-open and network syscalls, and it is forbidden from logging because a
# filename or a ZIP entry name is document content. Those are claims about code
# that does not exist, so the cheapest possible proof is the archive's undefined
# symbol table: code that opens a file references open/openat/fopen, code that
# allocates references malloc/operator new, code that logs references a
# printf-family symbol or a stream. None may appear.
#
# Two independent checks, because either alone is weak:
#   1. a denylist of specific symbols, which catches the obvious;
#   2. an ALLOWLIST -- every undefined external symbol must be one this library is
#      known to need. This is the check that matters: it fails for a capability
#      nobody thought to deny. The allowlist was derived from `nm -u` on the real
#      archive, not guessed, and any addition to it is a deliberate decision that
#      shows up in review.
#
# Linux/GNU-binutils only (uses GNU nm's --undefined-only). It is CI tooling, not
# shipped code; the library itself is portable.
set -euo pipefail

lib="${1:-build/libte-detect/libte-detect.a}"

if [[ ! -f "$lib" ]]; then
  echo "FAIL: archive '$lib' does not exist. Build it first:" >&2
  echo "         cmake --build build -j\"\$(nproc)\"" >&2
  echo "       A gate that passes because it did not run is worse than no gate." >&2
  exit 1
fi
command -v nm >/dev/null 2>&1 || { echo "FAIL: nm not found on PATH." >&2; exit 1; }

# --- Check 1: denylist ------------------------------------------------------
# mmap and shm_open are here deliberately: the library receives an
# already-mapped span, and mapping is the caller's capability.
forbidden='^_?(open|open64|openat|openat64|fopen|fopen64|freopen|creat|close|read|write|pread|pwrite|stat|fstat|lstat|unlink|rename|mkdir|socket|socketpair|connect|bind|listen|accept|accept4|send|sendto|recv|recvfrom|getaddrinfo|execve|execl|execlp|execv|execvp|fork|vfork|clone|system|popen|dlopen|dlsym|ptrace|mmap|mmap64|munmap|shm_open|malloc|calloc|realloc|free|posix_memalign|aligned_alloc|strdup|printf|fprintf|sprintf|snprintf|vprintf|vfprintf|puts|fputs|fputc|putchar|perror|syslog|openlog|abort|exit|_Znwm|_Znam|_ZdlPv|_ZdaPv)$'

undefined="$(nm --undefined-only --no-sort "$lib" | awk '$1 == "U" { print $2 }' | sort -u)"

if [[ -z "$undefined" ]]; then
  echo "FAIL: nm reported no undefined symbols at all for '$lib'." >&2
  echo "      That means the archive was not read as an object archive; the gate" >&2
  echo "      did not actually run." >&2
  exit 1
fi

hits="$(printf '%s\n' "$undefined" | grep -E "$forbidden" || true)"
if [[ -n "$hits" ]]; then
  echo "FAIL: libte-detect references a forbidden symbol:" >&2
  printf '  %s\n' $hits >&2
  exit 1
fi

# --- Check 2: allowlist -----------------------------------------------------
# Every symbol libte-detect is permitted to leave undefined. Rationale:
#   te::detect::*            its own internal symbols, resolved within the archive
#   _GLOBAL_OFFSET_TABLE_    PIC bookkeeping
#   __gxx_personality_v0     the unwinder's personality routine, referenced by the
#                            ABI even though nothing here throws
#   __stack_chk_fail         -fstack-protector's failure handler
#   memchr, memcmp, strlen   the only libc calls: pure, allocation-free, no syscall
#
# Deliberately NOT allowlisted: std::__throw_out_of_range_fmt. libstdc++ emits it
# from string_view::substr and, less obviously, from starts_with -- which is
# implemented through compare() -> substr(). Both call sites were provably in
# range, but a gate can only see the symbol, not the proof, so allowlisting it
# would have made this library's "cannot throw" guarantee an assertion rather than
# a check. src/identify.cpp uses remove_prefix and a local has_prefix() instead,
# so the symbol is absent and the guarantee is enforced. If it reappears, a
# bounds-checked standard call was introduced: replace it, do not allowlist it.
allowed_re='^(_GLOBAL_OFFSET_TABLE_|__gxx_personality_v0|__stack_chk_fail|memchr|memcmp|strlen|_ZN2te6detect.*|_ZNK2te6detect.*)$'

unexpected="$(printf '%s\n' "$undefined" | grep -Ev "$allowed_re" || true)"
if [[ -n "$unexpected" ]]; then
  echo "FAIL: libte-detect references symbol(s) outside the allowlist:" >&2
  while read -r sym; do
    [[ -z "$sym" ]] && continue
    printf '  %s   (%s)\n' "$sym" "$(nm --undefined-only --demangle "$lib" | grep -F -m1 -- "$sym" || echo 'demangle failed')" >&2
  done <<< "$unexpected"
  echo "      Either the library gained a capability it must not have, or the" >&2
  echo "      symbol is genuinely benign -- in which case add it to the allowlist" >&2
  echo "      in this script with a one-line rationale." >&2
  exit 1
fi

count="$(printf '%s\n' "$undefined" | grep -c .)"
echo "OK: ${count} undefined symbols, all on the allowlist."
echo "    No filesystem, network, process, dynamic-loading, allocation, or"
echo "    logging symbol is referenced by ${lib}."
