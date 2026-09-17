# The project's sanitizer policy, applied per target by te_apply_sanitizers().
#
# Runtime-check builds only: sanitizers are opt-in via -DTE_SANITIZE and never
# affect a release build. -fno-sanitize-recover=all is deliberate -- a sanitizer
# report must fail the test run, not print and continue.

# TE_SANITIZE is a semicolon list of sanitizer names, e.g. "address;undefined"
# or "thread". Thread cannot be combined with address.
function(te_apply_sanitizers target)
  if(NOT TE_SANITIZE)
    return()
  endif()
  if(MSVC)
    message(FATAL_ERROR "TE_SANITIZE is not supported on MSVC in this project")
  endif()
  list(JOIN TE_SANITIZE "," _sans)
  if("thread" IN_LIST TE_SANITIZE AND "address" IN_LIST TE_SANITIZE)
    message(FATAL_ERROR "TSan and ASan cannot be enabled together")
  endif()
  target_compile_options(${target} PRIVATE
    -fsanitize=${_sans} -fno-omit-frame-pointer -fno-sanitize-recover=all -g)
  target_link_options(${target} PRIVATE -fsanitize=${_sans})
endfunction()
