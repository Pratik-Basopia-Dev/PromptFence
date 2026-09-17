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
