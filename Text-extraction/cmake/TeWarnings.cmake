# Applies the project's warning policy to a target. Warnings are errors everywhere:
# this library is linked into a commercial product on four platforms and a warning
# that is tolerated on one toolchain is a defect discovered by a customer on another.
function(te_set_warnings target)
  if(MSVC)
    target_compile_options(${target} PRIVATE /W4 /WX /permissive- /utf-8)
  else()
    target_compile_options(${target} PRIVATE
      -Wall -Wextra -Wpedantic -Werror
      -Wconversion -Wsign-conversion
      -Wshadow -Wold-style-cast -Wcast-qual -Wcast-align
      -Wnon-virtual-dtor -Woverloaded-virtual
      -Wdouble-promotion -Wformat=2 -Wundef
      -Wnull-dereference -Wimplicit-fallthrough)
  endif()
endfunction()
