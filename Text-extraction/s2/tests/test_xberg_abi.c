/// @file test_xberg_abi.c
/// @brief Pins the hand-written xberg FFI declarations to the real header.
///
/// xberg.h cannot be included from C++: cbindgen emits
///   enum XBERGAlefFfiErrorCode {...};
///   typedef int32_t XBERGAlefFfiErrorCode;
/// which is valid C and a conflicting declaration in C++.  src/xberg_processor.cpp
/// therefore declares the eleven symbols it uses by hand, and nothing in the C++
/// build can check those declarations against the library.
///
/// This translation unit is compiled as C, includes the real header, and asserts
/// the properties the hand-written declarations depend on.  It exists because the
/// handle type was previously declared as `void*` while the header defines it as
/// `uint64_t`: identical in size on every 64-bit target, so it linked and ran,
/// and would have broken silently on a 32-bit target or an ABI where integers and
/// pointers are returned in different registers.

#include <assert.h>
#include <stdint.h>
#include <stdio.h>

#include "xberg.h"

/* The handle is an opaque integer, not an address. */
_Static_assert(sizeof(XBERGAlefHandle) == sizeof(uint64_t),
               "XBERGAlefHandle must be uint64_t; xberg_processor.cpp declares it so");

/* Assigning each function to a pointer of the hand-declared type makes the
   compiler check the full signature: a changed parameter or return type fails
   here instead of corrupting the stack at run time. */
static XBERGAlefHandle (*p_config_from_json)(const char *) =
    xberg_extraction_config_from_json;
static int32_t (*p_config_validate)(XBERGAlefHandle) =
    xberg_extraction_config_validate;
static void (*p_config_free)(XBERGAlefHandle) = xberg_extraction_config_free;
static XBERGAlefHandle (*p_input_from_bytes)(const uint8_t *, uintptr_t,
                                            const char *, const char *) =
    xberg_extract_input_from_bytes;
static void (*p_input_free)(XBERGAlefHandle) = xberg_extract_input_free;
static XBERGAlefHandle (*p_extract)(XBERGAlefHandle, XBERGAlefHandle) = xberg_extract;
static char *(*p_result_results)(XBERGAlefHandle) = xberg_extraction_result_results;
static void (*p_result_free)(XBERGAlefHandle) = xberg_extraction_result_free;
static void (*p_free_string)(char *) = xberg_free_string;
static int32_t (*p_last_error_code)(void) = xberg_last_error_code;
static const char *(*p_last_error_context)(void) = xberg_last_error_context;

int main(void) {
    /* Reference every pointer so none of the checks is dropped as unused.
       Function pointers are not cast to void*: ISO C does not permit it. */
    const int bound =
        (p_config_from_json != NULL) + (p_config_validate != NULL) +
        (p_config_free != NULL)      + (p_input_from_bytes != NULL) +
        (p_input_free != NULL)       + (p_extract != NULL) +
        (p_result_results != NULL)   + (p_result_free != NULL) +
        (p_free_string != NULL)      + (p_last_error_code != NULL) +
        (p_last_error_context != NULL);
    if (bound != 11) {
        fprintf(stderr, "expected 11 bound symbols, got %d\n", bound);
        return 1;
    }

    /* 0 is the null sentinel the C++ side tests against. */
    if (xberg_extraction_config_from_json("{\"not_a_field\":1}") != 0) {
        fprintf(stderr, "expected 0 handle for an invalid config\n");
        return 1;
    }

    /* The error code the C++ side maps to a te_status must be readable here. */
    (void)xberg_last_error_code();

    printf("xberg ABI matches the hand-written declarations (version %s)\n",
           xberg_version());
    return 0;
}
