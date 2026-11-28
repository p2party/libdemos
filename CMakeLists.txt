cmake_minimum_required(VERSION 3.28.1 FATAL_ERROR)

# Project Name
project(demos VERSION 0.3.0)

# set(CMAKE_C_STANDARD 23)

if(POLICY CMP0077)
    cmake_policy(SET CMP0077 NEW)
endif()

set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

# The libraries are optimised unless a build type is chosen.
if(NOT CMAKE_CONFIGURATION_TYPES AND NOT CMAKE_BUILD_TYPE)
  set(CMAKE_BUILD_TYPE Release CACHE STRING "Build type" FORCE)
endif()

file(GLOB_RECURSE ALL_SOURCE_FILES src/**/*.cpp src/**/*.hpp src/**/*.c src/**/*.h __tests__/**/*.c __tests__/**/*.h)

add_custom_target(
    clangformat
    COMMAND clang-format
    -style=file
    -i
    ${ALL_SOURCE_FILES}
)

option(DEMOS_SANITIZE "Build the libraries and tests with AddressSanitizer and UndefinedBehaviorSanitizer" OFF)
if(DEMOS_SANITIZE)
  # Every target, including the vendored libsodium sources, is instrumented.
  # Any report aborts the process, so a finding fails the test that hit it.
  add_compile_options(-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer -g)
  add_link_options(-fsanitize=address,undefined)
endif()

enable_testing()

option(SODIUM_MINIMAL "Only compile the minimum set of functions required for the high-level API" ON)
option(SODIUM_ENABLE_BLOCKING_RANDOM "Enable this switch only if /dev/urandom is totally broken on the target platform" OFF)
include(cmake/SodiumConfigure.cmake)

# The libsodium sources compiled into every libdemos library.
set(DEMOS_SODIUM_SOURCES
  libsodium/src/libsodium/randombytes/randombytes.c
  libsodium/src/libsodium/randombytes/sysrandom/randombytes_sysrandom.c
  libsodium/src/libsodium/sodium/runtime.c
  libsodium/src/libsodium/sodium/codecs.c
  libsodium/src/libsodium/sodium/core.c
  libsodium/src/libsodium/sodium/utils.c
  libsodium/src/libsodium/crypto_aead/aegis128l/aead_aegis128l.c
  libsodium/src/libsodium/crypto_aead/aegis128l/aegis128l_soft.c
  libsodium/src/libsodium/crypto_aead/aegis128l/aegis128l_common.h
  libsodium/src/libsodium/crypto_aead/aegis256/aead_aegis256.c
  libsodium/src/libsodium/crypto_aead/aegis256/aegis256_soft.c
  libsodium/src/libsodium/crypto_aead/aegis256/aegis256_common.h
  libsodium/src/libsodium/crypto_auth/hmacsha512/auth_hmacsha512.c
  libsodium/src/libsodium/crypto_hash/sha512/cp/hash_sha512_cp.c
  libsodium/src/libsodium/crypto_core/ed25519/ref10/ed25519_ref10.c
  libsodium/src/libsodium/crypto_core/hchacha20/core_hchacha20.c
  libsodium/src/libsodium/crypto_core/salsa/ref/core_salsa_ref.c
  libsodium/src/libsodium/crypto_core/softaes/softaes.c
  libsodium/src/libsodium/crypto_sign/ed25519/ref10/keypair.c
  libsodium/src/libsodium/crypto_sign/ed25519/ref10/open.c
  libsodium/src/libsodium/crypto_sign/ed25519/ref10/sign.c
  libsodium/src/libsodium/crypto_verify/verify.c
  libsodium/src/libsodium/crypto_aead/chacha20poly1305/aead_chacha20poly1305.c
  libsodium/src/libsodium/crypto_aead/xchacha20poly1305/aead_xchacha20poly1305.c
  libsodium/src/libsodium/crypto_generichash/blake2b/ref/blake2b-compress-ref.c
  libsodium/src/libsodium/crypto_generichash/blake2b/ref/blake2b-ref.c
  libsodium/src/libsodium/crypto_generichash/blake2b/ref/generichash_blake2b.c
  libsodium/src/libsodium/crypto_generichash/crypto_generichash.c
  libsodium/src/libsodium/crypto_onetimeauth/poly1305/onetimeauth_poly1305.c
  libsodium/src/libsodium/crypto_onetimeauth/poly1305/donna/poly1305_donna.c
  libsodium/src/libsodium/crypto_stream/chacha20/ref/chacha20_ref.c
  libsodium/src/libsodium/crypto_stream/chacha20/stream_chacha20.c
  libsodium/src/libsodium/crypto_stream/salsa20/ref/salsa20_ref.c
  libsodium/src/libsodium/crypto_stream/salsa20/stream_salsa20.c
  libsodium/src/libsodium/crypto_kx/crypto_kx.c
  libsodium/src/libsodium/crypto_scalarmult/crypto_scalarmult.c
  libsodium/src/libsodium/crypto_scalarmult/curve25519/scalarmult_curve25519.c
  libsodium/src/libsodium/crypto_scalarmult/curve25519/ref10/x25519_ref10.c
  libsodium/src/libsodium/crypto_scalarmult/ed25519/ref10/scalarmult_ed25519_ref10.c
  libsodium/src/libsodium/crypto_pwhash/argon2/argon2.c
  libsodium/src/libsodium/crypto_pwhash/argon2/argon2-core.c
  libsodium/src/libsodium/crypto_pwhash/argon2/argon2-encoding.c
  libsodium/src/libsodium/crypto_pwhash/argon2/blake2b-long.c
  libsodium/src/libsodium/crypto_pwhash/argon2/argon2-fill-block-ref.c
  libsodium/src/libsodium/crypto_pwhash/argon2/argon2-fill-block-neon.c
  libsodium/src/libsodium/crypto_pwhash/argon2/pwhash_argon2id.c
)

if(EMSCRIPTEN)
  # Under Emscripten libsodium's randombytes.c uses its own JavaScript source
  # and never the system one, so only that implementation is compiled.
  list(REMOVE_ITEM DEMOS_SODIUM_SOURCES
       libsodium/src/libsodium/randombytes/sysrandom/randombytes_sysrandom.c)
endif()

# libsodium's sodium_compare reads a volatile twice in one expression, which
# newer Clang reports. libdemos never calls it.
include(CheckCCompilerFlag)
check_c_compiler_flag(-Wunsequenced-volatile DEMOS_HAVE_WUNSEQUENCED_VOLATILE)
if(DEMOS_HAVE_WUNSEQUENCED_VOLATILE)
  set_source_files_properties(libsodium/src/libsodium/sodium/utils.c
                              PROPERTIES COMPILE_OPTIONS -Wno-unsequenced-volatile)
endif()

# The project's own sources (src/demos.c, the tests and the fuzz harnesses)
# build with these warnings, each where the compiler knows it; the vendored
# libsodium sources do not. CI also passes -DDEMOS_WERROR=ON, so that any
# warning fails it. The default build does not fail on a warning, because a
# user's compiler may know warnings that these sources were never built
# with.
option(DEMOS_WERROR "Fail the build on any warning in the project's own sources" OFF)
set(DEMOS_WARNING_FLAGS)
foreach(flag -Wall -Wextra -Wshadow -Wformat=2 -Wundef -Wstrict-prototypes
             -Wmissing-prototypes -Wpointer-arith -Wcast-qual -Wimplicit-fallthrough
             -Wduplicated-cond -Wlogical-op -Wjump-misses-init -Wcomma
             -Wconditional-uninitialized -Wloop-analysis)
  string(MAKE_C_IDENTIFIER "DEMOS_HAVE${flag}" known)
  check_c_compiler_flag(${flag} ${known})
  if(${known})
    list(APPEND DEMOS_WARNING_FLAGS ${flag})
  endif()
endforeach()
if(DEMOS_WERROR)
  list(APPEND DEMOS_WARNING_FLAGS -Werror)
endif()
# The status line avoids the word the WebAssembly CI job searches for.
message(STATUS "Diagnostics for the project's own sources: ${DEMOS_WARNING_FLAGS}")
set_source_files_properties(src/demos.c PROPERTIES COMPILE_OPTIONS "${DEMOS_WARNING_FLAGS}")

# A WebAssembly binding links one module and has no dynamic symbol table, so
# Emscripten builds only the static libraries.
if(NOT EMSCRIPTEN)
  add_library(demos SHARED src/demos.c ${DEMOS_SODIUM_SOURCES})
endif()
add_library(demos_static STATIC src/demos.c ${DEMOS_SODIUM_SOURCES})
# demos_static_test is demos_static plus the test-only allocation fault
# injection in src/utils/memory.c. Only the fault-injection suite links it.
add_library(demos_static_test STATIC src/demos.c ${DEMOS_SODIUM_SOURCES})
target_compile_definitions(demos_static_test PRIVATE DEMOS_TESTING)
set(DEMOS_LIBRARIES demos_static demos_static_test)
if(TARGET demos)
  list(PREPEND DEMOS_LIBRARIES demos)
endif()

option(DEMOS_FUZZ "Build the libFuzzer harnesses in fuzz/ (needs Clang with libFuzzer)" OFF)
if(DEMOS_FUZZ)
  include(CheckCSourceCompiles)
  set(CMAKE_REQUIRED_FLAGS -fsanitize=fuzzer)
  set(CMAKE_REQUIRED_LINK_OPTIONS -fsanitize=fuzzer)
  check_c_source_compiles("
#include <stddef.h>
#include <stdint.h>
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{ (void) data; (void) size; return 0; }" DEMOS_HAVE_LIBFUZZER)
  unset(CMAKE_REQUIRED_FLAGS)
  unset(CMAKE_REQUIRED_LINK_OPTIONS)
  if(NOT DEMOS_HAVE_LIBFUZZER)
    message(FATAL_ERROR "DEMOS_FUZZ needs a compiler with libFuzzer, such as Clang")
  endif()
  # The library itself carries the coverage and sanitizer instrumentation.
  add_library(demos_fuzz STATIC src/demos.c ${DEMOS_SODIUM_SOURCES})
  target_compile_options(demos_fuzz PRIVATE -fsanitize=fuzzer-no-link,address,undefined
                         -fno-sanitize-recover=all -fno-omit-frame-pointer -g)
  target_compile_definitions(demos_fuzz PUBLIC DEMOS_STATIC)
  list(APPEND DEMOS_LIBRARIES demos_fuzz)
endif()

include_directories(libsodium/src/libsodium/include/sodium/)
include_directories(libsodium/src/libsodium/include/sodium/private/)

# Every library compiles libsodium with the same configuration. The build
# type alone decides optimisation; nothing assumes fast math, and no option
# leaks into the programs that link a library. The stack protector applies
# wherever the compiler has it (including Emscripten); RELRO, immediate
# binding and the interposition options below apply to ELF only.
include(CheckLinkerFlag)
set(DEMOS_ELF OFF)
if(CMAKE_EXECUTABLE_FORMAT STREQUAL "ELF")
  set(DEMOS_ELF ON)
endif()
if(NOT WIN32)
  check_c_compiler_flag(-fstack-protector-strong DEMOS_HAVE_STACK_PROTECTOR)
endif()
if(DEMOS_ELF)
  check_linker_flag(C "-Wl,-z,relro,-z,now" DEMOS_HAVE_RELRO_NOW)
endif()

# _FORTIFY_SOURCE makes the C library check the length of memcpy, memset and
# similar calls against the size of the destination where the compiler
# knows it; level 3 also uses sizes known only at run time. The highest
# level that the compiler and the C library put into effect is probed:
# glibc reports it as __USE_FORTIFY_LEVEL (level 3 needs glibc 2.34 and GCC
# 12 or Clang 9) and Apple's libc as _USE_FORTIFY_LEVEL (at most 2). A C
# library that reports neither gets none: musl and Emscripten's libc have
# no fortified functions, and mingw-w64 has its own macro, which this probe
# does not read. A probe that warns fails, which catches glibc's
# "_FORTIFY_SOURCE > 2 is treated like 2" and a redefinition. -U first
# drops a level that the compiler predefines, as Ubuntu's GCC does, so
# there is no redefinition warning. Only optimised builds get it: the
# checks need optimisation, and glibc warns without it. The tests build
# with it too (see the fortify test).
set(DEMOS_FORTIFY_LEVEL 0)
set(DEMOS_FORTIFY_OPTIONS)
foreach(level 3 2)
  set(CMAKE_REQUIRED_FLAGS "-O2 -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=${level}")
  check_c_source_compiles("
#include <string.h>
#if defined(__USE_FORTIFY_LEVEL)
#  define DEMOS_LEVEL __USE_FORTIFY_LEVEL
#elif defined(_USE_FORTIFY_LEVEL)
#  define DEMOS_LEVEL _USE_FORTIFY_LEVEL
#else
#  error the C library has no fortified functions
#endif
#if DEMOS_LEVEL < ${level}
#  error level ${level} is not in effect
#endif
int main(void) { return 0; }" DEMOS_HAVE_FORTIFY_SOURCE_${level} FAIL_REGEX "warning:")
  unset(CMAKE_REQUIRED_FLAGS)
  if(DEMOS_HAVE_FORTIFY_SOURCE_${level})
    set(DEMOS_FORTIFY_LEVEL ${level})
    set(DEMOS_FORTIFY_OPTIONS
        "$<$<CONFIG:Release,RelWithDebInfo,MinSizeRel>:-U_FORTIFY_SOURCE;-D_FORTIFY_SOURCE=${level}>")
    break()
  endif()
endforeach()
# Under AddressSanitizer a fortified call goes to __memcpy_chk and its
# siblings, which the sanitizer may not intercept, so an over-read through
# one could go unreported. The sanitizer builds (DEMOS_SANITIZE), the fuzz
# library demos_fuzz and the fuzz harnesses are therefore not fortified:
# they drop any level the compiler predefines (DEMOS_NO_FORTIFY_OPTIONS),
# and the sanitizer checks every access itself.
set(DEMOS_NO_FORTIFY_OPTIONS -U_FORTIFY_SOURCE)
if(DEMOS_SANITIZE)
  set(DEMOS_FORTIFY_OPTIONS ${DEMOS_NO_FORTIFY_OPTIONS})
  message(STATUS "_FORTIFY_SOURCE: not used with the sanitizers")
else()
  message(STATUS "_FORTIFY_SOURCE level of optimised builds: ${DEMOS_FORTIFY_LEVEL}")
endif()

foreach(library IN LISTS DEMOS_LIBRARIES)
  set_target_properties(${library} PROPERTIES C_STANDARD 99 POSITION_INDEPENDENT_CODE ON)
  if(library STREQUAL "demos_fuzz")
    target_compile_options(${library} PRIVATE ${DEMOS_NO_FORTIFY_OPTIONS})
  else()
    target_compile_options(${library} PRIVATE ${DEMOS_FORTIFY_OPTIONS})
  endif()
  target_compile_definitions(${library} PRIVATE
      ${DEMOS_SODIUM_DEFINITIONS}
      $<$<BOOL:${SODIUM_MINIMAL}>:MINIMAL>
      $<$<BOOL:${SODIUM_MINIMAL}>:SODIUM_LIBRARY_MINIMAL>
      $<$<BOOL:${SODIUM_ENABLE_BLOCKING_RANDOM}>:USE_BLOCKING_RANDOM>
      $<$<C_COMPILER_ID:MSVC>:_CRT_SECURE_NO_WARNINGS>)
  target_link_libraries(${library} PRIVATE m ${DEMOS_SODIUM_LINK_LIBRARIES})
  if(DEMOS_HAVE_STACK_PROTECTOR)
    target_compile_options(${library} PRIVATE -fstack-protector-strong)
  endif()
endforeach()
if(DEMOS_HAVE_RELRO_NOW AND TARGET demos)
  target_link_options(demos PRIVATE -Wl,-z,relro,-z,now)
endif()

# Only the API marked DEMOS_PUBLIC is exported. Everything else, including
# the vendored libsodium (SODIUM_STATIC empties its export attribute), has
# hidden visibility, so libdemos calls its own functions and its libsodium
# copy directly: an application or another library that defines verify,
# commit or crypto_sign_ed25519_verify_detached cannot take their place.
# Symbol preemption is an ELF matter: Mach-O's two-level namespace, PE and a
# WebAssembly module never preempt a library's own calls, and Apple's and
# Emscripten's toolchains ignore or reject both options.
if(DEMOS_ELF)
  check_c_compiler_flag(-fno-semantic-interposition DEMOS_HAVE_NO_SEMANTIC_INTERPOSITION)
  check_linker_flag(C "-Wl,-Bsymbolic" DEMOS_HAVE_BSYMBOLIC)
endif()
foreach(library IN LISTS DEMOS_LIBRARIES)
  set_target_properties(${library} PROPERTIES C_VISIBILITY_PRESET hidden)
  target_compile_definitions(${library} PRIVATE SODIUM_STATIC)
  if(DEMOS_HAVE_NO_SEMANTIC_INTERPOSITION)
    target_compile_options(${library} PRIVATE -fno-semantic-interposition)
  endif()
endforeach()
if(TARGET demos)
  target_compile_definitions(demos PRIVATE DEMOS_BUILDING)
endif()
target_compile_definitions(demos_static PUBLIC DEMOS_STATIC)
target_compile_definitions(demos_static_test PUBLIC DEMOS_STATIC)
if(DEMOS_HAVE_BSYMBOLIC AND TARGET demos)
  target_link_options(demos PRIVATE -Wl,-Bsymbolic)
endif()

# The test suites need Python 3; -DBUILD_TESTING=OFF builds the libraries
# alone.
option(BUILD_TESTING "Build the test suites (needs Python 3)" ON)
if(BUILD_TESTING)
  add_subdirectory(./__tests__/)
endif()

if(DEMOS_FUZZ)
  add_subdirectory(fuzz)
endif()

# The ledger's move verifier (ledger/), which needs OpenSSL 3.5 or later.
option(DEMOS_BUILD_LEDGER "Build the ledger's move verifier, its tests and its tool" OFF)
if(DEMOS_BUILD_LEDGER)
  add_subdirectory(ledger)
endif()
