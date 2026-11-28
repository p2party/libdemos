# Configure the vendored libsodium sources the way libsodium's own configure
# script would for the files libdemos compiles. Without CONFIGURED=1 and the
# feature macros below, libsodium warns that it "is being compiled using an
# undocumented method" and falls back to plain malloc for sodium_malloc (no
# guard pages, canary or mlock), unlocked initialisation, 32-bit field
# arithmetic and a volatile-loop memzero. Only portable reference
# implementations are compiled, so no SIMD or assembly macro is set.
#
# Each HAVE_* macro the compiled sources consult is either probed here, with
# the check from libsodium's configure.ac, or listed in DEMOS_SODIUM_UNSET
# with the reason it stays undefined. The sodium_configuration test fails on
# any other, so an update of the submodule cannot drop a mitigation unseen.
#
# Sets DEMOS_SODIUM_DEFINITIONS, DEMOS_SODIUM_LINK_LIBRARIES,
# DEMOS_SODIUM_PROBED (every HAVE_* macro probed, defined or not) and
# DEMOS_SODIUM_UNSET.

include(CheckCSourceCompiles)
include(CheckIncludeFile)
include(CheckSymbolExists)

set(DEMOS_SODIUM_DEFINITIONS CONFIGURED=1)
set(DEMOS_SODIUM_LINK_LIBRARIES)
set(DEMOS_SODIUM_PROBED)

# Defines name when condition holds. Every probed macro goes through here,
# also where its check does not run (Emscripten, Windows), so that
# DEMOS_SODIUM_PROBED is the same on every platform.
macro(demos_sodium_define condition name)
  list(APPEND DEMOS_SODIUM_PROBED ${name})
  if(${condition})
    list(APPEND DEMOS_SODIUM_DEFINITIONS ${name}=1)
  endif()
endmacro()

if(CMAKE_C_BYTE_ORDER STREQUAL "BIG_ENDIAN")
  list(APPEND DEMOS_SODIUM_DEFINITIONS NATIVE_BIG_ENDIAN=1)
else()
  list(APPEND DEMOS_SODIUM_DEFINITIONS NATIVE_LITTLE_ENDIAN=1)
endif()

check_include_file(sys/mman.h DEMOS_HAVE_SYS_MMAN_H)
check_include_file(sys/param.h DEMOS_HAVE_SYS_PARAM_H)
check_include_file(sys/random.h DEMOS_HAVE_SYS_RANDOM_H)
check_include_file(sys/auxv.h DEMOS_HAVE_SYS_AUXV_H)
check_include_file(alloca.h DEMOS_HAVE_ALLOCA_H)
demos_sodium_define(DEMOS_HAVE_SYS_MMAN_H HAVE_SYS_MMAN_H)
demos_sodium_define(DEMOS_HAVE_SYS_PARAM_H HAVE_SYS_PARAM_H)
demos_sodium_define(DEMOS_HAVE_SYS_RANDOM_H HAVE_SYS_RANDOM_H)
demos_sodium_define(DEMOS_HAVE_SYS_AUXV_H HAVE_SYS_AUXV_H)
demos_sodium_define(DEMOS_HAVE_ALLOCA_H HAVE_ALLOCA_H)

if(NOT EMSCRIPTEN)
  if(DEMOS_HAVE_SYS_MMAN_H)
    check_symbol_exists(mmap sys/mman.h DEMOS_HAVE_MMAP)
    check_symbol_exists(mlock sys/mman.h DEMOS_HAVE_MLOCK)
    check_symbol_exists(madvise sys/mman.h DEMOS_HAVE_MADVISE)
    check_symbol_exists(mprotect sys/mman.h DEMOS_HAVE_MPROTECT)
  endif()
  check_symbol_exists(raise signal.h DEMOS_HAVE_RAISE)
  check_symbol_exists(sysconf unistd.h DEMOS_HAVE_SYSCONF)
  if(DEMOS_HAVE_SYS_RANDOM_H)
    check_symbol_exists(getrandom sys/random.h DEMOS_HAVE_GETRANDOM)
  endif()
  if(DEMOS_HAVE_SYS_AUXV_H)
    check_symbol_exists(getauxval sys/auxv.h DEMOS_HAVE_GETAUXVAL)
    check_symbol_exists(elf_aux_info sys/auxv.h DEMOS_HAVE_ELF_AUX_INFO)
  endif()
  set(CMAKE_REQUIRED_DEFINITIONS -D__STDC_WANT_LIB_EXT1__=1 -D_DEFAULT_SOURCE)
  check_symbol_exists(memset_s string.h DEMOS_HAVE_MEMSET_S)
  check_symbol_exists(explicit_bzero string.h DEMOS_HAVE_EXPLICIT_BZERO)
  check_symbol_exists(memset_explicit string.h DEMOS_HAVE_MEMSET_EXPLICIT)
  check_symbol_exists(explicit_memset string.h DEMOS_HAVE_EXPLICIT_MEMSET)
  unset(CMAKE_REQUIRED_DEFINITIONS)
endif()
demos_sodium_define(DEMOS_HAVE_MMAP HAVE_MMAP)
demos_sodium_define(DEMOS_HAVE_MLOCK HAVE_MLOCK)
demos_sodium_define(DEMOS_HAVE_MADVISE HAVE_MADVISE)
demos_sodium_define(DEMOS_HAVE_MPROTECT HAVE_MPROTECT)
demos_sodium_define(DEMOS_HAVE_RAISE HAVE_RAISE)
demos_sodium_define(DEMOS_HAVE_SYSCONF HAVE_SYSCONF)
demos_sodium_define(DEMOS_HAVE_GETRANDOM HAVE_GETRANDOM)
demos_sodium_define(DEMOS_HAVE_GETAUXVAL HAVE_GETAUXVAL)
demos_sodium_define(DEMOS_HAVE_ELF_AUX_INFO HAVE_ELF_AUX_INFO)
demos_sodium_define(DEMOS_HAVE_MEMSET_S HAVE_MEMSET_S)
demos_sodium_define(DEMOS_HAVE_EXPLICIT_BZERO HAVE_EXPLICIT_BZERO)
demos_sodium_define(DEMOS_HAVE_MEMSET_EXPLICIT HAVE_MEMSET_EXPLICIT)
demos_sodium_define(DEMOS_HAVE_EXPLICIT_MEMSET HAVE_EXPLICIT_MEMSET)
check_symbol_exists(posix_memalign stdlib.h DEMOS_HAVE_POSIX_MEMALIGN)
check_symbol_exists(nanosleep time.h DEMOS_HAVE_NANOSLEEP)
demos_sodium_define(DEMOS_HAVE_POSIX_MEMALIGN HAVE_POSIX_MEMALIGN)
demos_sodium_define(DEMOS_HAVE_NANOSLEEP HAVE_NANOSLEEP)

check_c_source_compiles("
int main(void) { int n = 3; char a[n]; a[0] = 0; return a[0]; }" DEMOS_HAVE_C_VARARRAYS)
demos_sodium_define(DEMOS_HAVE_C_VARARRAYS HAVE_C_VARARRAYS)

check_c_source_compiles("
int main(void) { int a = 42; int *pnt = &a;
  __asm__ __volatile__ (\"\" : : \"r\"(pnt) : \"memory\"); return 0; }" DEMOS_HAVE_INLINE_ASM)
demos_sodium_define(DEMOS_HAVE_INLINE_ASM HAVE_INLINE_ASM)

check_c_source_compiles("
#if !defined(__ELF__) && !defined(__APPLE_CC__)
# error Support for weak symbols may not be available
#endif
__attribute__((weak)) void dummy_weak(void *x) { (void) x; }
void f(void *x) { dummy_weak(x); }
int main(void) { return 0; }" DEMOS_HAVE_WEAK_SYMBOLS)
demos_sodium_define(DEMOS_HAVE_WEAK_SYMBOLS HAVE_WEAK_SYMBOLS)

check_c_source_compiles("
int main(void) { static volatile int lock;
  __sync_lock_test_and_set(&lock, 1); __sync_lock_release(&lock); return 0; }" DEMOS_HAVE_ATOMIC_OPS)
demos_sodium_define(DEMOS_HAVE_ATOMIC_OPS HAVE_ATOMIC_OPS)

# libsodium's ACQUIRE_FENCE, which it places in signature verification,
# authenticated decryption, hashing and its codecs, is a fence only with
# one of these; without them it compiles to nothing.
check_c_source_compiles("
#include <stdatomic.h>
int main(void) { atomic_thread_fence(memory_order_acquire); return 0; }" DEMOS_HAVE_C11_MEMORY_FENCES)
demos_sodium_define(DEMOS_HAVE_C11_MEMORY_FENCES HAVE_C11_MEMORY_FENCES)
check_c_source_compiles("
int main(void) { __atomic_thread_fence(__ATOMIC_ACQUIRE); return 0; }" DEMOS_HAVE_GCC_MEMORY_FENCES)
demos_sodium_define(DEMOS_HAVE_GCC_MEMORY_FENCES HAVE_GCC_MEMORY_FENCES)

# The same test as libsodium's configure for 128-bit arithmetic.
check_c_source_compiles("
#if !defined(__clang__) && !defined(__GNUC__) && !defined(__SIZEOF_INT128__)
# error mode(TI) is a gcc extension, and __int128 is not available
#endif
#if defined(__clang__) && !defined(__x86_64__) && !defined(__aarch64__)
# error clang does not properly handle the 128-bit type on 32-bit systems
#endif
#ifdef __EMSCRIPTEN__
# error emscripten does not support some operations on integers larger than 64 bits
#endif
#include <stdint.h>
#if defined(__SIZEOF_INT128__)
typedef unsigned __int128 uint128_t;
#else
typedef unsigned uint128_t __attribute__((mode(TI)));
#endif
void fcontract(uint128_t *t) { *t += 0x8000000000000 - 1; *t *= *t; *t >>= 84; }
int main(void) { (void) fcontract; return 0; }" DEMOS_HAVE_TI_MODE)
set(DEMOS_USE_TI_MODE OFF)
if(DEMOS_HAVE_TI_MODE AND NOT CMAKE_C_BYTE_ORDER STREQUAL "BIG_ENDIAN")
  set(DEMOS_USE_TI_MODE ON)
endif()
demos_sodium_define(DEMOS_USE_TI_MODE HAVE_TI_MODE)

# libsodium locks with pthreads where they exist. Its Emscripten build is
# single-threaded, and -pthread would turn the module into a threaded one.
set(DEMOS_USE_PTHREAD OFF)
if(NOT WIN32 AND NOT EMSCRIPTEN)
  set(THREADS_PREFER_PTHREAD_FLAG ON)
  find_package(Threads)
  if(CMAKE_USE_PTHREADS_INIT)
    set(DEMOS_USE_PTHREAD ON)
    list(APPEND DEMOS_SODIUM_LINK_LIBRARIES Threads::Threads)
  endif()
endif()
demos_sodium_define(DEMOS_USE_PTHREAD HAVE_PTHREAD)

# The other HAVE_* macros the compiled sources consult, each left undefined
# for the reason given.
set(DEMOS_SODIUM_UNSET
  "HAVE_ALIGNED_MALLOC: sodium/utils.c derives it from HAVE_MMAP and HAVE_POSIX_MEMALIGN"
  "HAVE_PAGE_PROTECTION: sodium/utils.c derives it from HAVE_MPROTECT"
  "HAVE_LINUX_COMPATIBLE_GETRANDOM: randombytes_sysrandom.c derives it from HAVE_GETRANDOM"
  "HAVE_SAFE_ARC4RANDOM: randombytes_sysrandom.c sets it on OpenBSD, CloudABI and WASI"
  "HAVE_ALLOCA: only sodium_stackzero consults it, and libdemos never calls sodium_stackzero"
  "HAVE_LIBCTGRIND: instruments libsodium's own constant-time tests"
  "HAVE_AMD64_ASM: selects assembly implementations, and none is compiled"
  "HAVE_AVX_ASM: selects assembly implementations, and none is compiled"
  "HAVE_ARMCRYPTO: selects the ARM Crypto AEGIS, and only the software one is compiled"
  "HAVE_INTRIN_H: includes x86 intrinsics, which only SIMD code and CPU detection use"
  "HAVE_EMMINTRIN_H: selects SSE2 implementations, and none is compiled"
  "HAVE_PMMINTRIN_H: selects SSE3 implementations, and none is compiled"
  "HAVE_TMMINTRIN_H: selects SSSE3 implementations, and none is compiled"
  "HAVE_SMMINTRIN_H: selects SSE4.1 implementations, and none is compiled"
  "HAVE_AVXINTRIN_H: selects AVX implementations, and none is compiled"
  "HAVE_AVX2INTRIN_H: selects AVX2 implementations, and none is compiled"
  "HAVE_AVX512FINTRIN_H: selects AVX-512 implementations, and none is compiled"
  "HAVE_WMMINTRIN_H: selects AES-NI implementations, and none is compiled"
  "HAVE_CPUID: detects x86 features that only select SIMD implementations"
  "HAVE__XGETBV: detects x86 features that only select SIMD implementations"
  "HAVE_RDRAND: detects RDRAND, which no compiled source uses"
  "HAVE_ANDROID_GETCPUFEATURES: needs Android's cpufeatures library, which libdemos does not link")

message(STATUS "libsodium configuration: ${DEMOS_SODIUM_DEFINITIONS}")
