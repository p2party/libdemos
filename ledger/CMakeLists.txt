# The ledger's move format, version 2: the stateless verifier (move.c), as a
# shared library that exports only its API and as a static library; the
# demos-ledger command-line tool; and, in test builds, the test signer, the
# tests, the known-answer vectors and the fuzz harness. The top-level
# project includes this directory with -DDEMOS_BUILD_LEDGER=ON. It needs
# OpenSSL 3.5 or later (ML-DSA and SLH-DSA through EVP) and compiles the
# vendored libsodium like the core libraries, whose tagged hash and
# ownership-proof statement move.c includes.

find_package(OpenSSL 3.5 REQUIRED COMPONENTS Crypto)
message(STATUS "Ledger verifier: OpenSSL ${OPENSSL_VERSION}")

set(DEMOS_LEDGER_SODIUM_SOURCES ${DEMOS_SODIUM_SOURCES})
list(TRANSFORM DEMOS_LEDGER_SODIUM_SOURCES PREPEND ${PROJECT_SOURCE_DIR}/)
if(DEMOS_HAVE_WUNSEQUENCED_VOLATILE)
  set_source_files_properties(${PROJECT_SOURCE_DIR}/libsodium/src/libsodium/sodium/utils.c
                              PROPERTIES COMPILE_OPTIONS -Wno-unsequenced-volatile)
endif()
set_source_files_properties(move.c PROPERTIES COMPILE_OPTIONS "${DEMOS_WARNING_FLAGS}")

# Every ledger library compiles move.c and libsodium as the core libraries
# do: hidden visibility, libsodium as configured, the stack protector, and
# fortify where the core has it (DEMOS_FORTIFY_OPTIONS is empty under the
# sanitizers).
function(demos_ledger_library target type)
  add_library(${target} ${type} move.c ${DEMOS_LEDGER_SODIUM_SOURCES})
  set_target_properties(${target} PROPERTIES C_STANDARD 11 C_STANDARD_REQUIRED ON
                        POSITION_INDEPENDENT_CODE ON C_VISIBILITY_PRESET hidden)
  target_include_directories(${target} PUBLIC ${PROJECT_SOURCE_DIR}/include)
  target_compile_definitions(${target} PRIVATE ${DEMOS_SODIUM_DEFINITIONS} SODIUM_STATIC
      $<$<BOOL:${SODIUM_MINIMAL}>:MINIMAL>
      $<$<BOOL:${SODIUM_MINIMAL}>:SODIUM_LIBRARY_MINIMAL>
      $<$<BOOL:${SODIUM_ENABLE_BLOCKING_RANDOM}>:USE_BLOCKING_RANDOM>)
  target_link_libraries(${target} PUBLIC OpenSSL::Crypto PRIVATE m ${DEMOS_SODIUM_LINK_LIBRARIES})
  if(DEMOS_HAVE_STACK_PROTECTOR)
    target_compile_options(${target} PRIVATE -fstack-protector-strong)
  endif()
  if(DEMOS_HAVE_NO_SEMANTIC_INTERPOSITION)
    target_compile_options(${target} PRIVATE -fno-semantic-interposition)
  endif()
endfunction()

demos_ledger_library(demos_ledger SHARED)
target_compile_definitions(demos_ledger PRIVATE DEMOS_LEDGER_BUILDING)
target_compile_options(demos_ledger PRIVATE ${DEMOS_FORTIFY_OPTIONS})
if(DEMOS_HAVE_RELRO_NOW)
  target_link_options(demos_ledger PRIVATE -Wl,-z,relro,-z,now)
endif()
if(DEMOS_HAVE_BSYMBOLIC)
  target_link_options(demos_ledger PRIVATE -Wl,-Bsymbolic)
endif()

# The static library is what the test signer, the tests and the fuzz
# harness link: its hidden helpers (move_internal.h) resolve there.
demos_ledger_library(demos_ledger_static STATIC)
target_compile_definitions(demos_ledger_static PUBLIC DEMOS_LEDGER_STATIC)
target_compile_options(demos_ledger_static PRIVATE ${DEMOS_FORTIFY_OPTIONS})
