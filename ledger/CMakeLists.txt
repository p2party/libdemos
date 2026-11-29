# The ledger's move format, version 2: the stateless verifier (move.c), as a
# shared library that exports only its API and as a static library; the
# demos-ledger command-line tool; and, in test builds, the test signer, the
# tests, the known-answer vectors and the fuzz harness. The top-level
# project includes this directory with -DDEMOS_BUILD_LEDGER=ON. It needs
# OpenSSL 3.5 or later (ML-DSA and SLH-DSA through EVP). Of the vendored
# libsodium it compiles only the SHA-512 that move.c and the core's tagged
# hash and ownership-proof statement, which move.c includes, call; its one
# outside need, sodium_memzero, is sha512_wipe.c.

find_package(OpenSSL 3.5 REQUIRED COMPONENTS Crypto)
message(STATUS "Ledger verifier: OpenSSL ${OPENSSL_VERSION}")

# The rules digest of this tree: ledger_move recomputes it from the header
# and requires this value, and ledger_cli_rules requires demos-ledger
# --rules to print it. A change to any constant, table or vector changes
# it; change it here, and in ledger/README.md, deliberately.
set(DEMOS_LEDGER_RULES_DIGEST
    "8da203c0ec75da7f6279683f2449abe69affd8b4634855ec217d0a12989fef66fe8e38fac7930fd1942a49c3e95479ba41661da2962fb9a49b6802e80a322b1d")

# The rules digest covers the vectors file (demos_ledger_rules_digest), so
# its SHA-512 is compiled in, and a changed file reconfigures.
set(DEMOS_LEDGER_VECTORS ${CMAKE_CURRENT_SOURCE_DIR}/vectors/v2.json)
set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS ${DEMOS_LEDGER_VECTORS})
file(SHA512 ${DEMOS_LEDGER_VECTORS} DEMOS_LEDGER_VECTORS_SHA512)
string(REGEX REPLACE "([0-9a-f][0-9a-f])" "0x\\1, " DEMOS_LEDGER_VECTORS_BYTES
       ${DEMOS_LEDGER_VECTORS_SHA512})
file(CONFIGURE OUTPUT ${CMAKE_CURRENT_BINARY_DIR}/ledger_vectors_sha512.h
     CONTENT "/* SHA-512 of ledger/vectors/v2.json, written by CMake. */\n#define DEMOS_LEDGER_VECTORS_SHA512 @DEMOS_LEDGER_VECTORS_BYTES@\n"
     @ONLY)

set(DEMOS_LEDGER_SODIUM_SOURCES
    ${PROJECT_SOURCE_DIR}/libsodium/src/libsodium/crypto_hash/sha512/cp/hash_sha512_cp.c)
set(DEMOS_LEDGER_SOURCES move.c kind_reclaim.c kind_validator.c kind_evidence.c sha512_wipe.c)
set_source_files_properties(${DEMOS_LEDGER_SOURCES} PROPERTIES COMPILE_OPTIONS "${DEMOS_WARNING_FLAGS}")

# Every ledger library compiles its sources and libsodium's SHA-512 as the
# core libraries do: hidden visibility, libsodium as configured, the stack
# protector, and fortify where the core has it (DEMOS_FORTIFY_OPTIONS is
# empty under the sanitizers).
function(demos_ledger_library target type)
  add_library(${target} ${type} ${DEMOS_LEDGER_SOURCES} ${DEMOS_LEDGER_SODIUM_SOURCES})
  set_target_properties(${target} PROPERTIES C_STANDARD 11 C_STANDARD_REQUIRED ON
                        POSITION_INDEPENDENT_CODE ON C_VISIBILITY_PRESET hidden)
  target_include_directories(${target} PUBLIC ${PROJECT_SOURCE_DIR}/include
                             PRIVATE ${CMAKE_CURRENT_BINARY_DIR})
  target_compile_definitions(${target} PRIVATE ${DEMOS_SODIUM_DEFINITIONS} SODIUM_STATIC
      $<$<BOOL:${SODIUM_MINIMAL}>:MINIMAL>
      $<$<BOOL:${SODIUM_MINIMAL}>:SODIUM_LIBRARY_MINIMAL>
      $<$<BOOL:${SODIUM_ENABLE_BLOCKING_RANDOM}>:USE_BLOCKING_RANDOM>)
  target_link_libraries(${target} PUBLIC OpenSSL::Crypto)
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

# demos-ledger --rules prints the rules digest.
add_executable(demos-ledger cli.c)
target_link_libraries(demos-ledger PRIVATE demos_ledger)
set_target_properties(demos-ledger PROPERTIES C_STANDARD 11 C_STANDARD_REQUIRED ON)
target_compile_options(demos-ledger PRIVATE ${DEMOS_WARNING_FLAGS} ${DEMOS_FORTIFY_OPTIONS})

# POSIX descriptor-relative key access; the library itself remains portable.
if(UNIX)
  add_executable(demos-ledger-worker worker.c worker_keys.c key_ops.c)
  target_link_libraries(demos-ledger-worker PRIVATE demos_ledger_static)
  set_target_properties(demos-ledger-worker PROPERTIES C_STANDARD 11 C_STANDARD_REQUIRED ON)
  target_compile_options(demos-ledger-worker PRIVATE ${DEMOS_WARNING_FLAGS} ${DEMOS_FORTIFY_OPTIONS})
endif()

if(BUILD_TESTING)
  find_package(Threads REQUIRED)
  find_package(Python3 COMPONENTS Interpreter REQUIRED)
  if(DEMOS_SANITIZE)
    set(DEMOS_SANITIZER_ENVIRONMENT
        "ASAN_OPTIONS=detect_leaks=1:halt_on_error=1"
        "UBSAN_OPTIONS=print_stacktrace=1:halt_on_error=1")
  endif()

  # The test signer: tests, the vector generator and the fuzz harness only.
  add_library(demos_ledger_signer STATIC signer.c key_ops.c test/fixtures.c)
  target_link_libraries(demos_ledger_signer PUBLIC demos_ledger_static OpenSSL::Crypto)
  # Reading a file, apart from the fixtures: the vectors test links the
  # verifier and this alone, no signer.
  add_library(demos_ledger_test_files STATIC test/files.c)

  add_executable(ledger_vectors_generate vectors/generate.c)
  target_link_libraries(ledger_vectors_generate PRIVATE demos_ledger_signer demos_ledger_test_files)
  add_executable(ledger_vectors_test test/vectors_test.c)
  target_link_libraries(ledger_vectors_test PRIVATE demos_ledger_static demos_ledger_test_files)
  add_executable(ledger_move_test test/move_test.c)
  target_link_libraries(ledger_move_test PRIVATE demos_ledger_signer demos_ledger_test_files)
  target_compile_definitions(ledger_move_test PRIVATE
                             DEMOS_LEDGER_VECTORS_FILE="${DEMOS_LEDGER_VECTORS}"
                             DEMOS_LEDGER_RULES_DIGEST_KAT="${DEMOS_LEDGER_RULES_DIGEST}")
  add_executable(ledger_sweep_test test/sweep_test.c)
  target_link_libraries(ledger_sweep_test PRIVATE demos_ledger_signer demos_ledger_test_files)
  add_executable(ledger_threads_test test/threads_test.c)
  target_link_libraries(ledger_threads_test PRIVATE demos_ledger_signer demos_ledger_test_files
                        Threads::Threads)

  set(DEMOS_LEDGER_TEST_TARGETS demos_ledger_signer demos_ledger_test_files ledger_vectors_generate
      ledger_vectors_test ledger_move_test ledger_sweep_test ledger_threads_test)
  foreach(test_target IN LISTS DEMOS_LEDGER_TEST_TARGETS)
    set_target_properties(${test_target} PROPERTIES C_STANDARD 11 C_STANDARD_REQUIRED ON)
    target_compile_options(${test_target} PRIVATE ${DEMOS_WARNING_FLAGS} ${DEMOS_FORTIFY_OPTIONS})
  endforeach()

  # The committed vectors are exactly what the signer and the verifier make
  # now; every vector gives its expected result; an independent Python model
  # agrees with the vectors' bytes, identifiers and commitments.
  add_test(NAME ledger_vectors_reproduce
           COMMAND ledger_vectors_generate --check ${DEMOS_LEDGER_VECTORS})
  add_test(NAME ledger_vectors COMMAND ledger_vectors_test ${DEMOS_LEDGER_VECTORS})
  # With no signature algorithm available, every move that reaches the
  # signatures is a local fault, never a rejection or an acceptance.
  add_test(NAME ledger_vectors_provider_fault
           COMMAND ledger_vectors_test ${DEMOS_LEDGER_VECTORS} --provider-fault)
  add_test(NAME ledger_vectors_model
           COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/vectors/model.py
                   ${DEMOS_LEDGER_VECTORS} ${PROJECT_SOURCE_DIR}/include/demos_ledger.h)
  add_test(NAME ledger_move COMMAND ledger_move_test)
  add_test(NAME ledger_bit_flips COMMAND ledger_sweep_test bit-flips ${DEMOS_LEDGER_VECTORS})
  add_test(NAME ledger_truncation COMMAND ledger_sweep_test truncation ${DEMOS_LEDGER_VECTORS})
  add_test(NAME ledger_threads COMMAND ledger_threads_test ${DEMOS_LEDGER_VECTORS})
  add_test(NAME ledger_cli_rules COMMAND demos-ledger --rules)
  set_tests_properties(ledger_cli_rules PROPERTIES
                       PASS_REGULAR_EXPRESSION "^${DEMOS_LEDGER_RULES_DIGEST}\n$")
  set(DEMOS_LEDGER_TESTS ledger_vectors_reproduce ledger_vectors ledger_vectors_provider_fault
      ledger_vectors_model ledger_move ledger_bit_flips ledger_truncation ledger_threads
      ledger_cli_rules)

  if(UNIX)
    add_test(NAME ledger_worker COMMAND ${Python3_EXECUTABLE}
             ${CMAKE_CURRENT_SOURCE_DIR}/test/worker_test.py $<TARGET_FILE:demos-ledger-worker>
             ${DEMOS_LEDGER_VECTORS} ${DEMOS_LEDGER_RULES_DIGEST})
    list(APPEND DEMOS_LEDGER_TESTS ledger_worker)
  endif()

  # The shared library exports exactly the three API functions and imports
  # no OpenSSL signing or key-generation function. Sanitizer runtimes add
  # symbols of their own, so the check runs in uninstrumented builds.
  if(NOT DEMOS_SANITIZE AND NOT WIN32)
    add_test(NAME ledger_exported_symbols
             COMMAND ${Python3_EXECUTABLE} ${PROJECT_SOURCE_DIR}/scripts/check-exported-symbols.py
                     $<TARGET_FILE:demos_ledger>
                     --list ${PROJECT_SOURCE_DIR}/scripts/ledger-exported-symbols.txt
                     --header ${PROJECT_SOURCE_DIR}/include/demos_ledger.h --macro DEMOS_LEDGER_PUBLIC
                     --forbid-imports "^(EVP_PKEY_sign|EVP_DigestSign|EVP_PKEY_keygen|EVP_PKEY_generate|EVP_PKEY_Q_keygen|EVP_PKEY_fromdata|EVP_PKEY_new_raw_private_key|EVP_SignFinal)")
    list(APPEND DEMOS_LEDGER_TESTS ledger_exported_symbols)
  endif()

  set_tests_properties(${DEMOS_LEDGER_TESTS} PROPERTIES LABELS ledger)
  if(DEMOS_SANITIZE)
    set_tests_properties(${DEMOS_LEDGER_TESTS} PROPERTIES ENVIRONMENT "${DEMOS_SANITIZER_ENVIRONMENT}")
  endif()
  set_property(TEST ledger_vectors_provider_fault APPEND PROPERTY ENVIRONMENT
               "OPENSSL_CONF=${CMAKE_CURRENT_SOURCE_DIR}/test/null-provider.cnf")
endif()

if(DEMOS_FUZZ)
  if(NOT BUILD_TESTING)
    message(FATAL_ERROR "The ledger fuzz harness takes its seeds from the vectors test: leave BUILD_TESTING on")
  endif()
  # The verifier and the signer compiled with coverage and the sanitizers,
  # without fortify (see the top-level CMakeLists.txt).
  demos_ledger_library(demos_ledger_fuzz STATIC)
  target_compile_definitions(demos_ledger_fuzz PUBLIC DEMOS_LEDGER_STATIC)
  target_compile_options(demos_ledger_fuzz PRIVATE -fsanitize=fuzzer-no-link,address,undefined
                         -fno-sanitize-recover=all -fno-omit-frame-pointer -g ${DEMOS_NO_FORTIFY_OPTIONS})
  add_library(demos_ledger_fuzz_signer STATIC signer.c key_ops.c test/fixtures.c)
  target_link_libraries(demos_ledger_fuzz_signer PUBLIC demos_ledger_fuzz OpenSSL::Crypto)
  add_executable(move_fuzz fuzz/move_fuzz.c)
  target_link_libraries(move_fuzz PRIVATE demos_ledger_fuzz_signer)
  foreach(fuzz_target demos_ledger_fuzz_signer move_fuzz)
    set_target_properties(${fuzz_target} PROPERTIES C_STANDARD 11 C_STANDARD_REQUIRED ON)
    target_compile_options(${fuzz_target} PRIVATE ${DEMOS_WARNING_FLAGS} ${DEMOS_NO_FORTIFY_OPTIONS}
                           -fsanitize=fuzzer-no-link,address,undefined -fno-sanitize-recover=all
                           -fno-omit-frame-pointer -g)
  endforeach()
  target_link_options(move_fuzz PRIVATE -fsanitize=fuzzer,address,undefined)

  # The seeds are the vectors, one input each, written to the build tree
  # before the smoke test runs DEMOS_FUZZ_RUNS inputs; as with the core
  # harnesses, new inputs go to a corpus directory of their own.
  set(DEMOS_LEDGER_SEEDS ${CMAKE_CURRENT_BINARY_DIR}/seeds/move)
  set(DEMOS_LEDGER_CORPUS ${CMAKE_CURRENT_BINARY_DIR}/corpus/move)
  file(MAKE_DIRECTORY ${DEMOS_LEDGER_CORPUS})
  add_test(NAME fuzz_move_seeds
           COMMAND ledger_vectors_test ${DEMOS_LEDGER_VECTORS} --corpus ${DEMOS_LEDGER_SEEDS})
  set_tests_properties(fuzz_move_seeds PROPERTIES FIXTURES_SETUP ledger_corpus)
  add_test(NAME fuzz_move COMMAND move_fuzz -runs=${DEMOS_FUZZ_RUNS} -seed=1
                                  ${DEMOS_LEDGER_CORPUS} ${DEMOS_LEDGER_SEEDS})
  set_tests_properties(fuzz_move PROPERTIES FIXTURES_REQUIRED ledger_corpus)
endif()
