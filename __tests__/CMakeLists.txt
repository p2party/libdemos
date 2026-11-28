# Each suite is one executable that returns non-zero on any failed check.
# The build type and DEMOS_SANITIZE decide optimisation and instrumentation.
# The suites link the shipped static library; only the fault-injection suite
# links demos_static_test, which can make any library allocation fail.
set(DEMOS_TEST_SUITES commit shamir crypto merkle edge)

foreach(suite IN LISTS DEMOS_TEST_SUITES)
  add_executable(${suite}_test ./${suite}.test.c)
  target_link_libraries(${suite}_test demos_static)
  if(suite STREQUAL "merkle")
    add_test(NAME ${suite} COMMAND ${suite}_test ${CMAKE_CURRENT_SOURCE_DIR}/vectors/merkle.txt)
    target_compile_definitions(${suite}_test PRIVATE
                               DEMOS_VECTORS="${CMAKE_CURRENT_SOURCE_DIR}/vectors/merkle.txt")
  else()
    add_test(NAME ${suite} COMMAND ${suite}_test)
  endif()
endforeach()

# The Merkle and commitment vectors come from an independent Python model;
# this test fails if the committed file and the model disagree.
find_package(Python3 COMPONENTS Interpreter)
if(Python3_Interpreter_FOUND)
  add_test(NAME merkle_vectors
           COMMAND Python3::Interpreter ${CMAKE_CURRENT_SOURCE_DIR}/vectors/merkle.py
                   --check ${CMAKE_CURRENT_SOURCE_DIR}/vectors/merkle.txt)
endif()

add_executable(faults_test ./faults.test.c)
target_link_libraries(faults_test demos_static_test)
add_test(NAME faults COMMAND faults_test)
list(APPEND DEMOS_TEST_SUITES faults)

# Each entry point that needs libsodium initialised is called first in a
# fresh process, which then checks that libsodium was initialised.
add_executable(init_test ./init.test.c)
target_link_libraries(init_test demos_static)
foreach(entry random_bytes random_number_in_range keypair argon2
              generate_identities split_secret encrypt_chachapoly_symmetric
              encrypt_chachapoly_asymmetric decrypt_chachapoly_asymmetric)
  add_test(NAME init_${entry} COMMAND init_test ${entry})
  list(APPEND DEMOS_TEST_SUITES init_${entry})
endforeach()

if(DEMOS_SANITIZE)
  # LeakSanitizer is off by default on macOS; enable it everywhere.
  set(DEMOS_SANITIZER_ENVIRONMENT
      "ASAN_OPTIONS=detect_leaks=1:halt_on_error=1"
      "UBSAN_OPTIONS=print_stacktrace=1:halt_on_error=1")
  foreach(suite IN LISTS DEMOS_TEST_SUITES)
    set_tests_properties(${suite} PROPERTIES ENVIRONMENT "${DEMOS_SANITIZER_ENVIRONMENT}")
  endforeach()
endif()

# The shared library exports exactly its API, and an application's own
# verify or crypto_sign_ed25519_verify_detached cannot take the place of
# libdemos's (see scripts/check-interposition.py). PE binds every import to
# its DLL, so neither concern applies to Windows.
if(NOT WIN32)
  add_executable(interposition_test ./interposition.test.c)
  target_link_libraries(interposition_test demos)
  set_target_properties(interposition_test PROPERTIES ENABLE_EXPORTS ON)
  add_test(NAME interposition COMMAND interposition_test)
  if(DEMOS_SANITIZE)
    set_tests_properties(interposition PROPERTIES ENVIRONMENT "${DEMOS_SANITIZER_ENVIRONMENT}")
  endif()
  # Sanitizer runtimes add symbols of their own, so the export list is
  # checked in uninstrumented builds.
  if(Python3_Interpreter_FOUND AND NOT DEMOS_SANITIZE)
    add_test(NAME exported_symbols
             COMMAND Python3::Interpreter ${PROJECT_SOURCE_DIR}/scripts/check-exported-symbols.py
                     $<TARGET_FILE:demos>)
  endif()
endif()
