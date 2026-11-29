# Each suite is one executable that returns non-zero on any failed check.
# The build type and DEMOS_SANITIZE decide optimisation and instrumentation.
# The suites link the shipped static library; only the fault-injection suite
# links demos_static_test, which can make any library allocation fail.
set(DEMOS_TEST_SUITES commit shamir ring crypto merkle edge)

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

# Several checks are Python scripts, so the tests need Python 3: without it
# they would silently not be registered. The host's interpreter is named by
# path: as a target, CMake would run it through the cross-compiling
# emulator.
find_package(Python3 COMPONENTS Interpreter REQUIRED)

# The Merkle and commitment vectors come from an independent Python model;
# this test fails if the committed file and the model disagree.
add_test(NAME merkle_vectors
         COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/vectors/merkle.py
                 --check ${CMAKE_CURRENT_SOURCE_DIR}/vectors/merkle.txt)
# Every HAVE_* macro that a compiled libsodium source consults is probed by
# cmake/SodiumConfigure.cmake or listed there with a reason, and every
# quoted include resolves or is listed below. GCC and Clang (including
# Apple's and Emscripten's) have both memory fences, so with them both
# probes must have defined their macro: a probe that always failed would
# otherwise pass as "probed".
set(DEMOS_SODIUM_REQUIRED)
if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
  set(DEMOS_SODIUM_REQUIRED HAVE_C11_MEMORY_FENCES HAVE_GCC_MEMORY_FENCES)
endif()
add_test(NAME sodium_configuration
         COMMAND ${Python3_EXECUTABLE} ${PROJECT_SOURCE_DIR}/scripts/check-sodium-configuration.py
                 --root ${PROJECT_SOURCE_DIR} --sources ${DEMOS_SODIUM_SOURCES}
                 --probed ${DEMOS_SODIUM_PROBED} --unset ${DEMOS_SODIUM_UNSET}
                 --unresolved "randombytes_internal.h: randombytes.c includes it only under RANDOMBYTES_DEFAULT_IMPLEMENTATION, which libdemos never defines"
                 --defined ${DEMOS_SODIUM_DEFINITIONS} --required ${DEMOS_SODIUM_REQUIRED})

# The Shamir field arithmetic (src/shamir/ring.c), compiled on its own with
# the library's options, holds no data, so it reads no table at a secret
# index. Sanitizers add data of their own, so the check runs in
# uninstrumented builds.
if(NOT DEMOS_SANITIZE AND (EMSCRIPTEN OR CMAKE_EXECUTABLE_FORMAT MATCHES "^(ELF|MACHO)$"))
  add_library(ring_object OBJECT ./ring_object.c)
  set_target_properties(ring_object PROPERTIES C_STANDARD 99 POSITION_INDEPENDENT_CODE ON
                                               C_VISIBILITY_PRESET hidden)
  target_compile_definitions(ring_object PRIVATE
                             $<TARGET_PROPERTY:demos_static,COMPILE_DEFINITIONS>)
  target_compile_options(ring_object PRIVATE $<TARGET_PROPERTY:demos_static,COMPILE_OPTIONS>)
  add_test(NAME ring_has_no_tables
           COMMAND ${Python3_EXECUTABLE} ${PROJECT_SOURCE_DIR}/scripts/check-no-data-tables.py
                   $<TARGET_OBJECTS:ring_object>)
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
# its DLL and Emscripten builds no shared library, so neither concern
# applies to Windows or WebAssembly.
if(TARGET demos AND NOT WIN32)
  add_executable(interposition_test ./interposition.test.c)
  target_link_libraries(interposition_test demos)
  set_target_properties(interposition_test PROPERTIES ENABLE_EXPORTS ON)
  add_test(NAME interposition COMMAND interposition_test)
  if(DEMOS_SANITIZE)
    set_tests_properties(interposition PROPERTIES ENVIRONMENT "${DEMOS_SANITIZER_ENVIRONMENT}")
  endif()
  # Sanitizer runtimes add symbols of their own, so the export list is
  # checked in uninstrumented builds.
  if(NOT DEMOS_SANITIZE)
    add_test(NAME exported_symbols
             COMMAND ${Python3_EXECUTABLE} ${PROJECT_SOURCE_DIR}/scripts/check-exported-symbols.py
                     $<TARGET_FILE:demos>)
  endif()
endif()

if(EMSCRIPTEN)
  # Under Emscripten the random bytes come from libsodium's JavaScript
  # source. random_source checks that it is the one in use and that it
  # works; no_random_source runs the same program with every secure source
  # removed (no-random-source.js) and passes only if the program stops with
  # libsodium's "No secure random number generator found" before any byte
  # is produced.
  add_executable(random_source_test ./random_source.test.c)
  target_link_libraries(random_source_test demos_static)
  add_test(NAME random_source COMMAND random_source_test)
  set_tests_properties(random_source PROPERTIES TIMEOUT 60)
  add_executable(no_random_source_test ./random_source.test.c)
  target_link_libraries(no_random_source_test demos_static)
  target_link_options(no_random_source_test PRIVATE
                      "--pre-js=${CMAKE_CURRENT_SOURCE_DIR}/no-random-source.js")
  add_test(NAME no_random_source COMMAND no_random_source_test)
  set_tests_properties(no_random_source PROPERTIES
                       PASS_REGULAR_EXPRESSION "No secure random number generator found"
                       FAIL_REGULAR_EXPRESSION "random bytes were produced"
                       TIMEOUT 60)

  # Node runs every suite: they read their vectors from the host file system
  # (NODERAWFS), Argon2id needs 64 MiB (memory growth), and the value main
  # returns is the process's exit status (EXIT_RUNTIME).
  foreach(test_target commit_test shamir_test ring_test crypto_test merkle_test
                      edge_test faults_test init_test random_source_test
                      no_random_source_test)
    target_link_options(${test_target} PRIVATE
                        -sNODERAWFS=1 -sALLOW_MEMORY_GROWTH=1 -sEXIT_RUNTIME=1)
  endforeach()
endif()

# Constant time under valgrind's memcheck: the test marks secrets undefined,
# and memcheck reports every branch and memory address computed from them.
# It needs valgrind and its header, and runs without the sanitizers, which
# valgrind cannot run with. memcheck.cmake runs it and fails unless the
# summary memcheck prints after the process has ended counts exactly the
# controls' reports, so a report from an exit handler fails it too. The
# configure output says whether it is registered; CI installs valgrind and
# counts it.
find_program(DEMOS_VALGRIND valgrind)
check_include_file(valgrind/memcheck.h DEMOS_HAVE_VALGRIND_MEMCHECK_H)
if(DEMOS_VALGRIND AND DEMOS_HAVE_VALGRIND_MEMCHECK_H AND NOT DEMOS_SANITIZE AND NOT EMSCRIPTEN)
  add_executable(constant_time_test ./constant_time.test.c)
  target_link_libraries(constant_time_test demos_static)
  add_test(NAME constant_time
           COMMAND ${CMAKE_COMMAND} -DVALGRIND=${DEMOS_VALGRIND}
                   -DPROGRAM=$<TARGET_FILE:constant_time_test>
                   -P ${CMAKE_CURRENT_SOURCE_DIR}/memcheck.cmake)
  message(STATUS "constant_time test: registered, memcheck from ${DEMOS_VALGRIND}")
else()
  message(STATUS "constant_time test: not registered (it needs valgrind and "
                 "valgrind/memcheck.h, and a build without the sanitizers)")
endif()

# _FORTIFY_SOURCE is in effect in optimised builds at the probed level: a
# copy one byte past a buffer must stop in the C library's check. The
# sanitizers report the overflow themselves, so the test runs without them.
if(DEMOS_FORTIFY_LEVEL GREATER 0 AND NOT DEMOS_SANITIZE
   AND CMAKE_BUILD_TYPE MATCHES "^(Release|RelWithDebInfo|MinSizeRel)$")
  add_executable(fortify_test ./fortify.test.c)
  target_compile_definitions(fortify_test PRIVATE DEMOS_FORTIFY_LEVEL=${DEMOS_FORTIFY_LEVEL})
  add_test(NAME fortify COMMAND fortify_test)
endif()

# Every test program builds with the warnings of the project's own sources
# (DEMOS_WARNING_FLAGS in the top-level CMakeLists.txt) and, when
# optimised, with the library's _FORTIFY_SOURCE level.
get_property(DEMOS_TEST_TARGETS DIRECTORY PROPERTY BUILDSYSTEM_TARGETS)
foreach(test_target IN LISTS DEMOS_TEST_TARGETS)
  target_compile_options(${test_target} PRIVATE ${DEMOS_WARNING_FLAGS} ${DEMOS_FORTIFY_OPTIONS})
endforeach()
