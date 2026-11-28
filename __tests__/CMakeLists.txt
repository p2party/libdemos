# Each suite is one executable that returns non-zero on any failed check.
# The build type and DEMOS_SANITIZE decide optimisation and instrumentation.
# The suites link the shipped static library; only the fault-injection suite
# links demos_static_test, which can make any library allocation fail.
set(DEMOS_TEST_SUITES commit shamir crypto merkle)

foreach(suite IN LISTS DEMOS_TEST_SUITES)
  add_executable(${suite}_test ./${suite}.test.c)
  target_link_libraries(${suite}_test demos_static)
  if(suite STREQUAL "merkle")
    add_test(NAME ${suite} COMMAND ${suite}_test ${CMAKE_CURRENT_SOURCE_DIR}/vectors/merkle.txt)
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

if(DEMOS_SANITIZE)
  # LeakSanitizer is off by default on macOS; enable it everywhere.
  set(DEMOS_SANITIZER_ENVIRONMENT
      "ASAN_OPTIONS=detect_leaks=1:halt_on_error=1"
      "UBSAN_OPTIONS=print_stacktrace=1:halt_on_error=1")
  foreach(suite IN LISTS DEMOS_TEST_SUITES)
    set_tests_properties(${suite} PROPERTIES ENVIRONMENT "${DEMOS_SANITIZER_ENVIRONMENT}")
  endforeach()
endif()
