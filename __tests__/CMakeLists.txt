# Each suite is one executable that returns non-zero on any failed check.
# The build type and DEMOS_SANITIZE decide optimisation and instrumentation.
# The suites link the shipped static library; only the fault-injection suite
# links demos_static_test, which can make any library allocation fail.
set(DEMOS_TEST_SUITES commit shamir crypto merkle)

foreach(suite IN LISTS DEMOS_TEST_SUITES)
  add_executable(${suite}_test ./${suite}.test.c)
  target_link_libraries(${suite}_test demos_static)
  add_test(NAME ${suite} COMMAND ${suite}_test)
endforeach()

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
