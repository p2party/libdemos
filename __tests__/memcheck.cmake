# Runs the constant-time test under memcheck and checks the run as a whole:
#
#   cmake -DVALGRIND=... -DPROGRAM=... -P memcheck.cmake
#
# The test counts memcheck's reports itself, but only up to the end of
# main. Exit handlers and destructors run after that, so the total is taken
# from the summary memcheck prints when the process has ended: it must be
# exactly the number of reports the test's controls made, which the test
# prints. Any report outside the controls, before or after main returns,
# fails the test.

execute_process(
  COMMAND ${VALGRIND} --tool=memcheck --error-limit=no --leak-check=no ${PROGRAM}
  OUTPUT_VARIABLE out
  ERROR_VARIABLE err
  RESULT_VARIABLE status)
message("${out}")
message("${err}")

if(NOT status EQUAL 0)
  message(FATAL_ERROR "the constant-time test failed (exit status ${status})")
endif()
if(NOT out MATCHES "reported only in the controls \\(([0-9]+) reports in the run, ([0-9]+) in the controls\\)")
  message(FATAL_ERROR "the constant-time test did not report its controls' count")
endif()
set(controls ${CMAKE_MATCH_2})
if(NOT err MATCHES "ERROR SUMMARY: ([0-9]+) errors")
  message(FATAL_ERROR "memcheck printed no error summary")
endif()
set(total ${CMAKE_MATCH_1})
if(NOT total EQUAL controls)
  message(FATAL_ERROR "memcheck reported ${total} errors in the whole run, "
                      "${controls} of them in the controls")
endif()
message("PASS: memcheck reported ${total} errors in the whole run, all in the controls")
