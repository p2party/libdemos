# libFuzzer harnesses over the library compiled with coverage, AddressSanitizer
# and UndefinedBehaviorSanitizer (demos_fuzz). Each smoke test runs one
# harness DEMOS_FUZZ_RUNS times from its committed seed corpus; new inputs go
# to the build tree, never to the corpus.
set(DEMOS_FUZZ_RUNS 20000 CACHE STRING "Runs per harness in the fuzz smoke tests")
set(DEMOS_FUZZ_FLAGS -fsanitize=fuzzer,address,undefined -fno-sanitize-recover=all
                     -fno-omit-frame-pointer -g)

foreach(harness proof merkle shamir decrypt)
  add_executable(${harness}_fuzz ${harness}_fuzz.c)
  target_link_libraries(${harness}_fuzz demos_fuzz)
  target_compile_options(${harness}_fuzz PRIVATE ${DEMOS_FUZZ_FLAGS})
  target_link_options(${harness}_fuzz PRIVATE ${DEMOS_FUZZ_FLAGS})
  file(MAKE_DIRECTORY ${CMAKE_CURRENT_BINARY_DIR}/corpus/${harness})
  add_test(NAME fuzz_${harness}
           COMMAND ${harness}_fuzz -runs=${DEMOS_FUZZ_RUNS} -seed=1
                   ${CMAKE_CURRENT_BINARY_DIR}/corpus/${harness}
                   ${CMAKE_CURRENT_SOURCE_DIR}/corpus/${harness})
endforeach()

# Regenerates the seed corpora: fuzz_seeds <directory>.
add_executable(fuzz_seeds seeds.c)
target_link_libraries(fuzz_seeds demos_static)

# The harnesses build with the warnings of the project's own sources. They
# are not fortified, like demos_fuzz: AddressSanitizer checks every access,
# and a fortified call could hide an access from it (see the top-level
# CMakeLists.txt).
foreach(fuzz_target proof_fuzz merkle_fuzz shamir_fuzz decrypt_fuzz fuzz_seeds)
  target_compile_options(${fuzz_target} PRIVATE ${DEMOS_WARNING_FLAGS} ${DEMOS_NO_FORTIFY_OPTIONS})
endforeach()
