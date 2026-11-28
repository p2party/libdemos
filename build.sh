#!/usr/bin/env bash
set -euo pipefail

# Builds the libraries and every test suite, then runs them through CTest.
# Pass -DDEMOS_SANITIZE=ON to build and test under AddressSanitizer and
# UndefinedBehaviorSanitizer, or -DDEMOS_FUZZ=ON (Clang) to add the fuzz
# harnesses and their smoke runs.
cd "$(dirname "$0")"
cmake -S . -B build "$@"
cmake --build build --parallel
ctest --test-dir build --output-on-failure
