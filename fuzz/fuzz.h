#ifndef demos_fuzz_H
#define demos_fuzz_H

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "../include/demos.h"

/* Shared by the libFuzzer harnesses. A harness calls FUZZ_ASSERT for every
 * property it checks; a violation aborts, which libFuzzer reports as a
 * crash with the input that caused it. */
#define FUZZ_ASSERT(condition)                                                 \
  do                                                                           \
  {                                                                            \
    if (!(condition)) abort();                                                 \
  } while (0)

/* The entry point libFuzzer calls with each input. */
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

#endif
