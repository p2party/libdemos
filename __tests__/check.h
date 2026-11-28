#ifndef demos_check_H
#define demos_check_H

#include <stdint.h>
#include <stdio.h>
#include <string.h>

/* Minimal check helpers shared by the native suites. A suite counts failed
 * checks and returns non-zero from main when any check failed. */

static unsigned int check_failures = 0;

#define CHECK(condition, ...)                                                  \
  do                                                                           \
  {                                                                            \
    if (condition)                                                             \
    {                                                                          \
      printf("PASS: ");                                                        \
    }                                                                          \
    else                                                                       \
    {                                                                          \
      printf("FAIL: ");                                                        \
      check_failures++;                                                        \
    }                                                                          \
    printf(__VA_ARGS__);                                                       \
    printf("\n");                                                              \
    fflush(stdout);                                                            \
  } while (0)

/* Quiet variant for checks inside large loops: only failures are printed. */
#define CHECK_QUIET(condition, ...)                                            \
  do                                                                           \
  {                                                                            \
    if (!(condition))                                                          \
    {                                                                          \
      printf("FAIL: ");                                                        \
      printf(__VA_ARGS__);                                                     \
      printf("\n");                                                            \
      fflush(stdout);                                                          \
      check_failures++;                                                        \
    }                                                                          \
  } while (0)

static int
check_summary(const char *suite)
{
  if (check_failures != 0)
  {
    printf("ERROR: %u %s check(s) failed\n", check_failures, suite);
    return 1;
  }

  printf("SUCCESS: every %s check passed\n", suite);
  return 0;
}

static int
hex_decode(const char *hex, uint8_t *out, size_t out_len)
{
  for (size_t i = 0; i < out_len; i++)
  {
    unsigned int byte;
    if (sscanf(&hex[2 * i], "%2x", &byte) != 1) return -1;
    out[i] = (uint8_t)byte;
  }

  return hex[2 * out_len] == '\0' || hex[2 * out_len] == ' '
                 || hex[2 * out_len] == '\n' || hex[2 * out_len] == '\r'
             ? 0
             : -1;
}

#endif
