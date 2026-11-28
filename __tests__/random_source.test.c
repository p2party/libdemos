#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "../include/demos.h"
#include "../libsodium/src/libsodium/include/sodium/randombytes.h"
#include "check.h"

/* Emscripten only. The library takes every random byte from libsodium's
 * generator, which under Emscripten is libsodium's JavaScript source. Built
 * with no-random-source.js, which removes every secure source, the first
 * call must stop the program before "random bytes were produced" is
 * printed. */
int
main(void)
{
  uint8_t first[32], second[32];
  int number = -1;

  const int drawn = random_bytes(sizeof first, first);
  printf("random bytes were produced (%d)\n", drawn);
  fflush(stdout);

  const int again = random_bytes(sizeof second, second);
  const int ranged = random_number_in_range(0, 1000, &number);
  const char *source = randombytes_implementation_name();

  CHECK(strcmp(source, "js") == 0,
        "random bytes come from libsodium's JavaScript source (\"%s\")",
        source);
  CHECK(drawn == 0 && again == 0 && memcmp(first, second, sizeof first) != 0,
        "two 32-byte draws succeed and differ");
  CHECK(ranged == 0 && number >= 0 && number < 1000,
        "random_number_in_range draws through randombytes_uniform (%d)",
        number);

  return check_summary("random source");
}
