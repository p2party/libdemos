#include <stdint.h>

#include "utils.h"

/* Writes a uniformly random integer in [MIN, MAX) to number. The range may
 * span every int (up to 2^32 - 1 values); libsodium's randombytes_uniform
 * rejects the biased tail, and no floating point is involved.
 *
 * Returns 0, -1 if MIN >= MAX and -2 if libsodium cannot be initialised.
 * number is written only on success. */
int
random_number_in_range(const int MIN, const int MAX, int *number)
{
  if (MIN >= MAX) return -1;
  if (demos_init() != 0) return -2;

  const uint32_t RANGE = (uint32_t)((int64_t)MAX - (int64_t)MIN);
  const uint32_t offset = randombytes_uniform(RANGE);

  *number = (int)((int64_t)MIN + offset);

  return 0;
}
