#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "../../libsodium/src/libsodium/include/sodium/utils.h"

#include "../utils/utils.h"
#include "shamir.h"

/**
 * Splits secret with caller-supplied polynomial coefficients.
 * coefficients holds one row of THRESHOLD bytes per secret byte, so it must
 * be exactly SECRET_LEN * THRESHOLD bytes long. Byte 0 of row i is ignored
 * and replaced by secret[i]; bytes 1 to THRESHOLD - 1 are the random
 * coefficients of that byte's polynomial. coefficients is not modified.
 *
 * Returns 0 on success, -1 if THRESHOLD < 2, -2 if SHARES_LEN < THRESHOLD,
 * -3 if SHARES_LEN > 255 and -4 if COEFFICIENTS_LEN is not
 * SECRET_LEN * THRESHOLD.
 */
int
split_secret_with_randomness(const unsigned int SHARES_LEN,
                             const unsigned int THRESHOLD,
                             const unsigned int SECRET_LEN,
                             const uint8_t secret[SECRET_LEN],
                             const unsigned int COEFFICIENTS_LEN,
                             const uint8_t coefficients[COEFFICIENTS_LEN],
                             uint8_t shares[SHARES_LEN * (SECRET_LEN + 1)])
{
  size_t i, j;

  if (SHARES_LEN > FIELD - 1) return -3;
  if (SHARES_LEN < THRESHOLD) return -2;
  if (THRESHOLD < 2) return -1;
  if ((uint64_t)SECRET_LEN * THRESHOLD != COEFFICIENTS_LEN) return -4;

  // THRESHOLD <= SHARES_LEN <= 255, so one row always fits.
  uint8_t row[FIELD - 1];

  for (i = 0; i < SECRET_LEN; i++)
  {
    memcpy(row, &coefficients[i * THRESHOLD], THRESHOLD);
    row[0] = secret[i];

    for (j = 0; j < SHARES_LEN; j++)
    {
      shares[j * (SECRET_LEN + 1) + i] = evaluate(THRESHOLD, row, j + 1);
    }
  }

  for (j = 0; j < SHARES_LEN; j++)
  {
    shares[j * (SECRET_LEN + 1) + SECRET_LEN] = j + 1;
  }

  sodium_memzero(row, sizeof row);

  return 0;
}
