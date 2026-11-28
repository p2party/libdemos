#include <stdint.h>
#include <string.h>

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
 * -3 if SHARES_LEN > 255, -4 if COEFFICIENTS_LEN is not
 * SECRET_LEN * THRESHOLD and -5 if SHARES_LEN * (SECRET_LEN + 1) exceeds
 * UINT_MAX. The copy of each polynomial is wiped.
 */
int
split_secret_with_randomness(const unsigned int SHARES_LEN,
                             const unsigned int THRESHOLD,
                             const unsigned int SECRET_LEN,
                             const uint8_t *secret,
                             const unsigned int COEFFICIENTS_LEN,
                             const uint8_t *coefficients, uint8_t *shares)
{
  if (SHARES_LEN > FIELD - 1) return -3;
  if (SHARES_LEN < THRESHOLD) return -2;
  if (THRESHOLD < 2) return -1;
  if ((uint64_t)SECRET_LEN * THRESHOLD != COEFFICIENTS_LEN) return -4;
  if (!shamir_sizes_fit(SHARES_LEN, SECRET_LEN)) return -5;

  const size_t SHARE_LEN = (size_t)SECRET_LEN + 1;

  // THRESHOLD <= SHARES_LEN <= 255, so one row always fits.
  uint8_t row[FIELD - 1];

  // The share indices x = j + 1 are public, and so are their multiples.
  uint8_t x[FIELD - 1][8];
  for (size_t j = 0; j < SHARES_LEN; j++)
    ring_multiples((unsigned int)(j + 1), x[j]);

  for (size_t i = 0; i < SECRET_LEN; i++)
  {
    memcpy(row, &coefficients[i * THRESHOLD], THRESHOLD);
    row[0] = secret[i];

    for (size_t j = 0; j < SHARES_LEN; j++)
    {
      shares[j * SHARE_LEN + i] = evaluate(THRESHOLD, row, x[j]);
    }
  }

  for (size_t j = 0; j < SHARES_LEN; j++)
  {
    shares[j * SHARE_LEN + SECRET_LEN] = (uint8_t)(j + 1);
  }

  demos_wipe(row, sizeof row);

  return 0;
}
