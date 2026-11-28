#include <stdint.h>
#include <string.h>

#include "../../libsodium/src/libsodium/include/sodium/randombytes.h"

#include "../utils/utils.h"
#include "shamir.h"

/**
 * Splits SECRET_LEN bytes into SHARES_LEN shares of SECRET_LEN + 1 bytes;
 * any THRESHOLD of them restore the secret. Each secret byte gets its own
 * polynomial with THRESHOLD - 1 random coefficients. The last byte of share
 * j is its x coordinate, j + 1.
 *
 * Every random coefficient is drawn in one call, into shares 1 to
 * THRESHOLD - 1, which hold (THRESHOLD - 1) * (SECRET_LEN + 1) bytes: byte i
 * of share k is coefficient k of secret byte i. Each secret byte copies its
 * coefficients into the local polynomial before any share byte i is
 * written, and nothing else reads them, so every coefficient is overwritten
 * by a share byte or an x coordinate before the function returns. shares
 * must not overlap secret.
 *
 * Returns 0; -1 if THRESHOLD < 2; -2 if SHARES_LEN < THRESHOLD; -3 if
 * SHARES_LEN > 255; -4 if SHARES_LEN * (SECRET_LEN + 1) exceeds UINT_MAX;
 * -5 if libsodium cannot be initialised. The polynomial is wiped.
 */
int
split_secret(const unsigned int SHARES_LEN, const unsigned int THRESHOLD,
             const unsigned int SECRET_LEN, const uint8_t *secret,
             uint8_t *shares)
{
  if (SHARES_LEN > FIELD - 1) return -3;
  if (SHARES_LEN < THRESHOLD) return -2;
  if (THRESHOLD < 2) return -1;
  if (!shamir_sizes_fit(SHARES_LEN, SECRET_LEN)) return -4;
  if (demos_init() != 0) return -5;

  const size_t SHARE_LEN = (size_t)SECRET_LEN + 1;

  // THRESHOLD <= SHARES_LEN <= 255, so one polynomial always fits.
  uint8_t coefficients[FIELD - 1];

  // The share indices x = j + 1 are public, and so are their multiples.
  uint8_t x[FIELD - 1][8];
  for (size_t j = 0; j < SHARES_LEN; j++)
    ring_multiples((unsigned int)(j + 1), x[j]);

  // THRESHOLD <= SHARES_LEN, so shares 1 to THRESHOLD - 1 exist.
  randombytes_buf(&shares[SHARE_LEN], (size_t)(THRESHOLD - 1) * SHARE_LEN);

  for (size_t i = 0; i < SECRET_LEN; i++)
  {
    coefficients[0] = secret[i];
    for (size_t k = 1; k < THRESHOLD; k++)
      coefficients[k] = shares[k * SHARE_LEN + i];

    for (size_t j = 0; j < SHARES_LEN; j++)
    {
      shares[j * SHARE_LEN + i] = evaluate(THRESHOLD, coefficients, x[j]);
    }
  }

  for (size_t j = 0; j < SHARES_LEN; j++)
  {
    shares[j * SHARE_LEN + SECRET_LEN] = (uint8_t)(j + 1);
  }

  demos_wipe(coefficients, sizeof coefficients);

  return 0;
}
