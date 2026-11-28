#include <stdint.h>
#include <string.h>

#include "../utils/utils.h"
#include "shamir.h"

/**
 * Restores SECRET_LEN bytes from SHARES_LEN shares of SECRET_LEN + 1 bytes
 * (the last byte of a share is its x coordinate). With fewer shares than the
 * threshold of the split, the result is unrelated to the secret.
 *
 * The Lagrange weights depend only on the public x coordinates, so they are
 * computed once, with one inversion per share, and kept as their multiples
 * (8 bytes per share); every secret byte then costs one multiplication per
 * share. The secret bytes go straight from the shares to secret and no copy
 * of them is kept, so there is nothing secret to wipe here.
 *
 * Returns 0; -1 if SHARES_LEN < 2; -2 if SHARES_LEN > 255; -3 if
 * SHARES_LEN * (SECRET_LEN + 1) exceeds UINT_MAX; -4 if an x coordinate is
 * 0 or appears twice, which no split produces. secret is written only on
 * success.
 */
int
restore_secret(const unsigned int SHARES_LEN, const unsigned int SECRET_LEN,
               const uint8_t *shares, uint8_t *secret)
{
  if (SHARES_LEN < 2) return -1;
  if (SHARES_LEN > FIELD - 1) return -2;
  if (!shamir_sizes_fit(SHARES_LEN, SECRET_LEN)) return -3;

  const size_t SHARE_LEN = (size_t)SECRET_LEN + 1;

  // The x coordinates are public share indices, and so are the weights.
  uint8_t x[FIELD - 1], weights[FIELD - 1][8];

  for (size_t j = 0; j < SHARES_LEN; j++)
  {
    x[j] = shares[j * SHARE_LEN + SECRET_LEN];
    if (x[j] == 0) return -4;

    for (size_t k = 0; k < j; k++)
      if (x[k] == x[j]) return -4;
  }

  lagrange_weights(SHARES_LEN, x, weights);

  // Byte i of every share is read before secret[i] is written.
  for (size_t i = 0; i < SECRET_LEN; i++)
    secret[i]
        = (uint8_t)interpolate(SHARES_LEN, &shares[i], SHARE_LEN, weights);

  return 0;
}
