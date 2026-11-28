#include <stdint.h>
#include <string.h>

#include "../utils/utils.h"
#include "shamir.h"

/**
 * Restores SECRET_LEN bytes from SHARES_LEN shares of SECRET_LEN + 1 bytes
 * (the last byte of a share is its x coordinate). With fewer shares than the
 * threshold of the split, the result is unrelated to the secret.
 *
 * Returns 0; -1 if SHARES_LEN < 2; -2 if SHARES_LEN > 255; -3 if
 * SHARES_LEN * (SECRET_LEN + 1) exceeds UINT_MAX; -4 if an x coordinate is
 * 0 or appears twice, which no split produces. secret is written only on
 * success, and the interpolation points are wiped.
 */
int
restore_secret(const unsigned int SHARES_LEN, const unsigned int SECRET_LEN,
               const uint8_t *shares, uint8_t *secret)
{
  if (SHARES_LEN < 2) return -1;
  if (SHARES_LEN > FIELD - 1) return -2;
  if (!shamir_sizes_fit(SHARES_LEN, SECRET_LEN)) return -3;

  const size_t SHARE_LEN = (size_t)SECRET_LEN + 1;

  // The x coordinates are public share indices.
  for (size_t j = 0; j < SHARES_LEN; j++)
  {
    const uint8_t x = shares[j * SHARE_LEN + SECRET_LEN];
    if (x == 0) return -4;

    for (size_t k = 0; k < j; k++)
      if (shares[k * SHARE_LEN + SECRET_LEN] == x) return -4;
  }

  uint8_t points[FIELD - 1][2];

  for (size_t i = 0; i < SECRET_LEN; i++)
  {
    for (size_t j = 0; j < SHARES_LEN; j++)
    {
      points[j][0] = shares[j * SHARE_LEN + SECRET_LEN];
      points[j][1] = shares[j * SHARE_LEN + i];
    }

    secret[i] = (uint8_t)interpolate(SHARES_LEN, points);
  }

  demos_wipe(points, sizeof points);

  return 0;
}
