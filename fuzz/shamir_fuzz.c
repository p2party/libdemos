#include "expand.h"

/* Shamir secret sharing.
 * Mode 0 restores arbitrary share sets (2 to 20 shares of 0 to 40 bytes);
 * nothing may crash.
 * Mode 1 splits an input-derived secret with input-derived coefficients
 * (thresholds 2 to 11, secrets of 1 to 40 bytes, so secrets shorter than,
 * as long as and longer than the threshold all occur, and with every
 * coefficient zero for some inputs) and requires both the first and the
 * last THRESHOLD shares to restore it. */

static void
raw(const uint8_t *data, size_t size)
{
  if (size < 2) return;

  const unsigned int shares = 2 + data[0] % 19, secret_len = data[1] % 41;
  const size_t needed = (size_t)shares * (secret_len + 1);
  if (size - 2 < needed) return;

  uint8_t *copy = malloc(needed), *out = malloc(secret_len ? secret_len : 1);
  FUZZ_ASSERT(copy != NULL && out != NULL);
  memcpy(copy, data + 2, needed);
  (void)restore_secret(shares, secret_len, copy, out);
  free(copy);
  free(out);
}

static void
round_trip(const uint8_t *data, size_t size)
{
  uint8_t header[4];
  fuzz_expand(data, size, 4, header, sizeof header);

  const unsigned int threshold = 2 + header[0] % 10;
  const unsigned int shares_len = threshold + header[1] % 5;
  const unsigned int secret_len = 1 + header[2] % 40;
  const unsigned int coefficients_len = secret_len * threshold;

  uint8_t secret[40], restored[40], coefficients[40 * 11];
  uint8_t shares[15 * 41];
  fuzz_expand(data, size, 5, secret, secret_len);
  if (header[3] % 8 == 0) memset(coefficients, 0, coefficients_len);
  else
    fuzz_expand(data, size, 6, coefficients, coefficients_len);

  FUZZ_ASSERT(split_secret_with_randomness(shares_len, threshold, secret_len,
                                           secret, coefficients_len,
                                           coefficients, shares)
              == 0);
  FUZZ_ASSERT(restore_secret(threshold, secret_len, shares, restored) == 0
              && memcmp(restored, secret, secret_len) == 0);
  FUZZ_ASSERT(
      restore_secret(threshold, secret_len,
                     shares + (shares_len - threshold) * (secret_len + 1),
                     restored)
          == 0
      && memcmp(restored, secret, secret_len) == 0);
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  if (size < 1) return 0;
  if (data[0] & 1) round_trip(data + 1, size - 1);
  else
    raw(data + 1, size - 1);

  return 0;
}
