#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../include/demos.h"
#include "check.h"

enum
{
  SECRET_BYTES = 32,
  RUNS = 10000
};

/* Every split of RUNS random 32-byte secrets must restore exactly, both from
 * the first THRESHOLD shares and from the last THRESHOLD shares. */
static void
check_random_round_trips(const unsigned int THRESHOLD)
{
  const unsigned int SHARES_LEN = THRESHOLD + 1;
  const size_t SHARE_BYTES = SECRET_BYTES + 1;
  uint8_t secret[SECRET_BYTES], restored[SECRET_BYTES];
  uint8_t *shares = malloc(SHARES_LEN * SHARE_BYTES);
  if (shares == NULL)
  {
    CHECK(0, "allocate shares for threshold %u", THRESHOLD);
    return;
  }

  unsigned int split_errors = 0, wrong_first = 0, wrong_last = 0;
  for (unsigned int run = 0; run < RUNS; run++)
  {
    random_bytes(SECRET_BYTES, secret);
    if (split_secret(SHARES_LEN, THRESHOLD, SECRET_BYTES, secret, shares) != 0)
    {
      split_errors++;
      continue;
    }

    if (restore_secret(THRESHOLD, SECRET_BYTES, shares, restored) != 0
        || memcmp(restored, secret, SECRET_BYTES) != 0)
      wrong_first++;

    if (restore_secret(THRESHOLD, SECRET_BYTES, shares + SHARE_BYTES, restored)
            != 0
        || memcmp(restored, secret, SECRET_BYTES) != 0)
      wrong_last++;
  }

  CHECK(split_errors == 0 && wrong_first == 0 && wrong_last == 0,
        "threshold %u: %u random 32-byte secrets restore exactly (split "
        "errors %u, wrong from first shares %u, wrong from last shares %u)",
        THRESHOLD, RUNS, split_errors, wrong_first, wrong_last);

  free(shares);
}

/* At threshold 2 each share byte is secret + a*x with a uniform in GF(2^8),
 * so share XOR secret is uniform: every value, including 0 (the share byte
 * equals the secret byte), occurs with probability 1/256 for every share.
 * Over RUNS * 32 = 320,000 bytes a bin count is Binomial(320000, 1/256):
 * mean 1250, standard deviation 35.29. The bound is six standard deviations
 * either side, [1039, 1461]; an honest implementation leaves it with
 * probability below 2e-9 per value, 5.1e-7 over all 256 values. (Multiplying
 * by a fixed non-zero x permutes GF(2^8), so an honest implementation gives
 * the three shares permuted copies of one histogram. The pre-fix evaluate()
 * gave shares 2 and 3 about 10 matches instead of 1250.) */
static void
check_threshold_two_shares_are_uniform(void)
{
  const unsigned int THRESHOLD = 2, SHARES_LEN = 3;
  const size_t SHARE_BYTES = SECRET_BYTES + 1;
  const double samples = (double)RUNS * SECRET_BYTES;
  const double mean = samples / 256.0;
  const double deviation = sqrt(samples * (1.0 / 256.0) * (255.0 / 256.0));
  const unsigned int low = (unsigned int)ceil(mean - 6 * deviation);
  const unsigned int high = (unsigned int)floor(mean + 6 * deviation);

  static unsigned int histogram[3][256];
  memset(histogram, 0, sizeof histogram);

  uint8_t secret[SECRET_BYTES], shares[3 * (SECRET_BYTES + 1)];
  unsigned int split_errors = 0;
  for (unsigned int run = 0; run < RUNS; run++)
  {
    random_bytes(SECRET_BYTES, secret);
    if (split_secret(SHARES_LEN, THRESHOLD, SECRET_BYTES, secret, shares) != 0)
    {
      split_errors++;
      continue;
    }

    for (unsigned int share = 0; share < SHARES_LEN; share++)
      for (unsigned int i = 0; i < SECRET_BYTES; i++)
        histogram[share][shares[share * SHARE_BYTES + i] ^ secret[i]]++;
  }

  CHECK(split_errors == 0, "threshold 2 splits succeed (%u errors)",
        split_errors);

  for (unsigned int share = 0; share < SHARES_LEN; share++)
  {
    unsigned int out_of_bound = 0, lowest = UINT32_MAX, highest = 0;
    for (unsigned int value = 0; value < 256; value++)
    {
      const unsigned int count = histogram[share][value];
      if (count < low || count > high) out_of_bound++;
      if (count < lowest) lowest = count;
      if (count > highest) highest = count;
    }

    CHECK(out_of_bound == 0,
          "threshold 2, share %u: share byte equals secret byte %u times in "
          "%.0f (bound [%u, %u]); every share XOR secret value within bound "
          "(min %u, max %u, %u values outside)",
          share + 1, histogram[share][0], samples, low, high, lowest, highest,
          out_of_bound);
  }
}

/* Reference arithmetic in GF(2^8) with the AES polynomial x^8+x^4+x^3+x+1,
 * the field of the library's tables, written independently of them. */
static uint8_t
gf_multiply(uint8_t a, uint8_t b)
{
  uint8_t product = 0;
  while (b != 0)
  {
    if (b & 1) product ^= a;
    a = (uint8_t)((a << 1) ^ ((a & 0x80) ? 0x1b : 0));
    b >>= 1;
  }

  return product;
}

static uint8_t
reference_share(const unsigned int THRESHOLD, const uint8_t *row,
                const uint8_t secret_byte, const uint8_t x)
{
  uint8_t y = 0;
  for (unsigned int k = THRESHOLD; k-- > 0;)
    y = gf_multiply(y, x) ^ (k == 0 ? secret_byte : row[k]);

  return y;
}

/* split_secret_with_randomness must read row i of the SECRET_LEN * THRESHOLD
 * coefficient buffer at offset i * THRESHOLD, for secrets longer than,
 * as long as and shorter than the threshold. Every share byte is compared
 * with an independent evaluation, every split restores, and the caller's
 * coefficients are left unchanged. */
static void
check_with_randomness(const unsigned int SECRET_LEN,
                      const unsigned int THRESHOLD)
{
  const unsigned int SHARES_LEN = THRESHOLD + 2;
  const size_t SHARE_BYTES = SECRET_LEN + 1;
  const unsigned int COEFFICIENTS_LEN = SECRET_LEN * THRESHOLD;
  uint8_t *secret = malloc(SECRET_LEN);
  uint8_t *restored = malloc(SECRET_LEN);
  uint8_t *coefficients = malloc(COEFFICIENTS_LEN);
  uint8_t *original = malloc(COEFFICIENTS_LEN);
  uint8_t *shares = malloc(SHARES_LEN * SHARE_BYTES);
  if (secret == NULL || restored == NULL || coefficients == NULL
      || original == NULL || shares == NULL)
  {
    CHECK(0, "allocate buffers for %u bytes at threshold %u", SECRET_LEN,
          THRESHOLD);
    free(secret);
    free(restored);
    free(coefficients);
    free(original);
    free(shares);
    return;
  }

  unsigned int split_errors = 0, wrong_shares = 0, wrong_restores = 0,
               changed_coefficients = 0;
  for (unsigned int run = 0; run < 200; run++)
  {
    random_bytes(SECRET_LEN, secret);
    random_bytes(COEFFICIENTS_LEN, coefficients);
    memcpy(original, coefficients, COEFFICIENTS_LEN);

    if (split_secret_with_randomness(SHARES_LEN, THRESHOLD, SECRET_LEN, secret,
                                     COEFFICIENTS_LEN, coefficients, shares)
        != 0)
    {
      split_errors++;
      continue;
    }

    if (memcmp(original, coefficients, COEFFICIENTS_LEN) != 0)
      changed_coefficients++;

    for (unsigned int j = 0; j < SHARES_LEN; j++)
    {
      if (shares[j * SHARE_BYTES + SECRET_LEN] != j + 1) wrong_shares++;
      for (unsigned int i = 0; i < SECRET_LEN; i++)
        if (shares[j * SHARE_BYTES + i]
            != reference_share(THRESHOLD, &original[i * THRESHOLD], secret[i],
                               (uint8_t)(j + 1)))
          wrong_shares++;
    }

    if (restore_secret(THRESHOLD, SECRET_LEN, shares + 2 * SHARE_BYTES,
                       restored)
            != 0
        || memcmp(restored, secret, SECRET_LEN) != 0)
      wrong_restores++;
  }

  CHECK(split_errors == 0 && wrong_shares == 0 && wrong_restores == 0
            && changed_coefficients == 0,
        "with randomness, %u-byte secret at threshold %u: shares match an "
        "independent evaluation of rows at stride THRESHOLD and restore "
        "(errors %u, wrong share bytes %u, wrong restores %u, coefficient "
        "buffers modified %u)",
        SECRET_LEN, THRESHOLD, split_errors, wrong_shares, wrong_restores,
        changed_coefficients);

  /* A coefficient buffer of any other length is rejected with -4 and the
   * shares are left untouched. */
  memset(shares, 0xA5, SHARES_LEN * SHARE_BYTES);
  const int shorter = split_secret_with_randomness(
      SHARES_LEN, THRESHOLD, SECRET_LEN, secret, COEFFICIENTS_LEN - 1,
      coefficients, shares);
  const int longer = split_secret_with_randomness(
      SHARES_LEN, THRESHOLD, SECRET_LEN, secret, COEFFICIENTS_LEN + 1,
      coefficients, shares);
  unsigned int written = 0;
  for (size_t k = 0; k < SHARES_LEN * SHARE_BYTES; k++)
    if (shares[k] != 0xA5) written++;

  CHECK(shorter == -4 && longer == -4 && written == 0,
        "with randomness, %u-byte secret at threshold %u: coefficient "
        "buffers of %u and %u bytes are rejected with -4 (got %d and %d, %u "
        "share bytes written)",
        SECRET_LEN, THRESHOLD, COEFFICIENTS_LEN - 1, COEFFICIENTS_LEN + 1,
        shorter, longer, written);

  free(secret);
  free(restored);
  free(coefficients);
  free(original);
  free(shares);
}

/* With every random coefficient zero the polynomial is the constant secret,
 * so every share byte must equal the secret byte and restoring must return
 * the secret. */
static void
check_all_zero_coefficients(const unsigned int SECRET_LEN,
                            const unsigned int THRESHOLD)
{
  const unsigned int SHARES_LEN = THRESHOLD + 2;
  const unsigned int COEFFICIENTS_LEN = SECRET_LEN * THRESHOLD;
  uint8_t secret[SECRET_BYTES], restored[SECRET_BYTES];
  uint8_t shares[(3 + 2) * (SECRET_BYTES + 1)];
  uint8_t *coefficients = calloc(COEFFICIENTS_LEN, 1);
  if (coefficients == NULL || SECRET_LEN > SECRET_BYTES || THRESHOLD > 3)
  {
    CHECK(0, "allocate coefficients");
    free(coefficients);
    return;
  }

  for (unsigned int i = 0; i < SECRET_LEN; i++)
    secret[i] = (uint8_t)(0xA7 + 0x35 * i);

  const int split
      = split_secret_with_randomness(SHARES_LEN, THRESHOLD, SECRET_LEN, secret,
                                     COEFFICIENTS_LEN, coefficients, shares);

  unsigned int differing = 0;
  for (unsigned int share = 0; share < SHARES_LEN; share++)
    for (unsigned int i = 0; i < SECRET_LEN; i++)
      if (shares[share * (SECRET_LEN + 1) + i] != secret[i]) differing++;

  const int restore = restore_secret(THRESHOLD, SECRET_LEN,
                                     shares + (SECRET_LEN + 1), restored);

  CHECK(split == 0 && differing == 0 && restore == 0
            && memcmp(restored, secret, SECRET_LEN) == 0,
        "%u-byte secret at threshold %u with all-zero coefficients: every "
        "share equals the secret (%u bytes differ) and restores exactly",
        SECRET_LEN, THRESHOLD, differing);

  free(coefficients);
}

/* The original large-threshold case: 255 shares, threshold 101. */
static void
check_large_threshold(void)
{
  const unsigned int SHARES_LEN = 255, THRESHOLD = 101;
  uint8_t secret[SECRET_BYTES], restored[SECRET_BYTES];
  uint8_t *shares = malloc(SHARES_LEN * (SECRET_BYTES + 1));
  if (shares == NULL)
  {
    CHECK(0, "allocate shares");
    return;
  }

  random_bytes(SECRET_BYTES, secret);
  const int split
      = split_secret(SHARES_LEN, THRESHOLD, SECRET_BYTES, secret, shares);
  const int restore_all
      = restore_secret(SHARES_LEN, SECRET_BYTES, shares, restored);
  const int all_match = memcmp(restored, secret, SECRET_BYTES) == 0;
  const int restore_threshold = restore_secret(
      THRESHOLD, SECRET_BYTES, shares + 77 * (SECRET_BYTES + 1), restored);
  const int threshold_match = memcmp(restored, secret, SECRET_BYTES) == 0;

  CHECK(split == 0 && restore_all == 0 && all_match && restore_threshold == 0
            && threshold_match,
        "threshold 101 of 255 restores from all shares and from 101 shares");

  free(shares);
}

int
main(void)
{
  check_random_round_trips(2);
  check_random_round_trips(3);
  check_threshold_two_shares_are_uniform();
  check_all_zero_coefficients(2, 2);
  check_all_zero_coefficients(3, 3);
  check_all_zero_coefficients(32, 2);
  check_all_zero_coefficients(2, 3);
  check_with_randomness(32, 2);
  check_with_randomness(40, 3);
  check_with_randomness(3, 3);
  check_with_randomness(2, 5);
  check_with_randomness(1, 7);
  check_large_threshold();

  return check_summary("Shamir");
}
