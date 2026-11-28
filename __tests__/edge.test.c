#include <limits.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../include/demos.h"
#include "../libsodium/src/libsodium/include/sodium/core.h"
#include "../libsodium/src/libsodium/include/sodium/utils.h"
#include "check.h"

#ifndef _WIN32
#include <unistd.h>
#endif

/* Edge paths, zero lengths and size limits. The buffers handed to rejected
 * calls are a few bytes long, so AddressSanitizer reports any access, and
 * UndefinedBehaviorSanitizer reports any zero-length array bound. */

static void
check_random_number_in_range(void)
{
  int number = 12345;
  const int equal = random_number_in_range(5, 5, &number);
  const int reversed = random_number_in_range(6, 5, &number);
  CHECK(equal == -1 && reversed == -1 && number == 12345,
        "random_number_in_range rejects MIN == MAX (%d) and MIN > MAX (%d) "
        "without writing",
        equal, reversed);

  unsigned int wrong = 0, negative = 0, positive = 0;
  for (unsigned int i = 0; i < 1000; i++)
  {
    if (random_number_in_range(0, 1, &number) != 0 || number != 0) wrong++;
    if (random_number_in_range(0, 1 << 30, &number) != 0 || number < 0
        || number >= (1 << 30))
      wrong++;
    if (random_number_in_range(INT_MIN, INT_MAX, &number) != 0
        || number == INT_MAX)
      wrong++;
    if (number < 0) negative++;
    if (number > 0) positive++;
  }
  CHECK(wrong == 0 && negative > 0 && positive > 0,
        "ranges of 1, 2^30 and 2^32 - 1 values stay in [MIN, MAX) (%u wrong; "
        "%u negative, %u positive draws over the whole int range)",
        wrong, negative, positive);

  /* 70,000 draws from [-3, 4): each count is Binomial(70000, 1/7), mean
   * 10,000 and standard deviation 92.6; six deviations give [9445, 10555]. */
  unsigned int counts[7] = { 0 };
  for (unsigned int i = 0; i < 70000; i++)
  {
    if (random_number_in_range(-3, 4, &number) == 0 && number >= -3
        && number < 4)
      counts[number + 3]++;
  }
  unsigned int outside = 0;
  for (unsigned int k = 0; k < 7; k++)
    if (counts[k] < 9445 || counts[k] > 10555) outside++;
  CHECK(outside == 0,
        "70,000 draws from [-3, 4) are uniform within six standard "
        "deviations (counts %u %u %u %u %u %u %u)",
        counts[0], counts[1], counts[2], counts[3], counts[4], counts[5],
        counts[6]);
}

/* Zero-length inputs are valid and may be NULL. */
static void
check_zero_lengths(void)
{
  static const uint8_t empty_sha512[crypto_hash_sha512_BYTES] = {
    0xcf, 0x83, 0xe1, 0x35, 0x7e, 0xef, 0xb8, 0xbd, 0xf1, 0x54, 0x28,
    0x50, 0xd6, 0x6d, 0x80, 0x07, 0xd6, 0x20, 0xe4, 0x05, 0x0b, 0x57,
    0x15, 0xdc, 0x83, 0xf4, 0xa9, 0x21, 0xd3, 0x6c, 0xe9, 0xce, 0x47,
    0xd0, 0xd1, 0x3c, 0x5d, 0x85, 0xf2, 0xb0, 0xff, 0x83, 0x18, 0xd2,
    0x87, 0x7e, 0xec, 0x2f, 0x63, 0xb9, 0x31, 0xbd, 0x47, 0x41, 0x7a,
    0x81, 0xa5, 0x38, 0x32, 0x7a, 0xf9, 0x27, 0xda, 0x3e,
  };
  uint8_t hash[crypto_hash_sha512_BYTES], root[crypto_hash_sha512_BYTES];
  uint8_t pk[crypto_sign_ed25519_PUBLICKEYBYTES],
      sk[crypto_sign_ed25519_SECRETKEYBYTES],
      signature[crypto_sign_ed25519_BYTES];
  uint8_t shares[3], details[crypto_auth_hmacsha512_BYTES];
  uint8_t seed[crypto_sign_ed25519_SEEDBYTES], seed_again[sizeof seed];
  uint8_t salt[crypto_pwhash_argon2id_SALTBYTES] = { 7 };

  CHECK(sha512(0, NULL, hash) == 0 && memcmp(hash, empty_sha512, 64) == 0,
        "sha512 of no bytes is SHA-512(\"\")");
  CHECK(random_bytes(0, NULL) == 0, "random_bytes of no bytes succeeds");

  keypair(pk, sk);
  CHECK(sign(0, NULL, sk, signature) == 0
            && verify(0, NULL, pk, signature) == 0,
        "an empty message signs and verifies");

  CHECK(split_secret(3, 2, 0, NULL, shares) == 0 && shares[0] == 1
            && shares[1] == 2 && shares[2] == 3
            && restore_secret(2, 0, shares, NULL) == 0,
        "an empty secret splits into bare x coordinates and restores");

  CHECK(generate_identities(0, NULL, NULL, NULL) == -1
            && generate_commit_details(0, NULL, NULL, details) == -1
            && get_merkle_root(0, NULL, root) == 0,
        "no identities are rejected and no leaves give the empty root");

  CHECK(argon2(0, seed, NULL, salt) == 0
            && argon2(0, seed_again, NULL, salt) == 0
            && memcmp(seed, seed_again, sizeof seed) == 0,
        "Argon2id of an empty mnemonic is deterministic");
}

/* Requests whose output would not fit in UINT_MAX bytes are rejected before
 * any byte is read or written. 255 * (0x01010102 + 1) exceeds UINT_MAX.
 * GCC compares the undersized buffers with the header's array sizes. */
#if defined(__GNUC__) && !defined(__clang__)
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wstringop-overread"
#pragma GCC diagnostic ignored "-Wstringop-overflow"
#endif
static void
check_size_limits(void)
{
  uint8_t tiny[4] = { 0 }, root[crypto_hash_sha512_BYTES],
          proof[DEMOS_MERKLE_MAX_PROOF_BYTES];
  uint8_t key[crypto_aead_xchacha20poly1305_ietf_KEYBYTES] = { 0 };
  uint8_t pk[crypto_sign_ed25519_PUBLICKEYBYTES],
      sk[crypto_sign_ed25519_SECRETKEYBYTES];
  const unsigned int HUGE_SECRET = 0x01010102u;
  keypair(pk, sk);

  int res[10];
  res[0] = split_secret(255, 2, HUGE_SECRET, tiny, tiny);
  res[1] = split_secret_with_randomness(255, 2, HUGE_SECRET, tiny,
                                        2 * HUGE_SECRET, tiny, tiny);
  res[2] = restore_secret(255, HUGE_SECRET, tiny, tiny);
  res[3]
      = generate_identities(DEMOS_PROOF_MAX_IDENTITIES + 1, tiny, tiny, tiny);
  res[4] = generate_commit_details(DEMOS_PROOF_MAX_IDENTITIES + 1, tiny, tiny,
                                   root);
  res[5] = get_merkle_root(DEMOS_MERKLE_MAX_LEAVES + 1, tiny, root);
  res[6] = get_merkle_proof(DEMOS_MERKLE_MAX_LEAVES + 1, tiny, 0, proof);
  res[7]
      = encrypt_chachapoly_symmetric(UINT_MAX - 39, tiny, key, 0, NULL, tiny);
  res[8] = encrypt_chachapoly_asymmetric(UINT_MAX - 39, tiny, pk, sk, 0, NULL,
                                         tiny);
  res[9] = generate_proof(DEMOS_PROOF_LEN(1), DEMOS_PROOF_MAX_IDENTITIES + 1,
                          tiny, tiny, 1, root, root, tiny, tiny, sk, tiny);

  CHECK(res[0] == -4 && res[1] == -5 && res[2] == -3 && res[3] == -1
            && res[4] == -2 && res[5] == -1 && res[6] == -2 && res[7] == -1
            && res[8] == -1 && res[9] == -1,
        "oversized requests are rejected without touching their buffers "
        "(split %d, split with randomness %d, restore %d, identities %d, "
        "details %d, root %d, proof %d, encryption %d and %d, ownership "
        "proof %d)",
        res[0], res[1], res[2], res[3], res[4], res[5], res[6], res[7], res[8],
        res[9]);
}
#if defined(__GNUC__) && !defined(__clang__)
#pragma GCC diagnostic pop
#endif

/* A share set with x = 0 or a repeated x cannot come from a split; restoring
 * it would divide by zero in GF(2^8). */
static void
check_share_coordinates(void)
{
  uint8_t secret[4] = { 1, 2, 3, 4 }, restored[4], shares[3 * 5];
  split_secret(3, 2, 4, secret, shares);

  uint8_t repeated[3 * 5], zero[3 * 5];
  memcpy(repeated, shares, sizeof shares);
  repeated[2 * 5 + 4] = repeated[4];
  memcpy(zero, shares, sizeof shares);
  zero[1 * 5 + 4] = 0;

  memset(restored, 0xA5, sizeof restored);
  const int with_repeat = restore_secret(3, 4, repeated, restored);
  const int with_zero = restore_secret(3, 4, zero, restored);
  const int untouched = restored[0] == 0xA5 && restored[3] == 0xA5;
  const int honest = restore_secret(3, 4, shares, restored);

  CHECK(with_repeat == -4 && with_zero == -4 && untouched && honest == 0
            && memcmp(restored, secret, 4) == 0,
        "restore_secret rejects a repeated x (%d) and x = 0 (%d) without "
        "writing, and restores honest shares",
        with_repeat, with_zero);
}

/* libsodium is compiled as configured, so sodium_malloc is its guarded
 * allocator: each block ends where an inaccessible guard page begins. The
 * unconfigured build fell back to plain malloc. */
static void
check_guarded_allocator(void)
{
#ifdef _WIN32
  CHECK(1, "guarded allocator check skipped on Windows");
#else
  const long page = sysconf(_SC_PAGESIZE);
  unsigned int unguarded = sodium_init() < 0;
  for (size_t size = 1; size <= 100; size++)
  {
    uint8_t *block = sodium_malloc(size);
    if (block == NULL || page <= 0
        || ((uintptr_t)(block + size) % (uintptr_t)page) != 0)
      unguarded++;
    sodium_free(block);
  }
  CHECK(unguarded == 0,
        "sodium_malloc is libsodium's guarded allocator: blocks of 1 to 100 "
        "bytes end at a page boundary (%u do not)",
        unguarded);
#endif
}

int
main(void)
{
  check_random_number_in_range();
  check_zero_lengths();
  check_size_limits();
  check_share_coordinates();
  check_guarded_allocator();

  return check_summary("edge path");
}
