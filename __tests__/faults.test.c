#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../include/demos.h"
#include "check.h"
#include "testing.h"

/* Runs against demos_static_test, whose allocations can be made to fail.
 * Every failure must be reported through the return code and must leave the
 * output untouched; with LeakSanitizer, no failure path may leak. */

enum
{
  MESSAGE_LEN = 100,
  OVERHEAD = crypto_aead_xchacha20poly1305_ietf_NPUBBYTES
      + crypto_aead_xchacha20poly1305_ietf_ABYTES,
  SENTINEL = 0xA5
};

static int
untouched(const uint8_t *buffer, const size_t len)
{
  for (size_t i = 0; i < len; i++)
    if (buffer[i] != SENTINEL) return 0;

  return 1;
}

static void
check_asymmetric_encryption_faults(const uint8_t *sender_pk,
                                   const uint8_t *sender_sk,
                                   const uint8_t *receiver_pk,
                                   const uint8_t *receiver_sk)
{
  uint8_t message[MESSAGE_LEN], encrypted[MESSAGE_LEN + OVERHEAD];
  uint8_t decrypted[MESSAGE_LEN];
  memset(message, 0x42, sizeof message);

  demos_testing_fail_allocation(-1);
  const int encrypted_ok = encrypt_chachapoly_asymmetric(
      MESSAGE_LEN, message, receiver_pk, sender_sk, 0, NULL, encrypted);
  const unsigned long encrypt_allocations = demos_testing_allocation_count();
  demos_testing_fail_allocation(-1);
  const int decrypted_ok = decrypt_chachapoly_asymmetric(
      sizeof encrypted, encrypted, sender_pk, receiver_sk, 0, NULL, decrypted);
  const unsigned long decrypt_allocations = demos_testing_allocation_count();
  CHECK(encrypted_ok == 0 && decrypted_ok == 0 && encrypt_allocations == 1
            && decrypt_allocations == 1,
        "asymmetric encryption and decryption each allocate once (%lu and "
        "%lu allocations)",
        encrypt_allocations, decrypt_allocations);

  unsigned int wrong = 0;
  for (unsigned long k = 0; k < encrypt_allocations; k++)
  {
    uint8_t out[MESSAGE_LEN + OVERHEAD];
    memset(out, SENTINEL, sizeof out);
    demos_testing_fail_allocation((long)k);
    const int res = encrypt_chachapoly_asymmetric(
        MESSAGE_LEN, message, receiver_pk, sender_sk, 0, NULL, out);
    if (res != -2 || !untouched(out, sizeof out)) wrong++;
  }
  for (unsigned long k = 0; k < decrypt_allocations; k++)
  {
    uint8_t out[MESSAGE_LEN];
    memset(out, SENTINEL, sizeof out);
    demos_testing_fail_allocation((long)k);
    const int res = decrypt_chachapoly_asymmetric(
        sizeof encrypted, encrypted, sender_pk, receiver_sk, 0, NULL, out);
    if (res != -2 || !untouched(out, sizeof out)) wrong++;
  }
  demos_testing_fail_allocation(-1);

  CHECK(wrong == 0,
        "an injected allocation failure makes asymmetric encryption and "
        "decryption return -2 without writing any output (%u wrong)",
        wrong);
}

/* Symmetric encryption allocates nothing, so a failing allocator cannot
 * leave it with an unwritten nonce: it still succeeds, with fresh nonces. */
static void
check_symmetric_encryption_needs_no_allocation(void)
{
  uint8_t key[crypto_aead_xchacha20poly1305_ietf_KEYBYTES];
  uint8_t message[MESSAGE_LEN], first[MESSAGE_LEN + OVERHEAD],
      second[MESSAGE_LEN + OVERHEAD], decrypted[MESSAGE_LEN];
  random_bytes(sizeof key, key);
  memset(message, 0x42, sizeof message);
  memset(first, SENTINEL, sizeof first);
  memset(second, SENTINEL, sizeof second);

  demos_testing_fail_allocation(0);
  const int one
      = encrypt_chachapoly_symmetric(MESSAGE_LEN, message, key, 0, NULL, first);
  const int two = encrypt_chachapoly_symmetric(MESSAGE_LEN, message, key, 0,
                                               NULL, second);
  const int opened = decrypt_chachapoly_symmetric(sizeof first, first, key, 0,
                                                  NULL, decrypted);
  const unsigned long allocations = demos_testing_allocation_count();
  demos_testing_fail_allocation(-1);

  CHECK(
      one == 0 && two == 0 && opened == 0 && allocations == 0
          && memcmp(first, second, crypto_aead_xchacha20poly1305_ietf_NPUBBYTES)
                 != 0
          && memcmp(decrypted, message, MESSAGE_LEN) == 0,
      "symmetric encryption and decryption make no allocation (%lu) and "
      "draw a fresh nonce for each message while allocation fails",
      allocations);
}

/* Every function that holds secret material wipes it, on success and on
 * the error paths: the count of wiped bytes covers each secret buffer. */
static void
check_secrets_are_wiped(const uint8_t *sender_pk, const uint8_t *sender_sk,
                        const uint8_t *receiver_pk, const uint8_t *receiver_sk)
{
  enum
  {
    N = 4,
    THRESHOLD = 3,
    SECRET = 32,
    STATE = sizeof(crypto_hash_sha512_state)
  };
  uint8_t secret[SECRET], restored[SECRET], shares[5 * (SECRET + 1)];
  uint8_t coefficients[SECRET * THRESHOLD];
  uint8_t nonces[N * 32], pks[N * 32], sks[N * 64];
  uint8_t details[64], previous[64], current[64], wrong[64];
  uint8_t domain[DEMOS_PROOF_DOMAIN_BYTES] = { 1 };
  uint8_t action[DEMOS_PROOF_ACTION_BYTES] = { 2 };
  uint8_t proof[DEMOS_PROOF_LEN(N)];
  uint8_t message[MESSAGE_LEN], encrypted[MESSAGE_LEN + OVERHEAD],
      decrypted[MESSAGE_LEN];
  /* The identity element is a small-order point, not a usable public key. */
  uint8_t small_order[crypto_sign_ed25519_PUBLICKEYBYTES] = { 1 };
  unsigned long wiped[11];

  random_bytes(sizeof secret, secret);
  random_bytes(sizeof coefficients, coefficients);
  memset(message, 0x42, sizeof message);
  generate_identities(N, nonces, pks, sks);
  random_bytes(sizeof previous, previous);
  demos_testing_take_wiped_bytes();

  split_secret(5, THRESHOLD, SECRET, secret, shares);
  wiped[0] = demos_testing_take_wiped_bytes();
  split_secret_with_randomness(5, THRESHOLD, SECRET, secret,
                               sizeof coefficients, coefficients, shares);
  wiped[1] = demos_testing_take_wiped_bytes();
  restore_secret(THRESHOLD, SECRET, shares, restored);
  wiped[2] = demos_testing_take_wiped_bytes();
  generate_commit_details(N, nonces, pks, details);
  wiped[3] = demos_testing_take_wiped_bytes();
  commit(current, previous, details);
  wiped[4] = demos_testing_take_wiped_bytes();
  generate_proof(sizeof proof, N, domain, action, 9, current, previous, nonces,
                 pks, sks, proof);
  wiped[5] = demos_testing_take_wiped_bytes();
  memcpy(wrong, current, sizeof wrong);
  wrong[0] ^= 1;
  generate_proof(sizeof proof, N, domain, action, 9, wrong, previous, nonces,
                 pks, sks, proof);
  wiped[6] = demos_testing_take_wiped_bytes();
  encrypt_chachapoly_asymmetric(MESSAGE_LEN, message, receiver_pk, sender_sk, 0,
                                NULL, encrypted);
  wiped[7] = demos_testing_take_wiped_bytes();
  decrypt_chachapoly_asymmetric(sizeof encrypted, encrypted, sender_pk,
                                receiver_sk, 0, NULL, decrypted);
  wiped[8] = demos_testing_take_wiped_bytes();
  const int invalid_key = encrypt_chachapoly_asymmetric(
      MESSAGE_LEN, message, small_order, sender_sk, 0, NULL, encrypted);
  wiped[9] = demos_testing_take_wiped_bytes();
  encrypted[0] ^= 1;
  const int bad_tag = decrypt_chachapoly_asymmetric(
      sizeof encrypted, encrypted, sender_pk, receiver_sk, 0, NULL, decrypted);
  wiped[10] = demos_testing_take_wiped_bytes();

  CHECK(wiped[0] >= THRESHOLD && wiped[1] >= THRESHOLD
            && wiped[2] >= 2 * THRESHOLD && wiped[3] >= 64 && wiped[4] >= STATE,
        "split_secret (%lu bytes), split_secret_with_randomness (%lu), "
        "restore_secret (%lu), generate_commit_details (%lu) and commit (%lu) "
        "wipe their polynomials, points, chain key and hash state",
        wiped[0], wiped[1], wiped[2], wiped[3], wiped[4]);
  CHECK(wiped[5] >= 128 + STATE && wiped[6] >= 128 + sizeof proof,
        "generate_proof wipes the ladder's chain values when it succeeds "
        "(%lu bytes) and also the proof buffer when it fails (%lu bytes)",
        wiped[5], wiped[6]);
  CHECK(wiped[7] >= 96 && wiped[8] >= 96 && invalid_key == -5 && wiped[9] >= 96
            && bad_tag == -7 && wiped[10] >= 96,
        "asymmetric encryption and decryption wipe the X25519 secret and "
        "session keys on success (%lu, %lu bytes) and on a rejected key (%d, "
        "%lu) or tag (%d, %lu)",
        wiped[7], wiped[8], invalid_key, wiped[9], bad_tag, wiped[10]);
}

/* No allocation outlives the call that made it, on any path. */
static void
check_no_allocation_is_kept(const uint8_t *sender_pk, const uint8_t *sender_sk,
                            const uint8_t *receiver_pk,
                            const uint8_t *receiver_sk)
{
  uint8_t message[MESSAGE_LEN], encrypted[MESSAGE_LEN + OVERHEAD],
      decrypted[MESSAGE_LEN];
  uint8_t small_order[crypto_sign_ed25519_PUBLICKEYBYTES] = { 1 };
  memset(message, 0x42, sizeof message);

  const long before = demos_testing_outstanding_allocations();
  encrypt_chachapoly_asymmetric(MESSAGE_LEN, message, receiver_pk, sender_sk, 0,
                                NULL, encrypted);
  decrypt_chachapoly_asymmetric(sizeof encrypted, encrypted, sender_pk,
                                receiver_sk, 0, NULL, decrypted);
  encrypt_chachapoly_asymmetric(MESSAGE_LEN, message, small_order, sender_sk, 0,
                                NULL, encrypted);
  decrypt_chachapoly_asymmetric(sizeof encrypted, encrypted, small_order,
                                receiver_sk, 0, NULL, decrypted);
  encrypted[0] ^= 1;
  decrypt_chachapoly_asymmetric(sizeof encrypted, encrypted, sender_pk,
                                receiver_sk, 0, NULL, decrypted);
  const long after = demos_testing_outstanding_allocations();

  CHECK(before == 0 && after == 0,
        "no guarded allocation outlives its call, on success or on a "
        "rejected key or tag (%ld before, %ld after)",
        before, after);
}

int
main(void)
{
  uint8_t sender_pk[crypto_sign_ed25519_PUBLICKEYBYTES];
  uint8_t sender_sk[crypto_sign_ed25519_SECRETKEYBYTES];
  uint8_t receiver_pk[crypto_sign_ed25519_PUBLICKEYBYTES];
  uint8_t receiver_sk[crypto_sign_ed25519_SECRETKEYBYTES];
  keypair(sender_pk, sender_sk);
  keypair(receiver_pk, receiver_sk);

  check_asymmetric_encryption_faults(sender_pk, sender_sk, receiver_pk,
                                     receiver_sk);
  check_symmetric_encryption_needs_no_allocation();
  check_secrets_are_wiped(sender_pk, sender_sk, receiver_pk, receiver_sk);
  check_no_allocation_is_kept(sender_pk, sender_sk, receiver_pk, receiver_sk);

  return check_summary("fault injection");
}
