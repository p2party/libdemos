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

  return check_summary("fault injection");
}
