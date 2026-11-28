#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../include/demos.h"
#include "../libsodium/src/libsodium/include/sodium/utils.h"
#include "check.h"

enum
{
  NONCE = crypto_aead_xchacha20poly1305_ietf_NPUBBYTES,
  TAG = crypto_aead_xchacha20poly1305_ietf_ABYTES,
  OVERHEAD = NONCE + TAG,
  NONCE_RUNS = 10000
};

static const uint8_t AD[] = "libdemos additional data";

static int
compare_nonces(const void *a, const void *b)
{
  return memcmp(a, b, NONCE);
}

static void
check_hash_and_signatures(void)
{
  static const uint8_t message[] = { 'a', 'b', 'c' };
  static const uint8_t abc_sha512[crypto_hash_sha512_BYTES] = {
    0xdd, 0xaf, 0x35, 0xa1, 0x93, 0x61, 0x7a, 0xba, 0xcc, 0x41, 0x73,
    0x49, 0xae, 0x20, 0x41, 0x31, 0x12, 0xe6, 0xfa, 0x4e, 0x89, 0xa9,
    0x7e, 0xa2, 0x0a, 0x9e, 0xee, 0xe6, 0x4b, 0x55, 0xd3, 0x9a, 0x21,
    0x92, 0x99, 0x2a, 0x27, 0x4f, 0xc1, 0xa8, 0x36, 0xba, 0x3c, 0x23,
    0xa3, 0xfe, 0xeb, 0xbd, 0x45, 0x4d, 0x44, 0x23, 0x64, 0x3c, 0xe8,
    0x0e, 0x2a, 0x9a, 0xc9, 0x4f, 0xa5, 0x4c, 0xa4, 0x9f,
  };
  uint8_t hash[crypto_hash_sha512_BYTES];
  CHECK(sha512(sizeof message, message, hash) == 0
            && memcmp(hash, abc_sha512, sizeof hash) == 0,
        "sha512(\"abc\") matches FIPS 180-2");

  uint8_t seed[crypto_sign_ed25519_SEEDBYTES];
  uint8_t pk[crypto_sign_ed25519_PUBLICKEYBYTES];
  uint8_t sk[crypto_sign_ed25519_SECRETKEYBYTES];
  uint8_t pk_again[crypto_sign_ed25519_PUBLICKEYBYTES];
  uint8_t sk_again[crypto_sign_ed25519_SECRETKEYBYTES];
  uint8_t signature[crypto_sign_ed25519_BYTES];

  random_bytes(sizeof seed, seed);
  CHECK(keypair(pk, sk) == 0, "keypair generates a key pair");
  CHECK(keypair_from_seed(pk, sk, seed) == 0
            && keypair_from_seed(pk_again, sk_again, seed) == 0
            && memcmp(pk, pk_again, sizeof pk) == 0
            && memcmp(sk, sk_again, sizeof sk) == 0,
        "keypair_from_seed is deterministic");
  CHECK(keypair_from_secret_key(pk_again, sk) == 0
            && memcmp(pk, pk_again, sizeof pk) == 0,
        "keypair_from_secret_key returns the public key");

  CHECK(sign(sizeof message, message, sk, signature) == 0
            && verify(sizeof message, message, pk, signature) == 0,
        "a signature verifies");
  signature[0] ^= 1;
  CHECK(verify(sizeof message, message, pk, signature) != 0,
        "a changed signature is rejected");
}

/* 10,000 encryptions of one message under one key give 10,000 distinct
 * nonces. */
static void
check_nonces_are_distinct(const int asymmetric, const uint8_t *key,
                          const uint8_t *receiver_pk, const uint8_t *sender_sk)
{
  uint8_t message[32], encrypted[32 + OVERHEAD];
  uint8_t *nonces = malloc((size_t)NONCE_RUNS * NONCE);
  if (nonces == NULL)
  {
    CHECK(0, "allocate nonces");
    return;
  }

  memset(message, 0x42, sizeof message);
  unsigned int errors = 0, duplicates = 0;
  for (unsigned int run = 0; run < NONCE_RUNS; run++)
  {
    const int res = asymmetric
                        ? encrypt_chachapoly_asymmetric(sizeof message, message,
                                                        receiver_pk, sender_sk,
                                                        0, NULL, encrypted)
                        : encrypt_chachapoly_symmetric(sizeof message, message,
                                                       key, 0, NULL, encrypted);
    if (res != 0) errors++;
    memcpy(&nonces[(size_t)run * NONCE], encrypted, NONCE);
  }

  qsort(nonces, NONCE_RUNS, NONCE, compare_nonces);
  for (unsigned int run = 1; run < NONCE_RUNS; run++)
    if (memcmp(&nonces[(size_t)(run - 1) * NONCE], &nonces[(size_t)run * NONCE],
               NONCE)
        == 0)
      duplicates++;

  CHECK(errors == 0 && duplicates == 0,
        "%s: %u encryptions of one message under one key give %u distinct "
        "nonces (%u errors, %u repeats)",
        asymmetric ? "asymmetric" : "symmetric", NONCE_RUNS,
        NONCE_RUNS - duplicates, errors, duplicates);

  free(nonces);
}

static int
all_zero(const uint8_t *buffer, const size_t len)
{
  for (size_t i = 0; i < len; i++)
    if (buffer[i] != 0) return 0;

  return 1;
}

/* Round trip at one size, with the output read back through libsodium's
 * XChaCha20-Poly1305 to pin the nonce || ciphertext || tag layout, and with
 * every tampering rejected and no plaintext left in the output. libsodium
 * itself zeroes the output of a failed decryption, so this cannot show that
 * the library wipes it; faults.test.c checks that wipe with the test hook. */
static void
check_symmetric_round_trip(const size_t DATA_LEN)
{
  uint8_t key[crypto_aead_xchacha20poly1305_ietf_KEYBYTES];
  uint8_t *data = malloc(DATA_LEN + 1);
  uint8_t *encrypted = malloc(DATA_LEN + OVERHEAD);
  uint8_t *decrypted = malloc(DATA_LEN + 1);
  if (data == NULL || encrypted == NULL || decrypted == NULL)
  {
    CHECK(0, "allocate %zu-byte round trip", DATA_LEN);
    free(data);
    free(encrypted);
    free(decrypted);
    return;
  }

  random_bytes(sizeof key, key);
  if (DATA_LEN > 0) random_bytes((unsigned int)DATA_LEN, data);
  const unsigned int ENCRYPTED_LEN = (unsigned int)(DATA_LEN + OVERHEAD);

  const int enc = encrypt_chachapoly_symmetric((unsigned int)DATA_LEN, data,
                                               key, sizeof AD, AD, encrypted);
  unsigned long long opened_len = 0;
  const int layout = crypto_aead_xchacha20poly1305_ietf_decrypt(
      decrypted, &opened_len, NULL, encrypted + NONCE, DATA_LEN + TAG, AD,
      sizeof AD, encrypted, key);
  const int layout_ok = layout == 0 && opened_len == DATA_LEN
                        && memcmp(decrypted, data, DATA_LEN) == 0;
  memset(decrypted, 0xA5, DATA_LEN);
  const int dec = decrypt_chachapoly_symmetric(ENCRYPTED_LEN, encrypted, key,
                                               sizeof AD, AD, decrypted);
  CHECK(enc == 0 && layout_ok && dec == 0
            && memcmp(decrypted, data, DATA_LEN) == 0,
        "symmetric %zu-byte round trip; the output is nonce || ciphertext || "
        "tag of XChaCha20-Poly1305",
        DATA_LEN);

  unsigned int accepted = 0, not_zero = 0;
  const size_t positions[3] = { 0, NONCE + DATA_LEN / 2, ENCRYPTED_LEN - 1 };
  for (unsigned int k = 0; k < 3; k++)
  {
    encrypted[positions[k]] ^= 0x01;
    memset(decrypted, 0xA5, DATA_LEN);
    if (decrypt_chachapoly_symmetric(ENCRYPTED_LEN, encrypted, key, sizeof AD,
                                     AD, decrypted)
        != -2)
      accepted++;
    if (!all_zero(decrypted, DATA_LEN)) not_zero++;
    encrypted[positions[k]] ^= 0x01;
  }
  if (decrypt_chachapoly_symmetric(ENCRYPTED_LEN, encrypted, key, sizeof AD - 1,
                                   AD, decrypted)
      != -2)
    accepted++;
  key[0] ^= 1;
  if (decrypt_chachapoly_symmetric(ENCRYPTED_LEN, encrypted, key, sizeof AD, AD,
                                   decrypted)
      != -2)
    accepted++;

  CHECK(accepted == 0 && not_zero == 0,
        "symmetric %zu bytes: a changed nonce, ciphertext, tag, additional "
        "data or key is rejected with -2 and the output reads as zeros (%u "
        "accepted, %u not zero)",
        DATA_LEN, accepted, not_zero);

  free(data);
  free(encrypted);
  free(decrypted);
}

/* The receiver's key derived independently from the documented
 * construction: X25519 keys converted from Ed25519, receiver as crypto_kx
 * client, its reception key. */
static int
receiver_key(uint8_t key[crypto_kx_SESSIONKEYBYTES], const uint8_t *sender_pk,
             const uint8_t *receiver_sk)
{
  uint8_t x_sk[32], x_pk[32], x_sender_pk[32], tx[32];
  int res = crypto_sign_ed25519_sk_to_curve25519(x_sk, receiver_sk);
  res |= crypto_scalarmult_curve25519_base(x_pk, x_sk);
  res |= crypto_sign_ed25519_pk_to_curve25519(x_sender_pk, sender_pk);
  res |= crypto_kx_client_session_keys(key, tx, x_pk, x_sk, x_sender_pk);
  sodium_memzero(x_sk, sizeof x_sk);
  sodium_memzero(tx, sizeof tx);

  return res;
}

static void
check_asymmetric_round_trip(const size_t DATA_LEN, const uint8_t *sender_pk,
                            const uint8_t *sender_sk,
                            const uint8_t *receiver_pk,
                            const uint8_t *receiver_sk)
{
  uint8_t key[crypto_kx_SESSIONKEYBYTES];
  uint8_t *data = malloc(DATA_LEN + 1);
  uint8_t *encrypted = malloc(DATA_LEN + OVERHEAD);
  uint8_t *decrypted = malloc(DATA_LEN + 1);
  if (data == NULL || encrypted == NULL || decrypted == NULL)
  {
    CHECK(0, "allocate %zu-byte round trip", DATA_LEN);
    free(data);
    free(encrypted);
    free(decrypted);
    return;
  }

  if (DATA_LEN > 0) random_bytes((unsigned int)DATA_LEN, data);
  const unsigned int ENCRYPTED_LEN = (unsigned int)(DATA_LEN + OVERHEAD);

  const int enc
      = encrypt_chachapoly_asymmetric((unsigned int)DATA_LEN, data, receiver_pk,
                                      sender_sk, sizeof AD, AD, encrypted);
  unsigned long long opened_len = 0;
  const int layout = receiver_key(key, sender_pk, receiver_sk) == 0
                     && crypto_aead_xchacha20poly1305_ietf_decrypt(
                            decrypted, &opened_len, NULL, encrypted + NONCE,
                            DATA_LEN + TAG, AD, sizeof AD, encrypted, key)
                            == 0
                     && opened_len == DATA_LEN
                     && memcmp(decrypted, data, DATA_LEN) == 0;
  memset(decrypted, 0xA5, DATA_LEN);
  const int dec
      = decrypt_chachapoly_asymmetric(ENCRYPTED_LEN, encrypted, sender_pk,
                                      receiver_sk, sizeof AD, AD, decrypted);
  CHECK(enc == 0 && layout && dec == 0
            && memcmp(decrypted, data, DATA_LEN) == 0,
        "asymmetric %zu-byte round trip; the output is nonce || ciphertext || "
        "tag under the receiver's crypto_kx reception key",
        DATA_LEN);

  unsigned int accepted = 0;
  encrypted[ENCRYPTED_LEN - 1] ^= 1;
  if (decrypt_chachapoly_asymmetric(ENCRYPTED_LEN, encrypted, sender_pk,
                                    receiver_sk, sizeof AD, AD, decrypted)
      != -7)
    accepted++;
  encrypted[ENCRYPTED_LEN - 1] ^= 1;
  /* The sender cannot open its own message as if it had been sent to it:
   * the key depends on the direction. */
  if (decrypt_chachapoly_asymmetric(ENCRYPTED_LEN, encrypted, receiver_pk,
                                    sender_sk, sizeof AD, AD, decrypted)
      != -7)
    accepted++;
  if (decrypt_chachapoly_asymmetric(ENCRYPTED_LEN, encrypted, sender_pk,
                                    receiver_sk, 0, NULL, decrypted)
      != -7)
    accepted++;

  CHECK(accepted == 0,
        "asymmetric %zu bytes: a changed tag, the reverse direction and "
        "missing additional data are rejected with -7 (%u accepted)",
        DATA_LEN, accepted);

  sodium_memzero(key, sizeof key);
  free(data);
  free(encrypted);
  free(decrypted);
}

/* Inputs shorter than nonce and tag are rejected before any byte is read.
 * The buffers have exactly the claimed length, so AddressSanitizer reports
 * any read past them. */
static void
check_short_ciphertexts(const uint8_t *key, const uint8_t *sender_pk,
                        const uint8_t *receiver_sk)
{
  unsigned int wrong = 0;
  uint8_t out[1];
  for (unsigned int len = 0; len < OVERHEAD; len++)
  {
    uint8_t *encrypted = malloc(len == 0 ? 1 : len);
    if (encrypted == NULL)
    {
      wrong++;
      continue;
    }
    memset(encrypted, 0, len == 0 ? 1 : len);
    if (decrypt_chachapoly_symmetric(len, encrypted, key, 0, NULL, out) != -1)
      wrong++;
    if (decrypt_chachapoly_asymmetric(len, encrypted, sender_pk, receiver_sk, 0,
                                      NULL, out)
        != -1)
      wrong++;
    free(encrypted);
  }

  CHECK(wrong == 0,
        "ciphertexts of 0 to 39 bytes are rejected with -1 (%u not rejected)",
        wrong);
}

/* A forged ciphertext of the minimum length, a nonce and a tag of random
 * bytes, would decrypt to nothing, so its output buffer may be NULL. It is
 * rejected with the documented code, and wiping the empty output must not
 * pass the NULL pointer on: glibc declares explicit_bzero's pointer
 * non-null, so that call would be undefined behaviour, which the sanitizer
 * build reports. */
static void
check_forged_empty_ciphertexts(const uint8_t *key, const uint8_t *sender_pk,
                               const uint8_t *receiver_sk)
{
  uint8_t forged[OVERHEAD];
  random_bytes(sizeof forged, forged);

  const int symmetric
      = decrypt_chachapoly_symmetric(sizeof forged, forged, key, 0, NULL, NULL);
  const int asymmetric = decrypt_chachapoly_asymmetric(
      sizeof forged, forged, sender_pk, receiver_sk, 0, NULL, NULL);

  CHECK(symmetric == -2 && asymmetric == -7,
        "a forged 40-byte ciphertext with a NULL output of 0 bytes is "
        "rejected with -2 (symmetric, got %d) and -7 (asymmetric, got %d)",
        symmetric, asymmetric);
}

int
main(void)
{
  check_hash_and_signatures();

  uint8_t key[crypto_aead_xchacha20poly1305_ietf_KEYBYTES];
  uint8_t sender_pk[crypto_sign_ed25519_PUBLICKEYBYTES];
  uint8_t sender_sk[crypto_sign_ed25519_SECRETKEYBYTES];
  uint8_t receiver_pk[crypto_sign_ed25519_PUBLICKEYBYTES];
  uint8_t receiver_sk[crypto_sign_ed25519_SECRETKEYBYTES];
  random_bytes(sizeof key, key);
  keypair(sender_pk, sender_sk);
  keypair(receiver_pk, receiver_sk);

  check_nonces_are_distinct(0, key, NULL, NULL);
  check_nonces_are_distinct(1, NULL, receiver_pk, sender_sk);

  const size_t sizes[4] = { 0, 1, 64 * 1024, 1024 * 1024 };
  for (unsigned int i = 0; i < 4; i++)
  {
    check_symmetric_round_trip(sizes[i]);
    check_asymmetric_round_trip(sizes[i], sender_pk, sender_sk, receiver_pk,
                                receiver_sk);
  }

  check_short_ciphertexts(key, sender_pk, receiver_sk);
  check_forged_empty_ciphertexts(key, sender_pk, receiver_sk);

  sodium_memzero(key, sizeof key);
  sodium_memzero(sender_sk, sizeof sender_sk);
  sodium_memzero(receiver_sk, sizeof receiver_sk);

  return check_summary("cryptography");
}
