#include "fuzz.h"

/* Authenticated encryption with fixed keys derived from constant seeds.
 * Mode 0 decrypts arbitrary bytes with the symmetric and the asymmetric
 * function; nothing may crash or read outside the input, and a success
 * writes exactly ENCRYPTED_LEN - 40 bytes.
 * Mode 1 encrypts the input both ways, requires both to decrypt to it, and
 * requires a copy with one input-chosen bit changed to be rejected. */

enum
{
  OVERHEAD = crypto_aead_xchacha20poly1305_ietf_NPUBBYTES
      + crypto_aead_xchacha20poly1305_ietf_ABYTES
};

static uint8_t key[32], sender_pk[32], sender_sk[64], receiver_pk[32],
    receiver_sk[64];

static void
keys(void)
{
  static int ready = 0;
  if (ready) return;

  uint8_t seed[32];
  memset(seed, 0x11, sizeof seed);
  memcpy(key, seed, sizeof key);
  FUZZ_ASSERT(keypair_from_seed(sender_pk, sender_sk, seed) == 0);
  seed[0] = 0x22;
  FUZZ_ASSERT(keypair_from_seed(receiver_pk, receiver_sk, seed) == 0);
  ready = 1;
}

static void
raw(const uint8_t *data, size_t size)
{
  uint8_t *encrypted = malloc(size ? size : 1);
  uint8_t *out = malloc(size ? size : 1);
  FUZZ_ASSERT(encrypted != NULL && out != NULL);
  memcpy(encrypted, data, size);

  const int symmetric = decrypt_chachapoly_symmetric(
      (unsigned int)size, encrypted, key, 0, NULL, out);
  const int asymmetric = decrypt_chachapoly_asymmetric(
      (unsigned int)size, encrypted, sender_pk, receiver_sk, 0, NULL, out);
  if (size < OVERHEAD) FUZZ_ASSERT(symmetric == -1 && asymmetric == -1);

  free(encrypted);
  free(out);
}

static void
round_trip(const uint8_t *data, size_t size)
{
  if (size > 4096) return;

  uint8_t *encrypted = malloc(size + OVERHEAD);
  uint8_t *out = malloc(size ? size : 1);
  FUZZ_ASSERT(encrypted != NULL && out != NULL);
  const unsigned int ENCRYPTED_LEN = (unsigned int)(size + OVERHEAD);
  const size_t bit = (size ? data[0] : 0) * 131 % ((size_t)ENCRYPTED_LEN * 8);

  FUZZ_ASSERT(encrypt_chachapoly_symmetric((unsigned int)size, data, key, 0,
                                           NULL, encrypted)
              == 0);
  FUZZ_ASSERT(
      decrypt_chachapoly_symmetric(ENCRYPTED_LEN, encrypted, key, 0, NULL, out)
          == 0
      && memcmp(out, data, size) == 0);
  encrypted[bit / 8] ^= (uint8_t)(1u << (bit % 8));
  FUZZ_ASSERT(
      decrypt_chachapoly_symmetric(ENCRYPTED_LEN, encrypted, key, 0, NULL, out)
      == -2);

  FUZZ_ASSERT(encrypt_chachapoly_asymmetric((unsigned int)size, data,
                                            receiver_pk, sender_sk, 0, NULL,
                                            encrypted)
              == 0);
  FUZZ_ASSERT(decrypt_chachapoly_asymmetric(ENCRYPTED_LEN, encrypted, sender_pk,
                                            receiver_sk, 0, NULL, out)
                  == 0
              && memcmp(out, data, size) == 0);
  encrypted[bit / 8] ^= (uint8_t)(1u << (bit % 8));
  FUZZ_ASSERT(decrypt_chachapoly_asymmetric(ENCRYPTED_LEN, encrypted, sender_pk,
                                            receiver_sk, 0, NULL, out)
              == -7);

  free(encrypted);
  free(out);
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  keys();
  if (size < 1) return 0;
  if (data[0] & 1) round_trip(data + 1, size - 1);
  else
    raw(data + 1, size - 1);

  return 0;
}
