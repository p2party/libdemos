#include <string.h>

#include "utils.h"

/* Returns 0, or -1 if libsodium cannot be initialised. */
int
keypair(uint8_t public_key[crypto_sign_ed25519_PUBLICKEYBYTES],
        uint8_t secret_key[crypto_sign_ed25519_SECRETKEYBYTES])
{
  if (demos_init() != 0) return -1;

  return crypto_sign_ed25519_keypair(public_key, secret_key);
}

int
keypair_from_seed(uint8_t public_key[crypto_sign_ed25519_PUBLICKEYBYTES],
                  uint8_t secret_key[crypto_sign_ed25519_SECRETKEYBYTES],
                  const uint8_t seed[crypto_sign_ed25519_SEEDBYTES])
{
  return crypto_sign_ed25519_seed_keypair(public_key, secret_key, seed);
}

int
keypair_from_secret_key(
    uint8_t public_key[crypto_sign_ed25519_PUBLICKEYBYTES],
    const uint8_t secret_key[crypto_sign_ed25519_SECRETKEYBYTES])
{
  memcpy(public_key, secret_key + crypto_sign_ed25519_SEEDBYTES,
         crypto_sign_ed25519_PUBLICKEYBYTES);

  return 0;
}

/* data may be NULL when DATA_LEN is 0. */
int
sign(const unsigned int DATA_LEN, const uint8_t *data,
     const uint8_t secret_key[crypto_sign_ed25519_SECRETKEYBYTES],
     uint8_t signature[crypto_sign_ed25519_BYTES])
{
  static const uint8_t empty[1] = { 0 };
  unsigned long long SIGNATURE_LEN = crypto_sign_ed25519_BYTES;

  return crypto_sign_ed25519_detached(signature, &SIGNATURE_LEN,
                                      DATA_LEN == 0 ? empty : data, DATA_LEN,
                                      secret_key);
}

/* Returns 0 if the signature is valid. data may be NULL when DATA_LEN is 0. */
int
verify(const unsigned int DATA_LEN, const uint8_t *data,
       const uint8_t public_key[crypto_sign_ed25519_PUBLICKEYBYTES],
       const uint8_t signature[crypto_sign_ed25519_BYTES])
{
  static const uint8_t empty[1] = { 0 };

  return crypto_sign_ed25519_verify_detached(
      signature, DATA_LEN == 0 ? empty : data, DATA_LEN, public_key);
}
