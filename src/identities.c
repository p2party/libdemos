#include <stdint.h>

#include "../libsodium/src/libsodium/include/sodium/randombytes.h"

#include "demos.h"
#include "utils/utils.h"

/**
 * Generate public-secret keypairs and nonces to calculate commit details.
 *
 * Returns 0; -1 if IDENTITIES_LEN is 0 or above DEMOS_PROOF_MAX_IDENTITIES
 * (a list that no proof could cover); -2 if libsodium cannot be
 * initialised; -3 if a key pair cannot be generated, in which case the
 * nonces and secret keys are wiped.
 */
int
generate_identities(const unsigned int IDENTITIES_LEN, uint8_t *nonces,
                    uint8_t *public_keys, uint8_t *secret_keys)
{
  if (IDENTITIES_LEN < 1 || IDENTITIES_LEN > DEMOS_PROOF_MAX_IDENTITIES)
    return -1;

  if (demos_init() != 0) return -2;

  for (size_t i = 0; i < IDENTITIES_LEN; i++)
  {
    randombytes_buf(&nonces[i * crypto_auth_hmacsha512_KEYBYTES],
                    crypto_auth_hmacsha512_KEYBYTES);

    if (crypto_sign_ed25519_keypair(
            &public_keys[i * crypto_sign_ed25519_PUBLICKEYBYTES],
            &secret_keys[i * crypto_sign_ed25519_SECRETKEYBYTES])
        != 0)
    {
      demos_wipe(nonces,
                 (size_t)IDENTITIES_LEN * crypto_auth_hmacsha512_KEYBYTES);
      demos_wipe(secret_keys,
                 (size_t)IDENTITIES_LEN * crypto_sign_ed25519_SECRETKEYBYTES);

      return -3;
    }
  }

  return 0;
}
