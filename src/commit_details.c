#include <stdint.h>
#include <string.h>

#include "demos.h"

/**
 * The commit details are the HMAC-SHA512 ladder over the identities:
 * D_0 = HMAC(key nonce_0, pk_0) and, for i >= 1,
 * k_i = HMAC(key nonce_i, D_{i-1})[0:32] and D_i = HMAC(key k_i, pk_i).
 * Later identities take precedence over earlier ones in the ownership order.
 *
 * Returns 0; -1 if IDENTITIES_LEN is 0; -2 if it is above
 * DEMOS_PROOF_MAX_IDENTITIES. The chain keys are wiped.
 */
int
generate_commit_details(const unsigned int IDENTITIES_LEN,
                        const uint8_t *nonces, const uint8_t *public_keys,
                        uint8_t commit_details[crypto_auth_hmacsha512_BYTES])
{
  if (IDENTITIES_LEN < 1) return -1;
  if (IDENTITIES_LEN > DEMOS_PROOF_MAX_IDENTITIES) return -2;

  uint8_t chain_key[crypto_auth_hmacsha512_BYTES];

  crypto_auth_hmacsha512(commit_details, public_keys,
                         crypto_sign_ed25519_PUBLICKEYBYTES, nonces);

  for (size_t i = 1; i < IDENTITIES_LEN; i++)
  {
    crypto_auth_hmacsha512(chain_key, commit_details,
                           crypto_auth_hmacsha512_BYTES,
                           &nonces[i * crypto_auth_hmacsha512_KEYBYTES]);
    crypto_auth_hmacsha512(commit_details,
                           &public_keys[i * crypto_sign_ed25519_PUBLICKEYBYTES],
                           crypto_sign_ed25519_PUBLICKEYBYTES, chain_key);
  }

  demos_wipe(chain_key, sizeof chain_key);

  return 0;
}
