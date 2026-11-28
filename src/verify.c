#include <stdint.h>
#include <string.h>

#include "../libsodium/src/libsodium/include/sodium/utils.h"

#include "demos.h"

#include "utils/utils.h"

/**
 * Verifies an ownership proof of current_commit for this domain and action
 * at time or height now. The proof must be version 2, Ed25519, unexpired
 * (now <= expiry, and an expiry of 0 is never valid), its identities and
 * previous commit must open current_commit and its signature must verify
 * under the proving identity's public key over the signed message described
 * in src/proof_message.c.
 *
 * Returns the number of identities in the proof (n - r, higher means higher
 * precedence) on success; -1 if PROOF_LEN is shorter than a one-identity
 * proof or longer than DEMOS_PROOF_LEN(DEMOS_PROOF_MAX_IDENTITIES); -2 if
 * PROOF_LEN is not DEMOS_PROOF_LEN of a whole number of identities; -3 for
 * an unknown version; -4 for an unknown suite; -5 if the expiry is 0; -6 if
 * the proof has expired; -7 if the identities do not open current_commit;
 * -8 if the signature does not verify.
 */
int
verify_proof(const unsigned int PROOF_LEN,
             const uint8_t domain[DEMOS_PROOF_DOMAIN_BYTES],
             const uint8_t action[DEMOS_PROOF_ACTION_BYTES], const uint64_t now,
             const uint8_t current_commit[crypto_hash_sha512_BYTES],
             const uint8_t *proof)
{
  if (PROOF_LEN < demos_proof_length(1)
      || PROOF_LEN > demos_proof_length(DEMOS_PROOF_MAX_IDENTITIES))
    return -1;

  if ((PROOF_LEN - DEMOS_PROOF_FIXED_BYTES) % DEMOS_PROOF_IDENTITY_BYTES != 0)
    return -2;

  const uint64_t IDENTITIES_LEN
      = (PROOF_LEN - DEMOS_PROOF_FIXED_BYTES) / DEMOS_PROOF_IDENTITY_BYTES;

  if (proof[DEMOS_PROOF_VERSION_OFFSET] != DEMOS_PROOF_VERSION) return -3;
  if (proof[DEMOS_PROOF_SUITE_OFFSET] != DEMOS_PROOF_SUITE_ED25519) return -4;

  const uint64_t expiry = demos_load_u64_be(&proof[DEMOS_PROOF_EXPIRY_OFFSET]);
  if (expiry == 0) return -5;
  if (now > expiry) return -6;

  const uint8_t *previous_commit = &proof[DEMOS_PROOF_PREVIOUS_OFFSET];
  const uint8_t *identities = &proof[DEMOS_PROOF_IDENTITIES_OFFSET];
  const uint8_t *signer = identities;

  uint8_t details[crypto_auth_hmacsha512_BYTES];
  uint8_t chain_key[crypto_auth_hmacsha512_BYTES];
  uint8_t computed[crypto_hash_sha512_BYTES];
  uint8_t message[crypto_hash_sha512_BYTES];

  // D_r = HMAC(s_r, pk_r)
  crypto_auth_hmacsha512(details, signer, crypto_sign_ed25519_PUBLICKEYBYTES,
                         signer + crypto_sign_ed25519_PUBLICKEYBYTES);

  for (uint64_t i = 1; i < IDENTITIES_LEN; i++)
  {
    const uint8_t *later = identities + i * DEMOS_PROOF_IDENTITY_BYTES;

    // k_j = HMAC(nonce_j, D_{j-1})[0:32], D_j = HMAC(k_j, pk_j)
    crypto_auth_hmacsha512(chain_key, details, crypto_auth_hmacsha512_BYTES,
                           later + crypto_sign_ed25519_PUBLICKEYBYTES);
    crypto_auth_hmacsha512(details, later, crypto_sign_ed25519_PUBLICKEYBYTES,
                           chain_key);
  }

  commit(computed, previous_commit, details);
  if (sodium_memcmp(computed, current_commit, crypto_hash_sha512_BYTES) != 0)
    return -7;

  demos_proof_message(message, DEMOS_PROOF_VERSION, domain,
                      DEMOS_PROOF_SUITE_ED25519, current_commit,
                      previous_commit, IDENTITIES_LEN, action, expiry);

  if (crypto_sign_ed25519_verify_detached(
          &proof[PROOF_LEN - crypto_sign_ed25519_BYTES], message,
          sizeof message, signer)
      != 0)
    return -8;

  return (int)IDENTITIES_LEN;
}
