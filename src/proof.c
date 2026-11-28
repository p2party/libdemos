#include <stdint.h>
#include <string.h>

#include "../libsodium/src/libsodium/include/sodium/utils.h"

#include "demos.h"

#include "utils/utils.h"

/**
 * Proves that the holder of secret_key owns current_commit, for one action
 * in one domain until expiry. The identities are the receiver's nonces and
 * public keys in ladder order; the secret key's identity r proves and
 * PROOF_LEN must be DEMOS_PROOF_LEN(IDENTITIES_LEN - r). The layout of the
 * proof and of the signed message is described in src/proof_message.c and
 * include/demos.h.
 *
 * Returns 0; -1 if IDENTITIES_LEN is 0 or above DEMOS_PROOF_MAX_IDENTITIES;
 * -2 if expiry is 0; -3 if PROOF_LEN is not the length of a proof with 1 to
 * IDENTITIES_LEN identities; -4 if the secret key's public key is not one of
 * the identities; -5 if PROOF_LEN does not match that identity's position;
 * -6 if the identities and previous_commit do not open current_commit; -7
 * if signing fails. On any error the proof buffer holds no secret: it is
 * untouched on -1 to -5 and wiped on -6 and -7.
 */
int
generate_proof(const unsigned int PROOF_LEN, const unsigned int IDENTITIES_LEN,
               const uint8_t domain[DEMOS_PROOF_DOMAIN_BYTES],
               const uint8_t action[DEMOS_PROOF_ACTION_BYTES],
               const uint64_t expiry,
               const uint8_t current_commit[crypto_hash_sha512_BYTES],
               const uint8_t previous_commit[crypto_hash_sha512_BYTES],
               const uint8_t *nonces, const uint8_t *public_keys,
               const uint8_t secret_key[crypto_sign_ed25519_SECRETKEYBYTES],
               uint8_t *proof)
{
  if (IDENTITIES_LEN < 1 || IDENTITIES_LEN > DEMOS_PROOF_MAX_IDENTITIES)
    return -1;

  if (expiry == 0) return -2;

  if (PROOF_LEN < demos_proof_length(1)
      || PROOF_LEN > demos_proof_length(IDENTITIES_LEN)
      || (PROOF_LEN - DEMOS_PROOF_FIXED_BYTES) % DEMOS_PROOF_IDENTITY_BYTES
             != 0)
    return -3;

  size_t i, r = 0;
  int found = 0;

  for (i = 0; i < IDENTITIES_LEN; i++)
  {
    if (sodium_memcmp(&public_keys[i * crypto_sign_ed25519_PUBLICKEYBYTES],
                      &secret_key[crypto_sign_ed25519_SEEDBYTES],
                      crypto_sign_ed25519_PUBLICKEYBYTES)
        == 0)
    {
      r = i;
      found = 1;
      break;
    }
  }

  if (!found) return -4;

  const uint64_t IDENTITIES_IN_PROOF = IDENTITIES_LEN - r;
  if (PROOF_LEN != demos_proof_length(IDENTITIES_IN_PROOF)) return -5;

  uint8_t details[crypto_auth_hmacsha512_BYTES];
  uint8_t chain_key[crypto_auth_hmacsha512_BYTES];
  uint8_t computed[crypto_hash_sha512_BYTES];
  uint8_t message[crypto_hash_sha512_BYTES];
  unsigned long long SIGNATURE_LEN = 0;
  int res = 0;

  proof[DEMOS_PROOF_VERSION_OFFSET] = DEMOS_PROOF_VERSION;
  proof[DEMOS_PROOF_SUITE_OFFSET] = DEMOS_PROOF_SUITE_ED25519;
  demos_store_u64_be(&proof[DEMOS_PROOF_EXPIRY_OFFSET], expiry);
  memcpy(&proof[DEMOS_PROOF_PREVIOUS_OFFSET], previous_commit,
         crypto_hash_sha512_BYTES);

  uint8_t *identity = &proof[DEMOS_PROOF_IDENTITIES_OFFSET];

  // The proving identity's public key opens the ladder in the proof.
  memcpy(identity, &public_keys[r * crypto_sign_ed25519_PUBLICKEYBYTES],
         crypto_sign_ed25519_PUBLICKEYBYTES);

  // D_0 = HMAC(nonce_0, pk_0)
  crypto_auth_hmacsha512(details, &public_keys[0],
                         crypto_sign_ed25519_PUBLICKEYBYTES, &nonces[0]);
  if (r == 0)
  {
    memcpy(identity + crypto_sign_ed25519_PUBLICKEYBYTES, &nonces[0],
           crypto_auth_hmacsha512_KEYBYTES);
  }

  for (i = 1; i < IDENTITIES_LEN; i++)
  {
    // k_i = HMAC(nonce_i, D_{i-1})[0:32], D_i = HMAC(k_i, pk_i)
    crypto_auth_hmacsha512(chain_key, details, crypto_auth_hmacsha512_BYTES,
                           &nonces[i * crypto_auth_hmacsha512_KEYBYTES]);
    crypto_auth_hmacsha512(details,
                           &public_keys[i * crypto_sign_ed25519_PUBLICKEYBYTES],
                           crypto_sign_ed25519_PUBLICKEYBYTES, chain_key);

    if (i == r)
    {
      memcpy(identity + crypto_sign_ed25519_PUBLICKEYBYTES, chain_key,
             crypto_auth_hmacsha512_KEYBYTES);
    }
    else if (i > r)
    {
      uint8_t *later = identity + (i - r) * DEMOS_PROOF_IDENTITY_BYTES;
      memcpy(later, &public_keys[i * crypto_sign_ed25519_PUBLICKEYBYTES],
             crypto_sign_ed25519_PUBLICKEYBYTES);
      memcpy(later + crypto_sign_ed25519_PUBLICKEYBYTES,
             &nonces[i * crypto_auth_hmacsha512_KEYBYTES],
             crypto_auth_hmacsha512_KEYBYTES);
    }
  }

  commit(computed, previous_commit, details);
  if (sodium_memcmp(computed, current_commit, crypto_hash_sha512_BYTES) != 0)
  {
    res = -6;
    goto done;
  }

  demos_proof_message(message, DEMOS_PROOF_VERSION, domain,
                      DEMOS_PROOF_SUITE_ED25519, current_commit,
                      previous_commit, IDENTITIES_IN_PROOF, action, expiry);

  if (crypto_sign_ed25519_detached(
          &proof[PROOF_LEN - crypto_sign_ed25519_BYTES], &SIGNATURE_LEN,
          message, sizeof message, secret_key)
          != 0
      || SIGNATURE_LEN != crypto_sign_ed25519_BYTES)
  {
    res = -7;
    goto done;
  }

done:
  if (res != 0) sodium_memzero(proof, PROOF_LEN);
  sodium_memzero(details, sizeof details);
  sodium_memzero(chain_key, sizeof chain_key);

  return res;
}
