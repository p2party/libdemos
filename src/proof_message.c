#include <stdint.h>
#include <string.h>

#include "../libsodium/src/libsodium/include/sodium/crypto_auth_hmacsha512.h"
#include "../libsodium/src/libsodium/include/sodium/crypto_hash_sha512.h"
#include "../libsodium/src/libsodium/include/sodium/crypto_sign_ed25519.h"
#include "../libsodium/src/libsodium/include/sodium/utils.h"

#include "../include/demos.h"

/* Ownership proof, wire format version 2:
 *
 *   offset  size  field
 *        0     1  version (2)
 *        1     1  suite (1 = Ed25519)
 *        2     8  expiry, big-endian
 *       10    64  previous commit
 *       74    32  public key of the proving identity r
 *      106    32  its opening: nonce_0 if r = 0, else the chain key k_r
 *      138  64*m  public key || nonce of each identity after r
 *   end-64    64  signature by identity r over the signed message
 *
 * where m = identities - 1 and identities = n - r is the number of
 * identities in the proof. The signed message is
 *
 *   TH("demos/proof/v2", version || domain || suite || current commit
 *      || previous commit || identities || action || expiry)
 *
 * with TH(tag, m) = SHA-512(len(tag) || tag || m), the domain 32 bytes,
 * identities and expiry as 8 big-endian bytes and the action 64 bytes. */

#define DEMOS_PROOF_TAG "demos/proof/v2"

enum
{
  DEMOS_PROOF_VERSION_OFFSET = 0,
  DEMOS_PROOF_SUITE_OFFSET = 1,
  DEMOS_PROOF_EXPIRY_OFFSET = 2,
  DEMOS_PROOF_PREVIOUS_OFFSET = 10,
  DEMOS_PROOF_IDENTITIES_OFFSET = DEMOS_PROOF_PREVIOUS_OFFSET
      + crypto_hash_sha512_BYTES
};

static void
demos_store_u64_be(uint8_t out[8], uint64_t value)
{
  for (int i = 7; i >= 0; i--)
  {
    out[i] = (uint8_t)value;
    value >>= 8;
  }
}

static uint64_t
demos_load_u64_be(const uint8_t in[8])
{
  uint64_t value = 0;
  for (int i = 0; i < 8; i++)
    value = (value << 8) | in[i];

  return value;
}

/* Proof length for a number of identities, or 0 if the number is not between
 * 1 and DEMOS_PROOF_MAX_IDENTITIES. */
static uint64_t
demos_proof_length(const uint64_t IDENTITIES)
{
  if (IDENTITIES < 1 || IDENTITIES > DEMOS_PROOF_MAX_IDENTITIES) return 0;

  return DEMOS_PROOF_FIXED_BYTES + IDENTITIES * DEMOS_PROOF_IDENTITY_BYTES;
}

static void
demos_proof_message(uint8_t out[crypto_hash_sha512_BYTES],
                    const uint8_t version,
                    const uint8_t domain[DEMOS_PROOF_DOMAIN_BYTES],
                    const uint8_t suite,
                    const uint8_t current_commit[crypto_hash_sha512_BYTES],
                    const uint8_t previous_commit[crypto_hash_sha512_BYTES],
                    const uint64_t identities,
                    const uint8_t action[DEMOS_PROOF_ACTION_BYTES],
                    const uint64_t expiry)
{
  crypto_hash_sha512_state state;
  uint8_t identities_be[8], expiry_be[8];

  demos_store_u64_be(identities_be, identities);
  demos_store_u64_be(expiry_be, expiry);

  demos_tagged_hash_init(&state, DEMOS_PROOF_TAG);
  crypto_hash_sha512_update(&state, &version, 1);
  crypto_hash_sha512_update(&state, domain, DEMOS_PROOF_DOMAIN_BYTES);
  crypto_hash_sha512_update(&state, &suite, 1);
  crypto_hash_sha512_update(&state, current_commit, crypto_hash_sha512_BYTES);
  crypto_hash_sha512_update(&state, previous_commit, crypto_hash_sha512_BYTES);
  crypto_hash_sha512_update(&state, identities_be, sizeof identities_be);
  crypto_hash_sha512_update(&state, action, DEMOS_PROOF_ACTION_BYTES);
  crypto_hash_sha512_update(&state, expiry_be, sizeof expiry_be);
  crypto_hash_sha512_final(&state, out);
}
