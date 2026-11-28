#include <stdint.h>

#include "../libsodium/src/libsodium/include/sodium/crypto_hash_sha512.h"

#include "../include/demos.h"

/* The statement an ownership proof signs, version 2:
 *
 *   TH("demos/proof/v2", version || domain || suite || current commit
 *      || previous commit || identities || action || expiry)
 *
 * with TH(tag, m) = SHA-512(len(tag) || tag || m) (demos_tagged_hash_init,
 * src/utils/tagged_hash.c, which an includer includes first), the domain 32
 * bytes, identities and expiry as 8 big-endian bytes and the action 64
 * bytes. generate_proof and verify_proof sign and check it for Ed25519; the
 * ledger's move verifier (ledger/move.c) includes this file and builds each
 * spend's authorization statement with the same function, so the two
 * cannot drift apart. */

#define DEMOS_PROOF_TAG "demos/proof/v2"

static void
demos_store_u64_be(uint8_t out[8], uint64_t value)
{
  for (int i = 7; i >= 0; i--)
  {
    out[i] = (uint8_t)value;
    value >>= 8;
  }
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
