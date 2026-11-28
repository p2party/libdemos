#include <stdint.h>
#include <string.h>

#include "../libsodium/src/libsodium/include/sodium/utils.h"

#include "demos.h"

/**
 * The commit that follows the previous commit in, for the commit details of
 * a new list of identities:
 *   TH("demos/commit/v2", details || in)
 * with TH(tag, m) = SHA-512(len(tag) || tag || m). The tag keeps commits out
 * of the Merkle tree's leaf (0x00) and interior (0x01) domains, so no commit
 * equals a tree node or the root of a two-leaf tree. generate_proof and
 * verify_proof recompute the commit with this function.
 *
 * out may alias in or details. Returns 0.
 */
int
commit(uint8_t out[crypto_hash_sha512_BYTES],
       const uint8_t in[crypto_hash_sha512_BYTES],
       const uint8_t details[crypto_auth_hmacsha512_BYTES])
{
  crypto_hash_sha512_state state;

  demos_tagged_hash_init(&state, DEMOS_COMMIT_TAG);
  crypto_hash_sha512_update(&state, details, crypto_auth_hmacsha512_BYTES);
  crypto_hash_sha512_update(&state, in, crypto_hash_sha512_BYTES);
  crypto_hash_sha512_final(&state, out);

  sodium_memzero(&state, sizeof state);

  return 0;
}
