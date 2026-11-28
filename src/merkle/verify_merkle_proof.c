#include <stdint.h>
#include <string.h>

#include "../../libsodium/src/libsodium/include/sodium/crypto_hash_sha512.h"
#include "../../libsodium/src/libsodium/include/sodium/utils.h"

/**
 * Verifies that leaf is leaf LEAF_INDEX of the tree of LEAVES_LEN leaves
 * whose root is root, given an inclusion proof of PROOF_ARTIFACTS_LEN
 * 64-byte nodes. The caller must authenticate the tree size together with
 * the root.
 *
 * Returns 0 if the proof is valid, 1 if it leads to another root, -1 if
 * LEAF_INDEX >= LEAVES_LEN and -2 if PROOF_ARTIFACTS_LEN is not the proof
 * length that size and index require.
 */
int
verify_merkle_proof(const unsigned int LEAVES_LEN,
                    const unsigned int LEAF_INDEX,
                    const uint8_t leaf[crypto_hash_sha512_BYTES],
                    const uint8_t root[crypto_hash_sha512_BYTES],
                    const unsigned int PROOF_ARTIFACTS_LEN,
                    const uint8_t *proof)
{
  uint8_t computed[crypto_hash_sha512_BYTES];

  if (LEAF_INDEX >= LEAVES_LEN) return -1;

  if (merkle_root_from_path(LEAVES_LEN, LEAF_INDEX, leaf, PROOF_ARTIFACTS_LEN,
                            proof, computed)
      != 0)
    return -2;

  if (sodium_memcmp(computed, root, crypto_hash_sha512_BYTES) != 0) return 1;

  return 0;
}
