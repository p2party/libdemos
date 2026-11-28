#include <stdint.h>
#include <string.h>

#include "../../libsodium/src/libsodium/include/sodium/crypto_hash_sha512.h"

/**
 * Computes the root that an inclusion proof of PROOF_ARTIFACTS_LEN 64-byte
 * nodes leads to from leaf LEAF_INDEX of a tree of LEAVES_LEN leaves.
 *
 * Returns 0, or -1 if LEAF_INDEX >= LEAVES_LEN and -2 if
 * PROOF_ARTIFACTS_LEN is not the proof length that size and index require.
 * root is written only on success.
 */
int
get_merkle_root_from_proof(const unsigned int LEAVES_LEN,
                           const unsigned int LEAF_INDEX,
                           const uint8_t leaf[crypto_hash_sha512_BYTES],
                           const unsigned int PROOF_ARTIFACTS_LEN,
                           const uint8_t *proof,
                           uint8_t root[crypto_hash_sha512_BYTES])
{
  if (LEAF_INDEX >= LEAVES_LEN) return -1;

  if (merkle_root_from_path(LEAVES_LEN, LEAF_INDEX, leaf, PROOF_ARTIFACTS_LEN,
                            proof, root)
      != 0)
    return -2;

  return 0;
}
