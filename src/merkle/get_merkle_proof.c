#include <stdint.h>
#include <string.h>

#include "../../libsodium/src/libsodium/include/sodium/crypto_hash_sha512.h"

/**
 * Writes the inclusion proof of leaf LEAF_INDEX in the RFC 9162 tree over
 * LEAVES_LEN 64-byte leaves: the sibling subtree hashes from the leaf level
 * up, 64 bytes each. A single-leaf tree has an empty proof. proof needs at
 * most 64 * 32 bytes (64 * ceil(log2(LEAVES_LEN)) for this tree).
 *
 * Returns the number of bytes written, a multiple of 64, or -1 if
 * LEAF_INDEX >= LEAVES_LEN and -2 if LEAVES_LEN * 64 bytes cannot be
 * addressed.
 */
int
get_merkle_proof(const unsigned int LEAVES_LEN, const uint8_t *leaves,
                 const unsigned int LEAF_INDEX, uint8_t *proof)
{
  if (LEAF_INDEX >= LEAVES_LEN) return -1;
  if ((size_t)LEAVES_LEN > SIZE_MAX / DEMOS_MERKLE_HASH_BYTES) return -2;

  /* Walk down from the root, recording the subtree beside the path at each
   * split, then write those subtrees' hashes from the leaf level up. */
  size_t starts[DEMOS_MERKLE_MAX_DEPTH], counts[DEMOS_MERKLE_MAX_DEPTH];
  size_t offset = 0, size = LEAVES_LEN, index = LEAF_INDEX, depth = 0;

  while (size > 1)
  {
    const size_t k = merkle_split(size);
    if (index < k)
    {
      starts[depth] = offset + k;
      counts[depth] = size - k;
      size = k;
    }
    else
    {
      starts[depth] = offset;
      counts[depth] = k;
      offset += k;
      index -= k;
      size -= k;
    }

    depth++;
  }

  for (size_t d = 0; d < depth; d++)
  {
    merkle_tree_hash(&leaves[starts[d] * DEMOS_MERKLE_HASH_BYTES], counts[d],
                     &proof[(depth - 1 - d) * DEMOS_MERKLE_HASH_BYTES]);
  }

  return (int)(depth * DEMOS_MERKLE_HASH_BYTES);
}
