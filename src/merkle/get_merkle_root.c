#include <stdint.h>
#include <string.h>

#include "../../libsodium/src/libsodium/include/sodium/crypto_hash_sha512.h"

/**
 * Root of the RFC 9162 tree over LEAVES_LEN 64-byte leaves. No leaves give
 * SHA-512 of the empty string, and leaves may then be NULL.
 *
 * Returns 0, or -1 if LEAVES_LEN is above DEMOS_MERKLE_MAX_LEAVES (the
 * leaves would not fit in UINT_MAX bytes).
 */
int
get_merkle_root(const unsigned int LEAVES_LEN, const uint8_t *leaves,
                uint8_t root[crypto_hash_sha512_BYTES])
{
  static const uint8_t empty[1] = { 0 };

  if (LEAVES_LEN > DEMOS_MERKLE_MAX_LEAVES) return -1;

  if (LEAVES_LEN == 0)
  {
    crypto_hash_sha512(root, empty, 0);

    return 0;
  }

  merkle_tree_hash(leaves, LEAVES_LEN, root);

  return 0;
}
