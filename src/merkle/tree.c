#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "../../libsodium/src/libsodium/include/sodium/crypto_hash_sha512.h"
#include "../../libsodium/src/libsodium/include/sodium/utils.h"

/* The Merkle tree of RFC 9162, section 2.1, with SHA-512:
 *   leaf hash      H(0x00 || leaf)
 *   interior hash  H(0x01 || left || right)
 *   a tree of n > 1 leaves splits at the largest power of two below n, and a
 *   tree of no leaves hashes to H("").
 * Leaves are 64-byte values. A lone node is never paired with itself, and an
 * inclusion proof is the list of sibling subtree hashes from the leaf level
 * up, whose length is fixed by the tree size and the leaf index. Nothing here
 * allocates: trees have fewer than 2^32 leaves, so a proof has at most 32
 * nodes and the folding stack at most 33 entries. */

#define DEMOS_MERKLE_HASH_BYTES crypto_hash_sha512_BYTES
#define DEMOS_MERKLE_MAX_DEPTH 32

static void
merkle_leaf_hash(const uint8_t leaf[DEMOS_MERKLE_HASH_BYTES],
                 uint8_t out[DEMOS_MERKLE_HASH_BYTES])
{
  static const uint8_t prefix = 0x00;
  crypto_hash_sha512_state state;

  crypto_hash_sha512_init(&state);
  crypto_hash_sha512_update(&state, &prefix, 1);
  crypto_hash_sha512_update(&state, leaf, DEMOS_MERKLE_HASH_BYTES);
  crypto_hash_sha512_final(&state, out);
}

static void
merkle_node_hash(const uint8_t left[DEMOS_MERKLE_HASH_BYTES],
                 const uint8_t right[DEMOS_MERKLE_HASH_BYTES],
                 uint8_t out[DEMOS_MERKLE_HASH_BYTES])
{
  static const uint8_t prefix = 0x01;
  crypto_hash_sha512_state state;

  crypto_hash_sha512_init(&state);
  crypto_hash_sha512_update(&state, &prefix, 1);
  crypto_hash_sha512_update(&state, left, DEMOS_MERKLE_HASH_BYTES);
  crypto_hash_sha512_update(&state, right, DEMOS_MERKLE_HASH_BYTES);
  crypto_hash_sha512_final(&state, out);
}

/* Largest power of two strictly below n, for n >= 2. */
static size_t
merkle_split(const size_t n)
{
  size_t k = 1;
  while (k <= (n - 1) / 2)
    k *= 2;

  return k;
}

/* Root of the COUNT >= 1 leaves at leaves[0 .. COUNT * 64). Perfect subtrees
 * are merged as soon as two of equal size meet, so the stack holds the
 * binary decomposition of the leaves seen so far; folding it from the right
 * gives the RFC 9162 shape. */
static void
merkle_tree_hash(const uint8_t *leaves, const size_t COUNT,
                 uint8_t out[DEMOS_MERKLE_HASH_BYTES])
{
  uint8_t stack[DEMOS_MERKLE_MAX_DEPTH + 1][DEMOS_MERKLE_HASH_BYTES];
  size_t sizes[DEMOS_MERKLE_MAX_DEPTH + 1];
  size_t top = 0;

  for (size_t i = 0; i < COUNT; i++)
  {
    merkle_leaf_hash(&leaves[i * DEMOS_MERKLE_HASH_BYTES], stack[top]);
    sizes[top++] = 1;

    while (top >= 2 && sizes[top - 1] == sizes[top - 2])
    {
      merkle_node_hash(stack[top - 2], stack[top - 1], stack[top - 2]);
      sizes[top - 2] *= 2;
      top--;
    }
  }

  while (top >= 2)
  {
    merkle_node_hash(stack[top - 2], stack[top - 1], stack[top - 2]);
    sizes[top - 2] += sizes[top - 1];
    top--;
  }

  memcpy(out, stack[0], DEMOS_MERKLE_HASH_BYTES);
}

/* Number of nodes in the inclusion proof of leaf INDEX < SIZE. */
static size_t
merkle_proof_nodes(size_t SIZE, size_t INDEX)
{
  size_t nodes = 0;

  while (SIZE > 1)
  {
    const size_t k = merkle_split(SIZE);
    if (INDEX < k)
    {
      SIZE = k;
    }
    else
    {
      INDEX -= k;
      SIZE -= k;
    }

    nodes++;
  }

  return nodes;
}

/* RFC 9162, section 2.1.3.2: the root that PROOF_NODES sibling hashes lead
 * to from leaf INDEX of a tree of SIZE leaves. Returns -1 unless the number
 * of nodes is exactly the one the size and index require. */
static int
merkle_root_from_path(const uint64_t SIZE, const uint64_t INDEX,
                      const uint8_t leaf[DEMOS_MERKLE_HASH_BYTES],
                      const size_t PROOF_NODES, const uint8_t *proof,
                      uint8_t out[DEMOS_MERKLE_HASH_BYTES])
{
  if (INDEX >= SIZE || PROOF_NODES != merkle_proof_nodes(SIZE, INDEX))
    return -1;

  uint64_t position = INDEX, last = SIZE - 1;
  uint8_t current[DEMOS_MERKLE_HASH_BYTES];

  merkle_leaf_hash(leaf, current);

  for (size_t i = 0; i < PROOF_NODES; i++)
  {
    const uint8_t *node = &proof[i * DEMOS_MERKLE_HASH_BYTES];

    if (last == 0) return -1;

    if ((position & 1) == 1 || position == last)
    {
      merkle_node_hash(node, current, current);
      while ((position & 1) == 0 && position != 0)
      {
        position >>= 1;
        last >>= 1;
      }
    }
    else
    {
      merkle_node_hash(current, node, current);
    }

    position >>= 1;
    last >>= 1;
  }

  if (last != 0) return -1;

  memcpy(out, current, DEMOS_MERKLE_HASH_BYTES);

  return 0;
}
