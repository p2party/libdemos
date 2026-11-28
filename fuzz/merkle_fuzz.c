#include "expand.h"

/* Merkle trees.
 * Mode 0 verifies arbitrary proofs: size (4) || index (4) || leaf (64) ||
 * root (64) || nodes. Nothing may crash, and a proof that verifies must
 * also give that root through get_merkle_root_from_proof.
 * Mode 1 builds a tree of 1 to 300 input-derived leaves and compares its
 * root with a reference RFC 9162 implementation written here; every proof
 * it produces must verify, and the same proof with one changed bit, at
 * another index, at another size or with one node more or less must not. */

enum
{
  H = crypto_hash_sha512_BYTES,
  MAX_LEAVES = 300
};

static uint32_t
load32(const uint8_t *p)
{
  return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8
         | p[3];
}

static void
raw(const uint8_t *data, size_t size)
{
  if (size < 8 + 2 * H) return;

  const uint32_t leaves = load32(data), index = load32(data + 4);
  const size_t nodes = (size - 8 - 2 * H) / H;
  uint8_t *proof = malloc(nodes ? nodes * H : 1), root[H];
  FUZZ_ASSERT(proof != NULL);
  memcpy(proof, data + 8 + 2 * H, nodes * H);

  const int verified = verify_merkle_proof(
      leaves, index, data + 8, data + 8 + H, (unsigned int)nodes, proof);
  const int computed = get_merkle_root_from_proof(
      leaves, index, data + 8, (unsigned int)nodes, proof, root);
  if (verified == 0)
    FUZZ_ASSERT(computed == 0 && memcmp(root, data + 8 + H, H) == 0);

  free(proof);
}

static void
reference_root(const uint8_t *leaves, size_t n, uint8_t out[H])
{
  uint8_t input[1 + 2 * H];
  if (n == 1)
  {
    input[0] = 0x00;
    memcpy(input + 1, leaves, H);
    crypto_hash_sha512(out, input, 1 + H);
    return;
  }

  size_t k = 1;
  while (2 * k < n)
    k *= 2;
  input[0] = 0x01;
  reference_root(leaves, k, input + 1);
  reference_root(leaves + k * H, n - k, input + 1 + H);
  crypto_hash_sha512(out, input, sizeof input);
}

static void
round_trip(const uint8_t *data, size_t size)
{
  static uint8_t leaves[MAX_LEAVES * H];
  uint8_t header[4], root[H], reference[H], other[H];
  uint8_t proof[DEMOS_MERKLE_MAX_PROOF_BYTES + H];

  fuzz_expand(data, size, 2, header, sizeof header);
  const unsigned int n
      = 1 + (header[0] | (unsigned int)header[1] << 8) % MAX_LEAVES;
  const unsigned int index = (header[2] | (unsigned int)header[3] << 8) % n;
  fuzz_expand(data, size, 3, leaves, (size_t)n * H);

  FUZZ_ASSERT(get_merkle_root(n, leaves, root) == 0);
  reference_root(leaves, n, reference);
  FUZZ_ASSERT(memcmp(root, reference, H) == 0);

  const int len = get_merkle_proof(n, leaves, index, proof);
  FUZZ_ASSERT(len >= 0 && len % H == 0);
  const unsigned int nodes = (unsigned int)len / H;
  const uint8_t *leaf = &leaves[(size_t)index * H];

  FUZZ_ASSERT(verify_merkle_proof(n, index, leaf, root, nodes, proof) == 0);
  FUZZ_ASSERT(get_merkle_root_from_proof(n, index, leaf, nodes, proof, other)
                  == 0
              && memcmp(other, root, H) == 0);

  if (n > 1)
  {
    FUZZ_ASSERT(
        verify_merkle_proof(n, (index + 1) % n, leaf, root, nodes, proof) != 0);
  }
  FUZZ_ASSERT(verify_merkle_proof(n, index, leaf, root, nodes + 1, proof) != 0);
  if (nodes > 0)
  {
    FUZZ_ASSERT(verify_merkle_proof(n, index, leaf, root, nodes - 1, proof)
                != 0);
    const size_t bit = (size_t)(header[0] ^ header[3]) * 8 % ((size_t)len * 8);
    proof[bit / 8] ^= (uint8_t)(1u << (bit % 8));
    FUZZ_ASSERT(verify_merkle_proof(n, index, leaf, root, nodes, proof) != 0);
  }
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  if (size < 1) return 0;
  if (data[0] & 1) round_trip(data + 1, size - 1);
  else
    raw(data + 1, size - 1);

  return 0;
}
