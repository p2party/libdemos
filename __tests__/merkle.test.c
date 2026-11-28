#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../include/demos.h"
#include "check.h"

#ifndef DEMOS_VECTORS
#define DEMOS_VECTORS "__tests__/vectors/merkle.txt"
#endif

enum
{
  H = crypto_hash_sha512_BYTES,
  MAX_LEAVES = 128
};

/* Decodes 2 * out_len hex digits, which must end the token. */
static int
hex_decode(const char *hex, uint8_t *out, size_t out_len)
{
  for (size_t i = 0; i < out_len; i++)
  {
    unsigned int byte;
    if (sscanf(&hex[2 * i], "%2x", &byte) != 1) return -1;
    out[i] = (uint8_t)byte;
  }

  return hex[2 * out_len] == '\0' || hex[2 * out_len] == ' '
                 || hex[2 * out_len] == '\n' || hex[2 * out_len] == '\r'
             ? 0
             : -1;
}

/* Leaf i of every test tree: SHA-512 of i as four big-endian bytes, as in
 * vectors/merkle.py. */
static void
make_leaves(const unsigned int COUNT, uint8_t *leaves)
{
  for (unsigned int i = 0; i < COUNT; i++)
  {
    const uint8_t be[4] = { (uint8_t)(i >> 24), (uint8_t)(i >> 16),
                            (uint8_t)(i >> 8), (uint8_t)i };
    crypto_hash_sha512(&leaves[i * H], be, sizeof be);
  }
}

/* RFC 9162 hashes written out independently of the library. */
static void
leaf_hash(const uint8_t leaf[H], uint8_t out[H])
{
  uint8_t input[1 + H];
  input[0] = 0x00;
  memcpy(input + 1, leaf, H);
  crypto_hash_sha512(out, input, sizeof input);
}

static void
node_hash(const uint8_t left[H], const uint8_t right[H], uint8_t out[H])
{
  uint8_t input[1 + 2 * H];
  input[0] = 0x01;
  memcpy(input + 1, left, H);
  memcpy(input + 1 + H, right, H);
  crypto_hash_sha512(out, input, sizeof input);
}

static unsigned int
expected_proof_nodes(const unsigned int SIZE, const unsigned int INDEX)
{
  if (SIZE <= 1) return 0;

  unsigned int k = 1;
  while (2 * k < SIZE)
    k *= 2;

  return 1
         + (INDEX < k ? expected_proof_nodes(k, INDEX)
                      : expected_proof_nodes(SIZE - k, INDEX - k));
}

/* Roots, proofs and a commit from the independent Python model. */
static void
check_vectors(const char *path)
{
  FILE *file = fopen(path, "r");
  if (file == NULL)
  {
    CHECK(0, "open known-answer vectors %s", path);
    return;
  }

  static uint8_t leaves[MAX_LEAVES * H];
  static uint8_t expected[DEMOS_MERKLE_MAX_PROOF_BYTES],
      proof[DEMOS_MERKLE_MAX_PROOF_BYTES];
  static char line[8192], hex[8192], hex2[256], hex3[256];
  unsigned int roots = 0, proofs = 0, commits = 0, wrong = 0;

  while (fgets(line, sizeof line, file) != NULL)
  {
    unsigned int size, index;
    uint8_t root[H], computed[H];

    if (line[0] == '#' || line[0] == '\n') continue;

    if (sscanf(line, "root %u %8191s", &size, hex) == 2 && size <= MAX_LEAVES)
    {
      make_leaves(size, leaves);
      if (hex_decode(hex, root, H) != 0
          || get_merkle_root(size, size ? leaves : NULL, computed) != 0
          || memcmp(root, computed, H) != 0)
      {
        printf("FAIL: vector root of %u leaves\n", size);
        wrong++;
      }
      roots++;
    }
    else if (sscanf(line, "proof %u %u %8191s", &size, &index, hex) == 3
             && size <= MAX_LEAVES)
    {
      const size_t nodes = strcmp(hex, "-") == 0 ? 0 : strlen(hex) / (2 * H);
      make_leaves(size, leaves);
      get_merkle_root(size, leaves, root);
      const int len = get_merkle_proof(size, leaves, index, proof);
      if ((nodes > 0 && hex_decode(hex, expected, nodes * H) != 0)
          || len != (int)(nodes * H) || memcmp(proof, expected, nodes * H) != 0
          || verify_merkle_proof(size, index, &leaves[index * H], root,
                                 (unsigned int)nodes, expected)
                 != 0)
      {
        printf("FAIL: vector proof of leaf %u of %u\n", index, size);
        wrong++;
      }
      proofs++;
    }
    else if (sscanf(line, "commit %255s %255s %255s", hex, hex2, hex3) == 3)
    {
      uint8_t details[H], previous[H];
      if (hex_decode(hex, details, H) != 0 || hex_decode(hex2, previous, H) != 0
          || hex_decode(hex3, root, H) != 0
          || commit(computed, previous, details) != 0
          || memcmp(computed, root, H) != 0)
      {
        printf("FAIL: vector commit\n");
        wrong++;
      }
      commits++;
    }
    else
    {
      printf("FAIL: unreadable vector line: %s", line);
      wrong++;
    }
  }
  fclose(file);

  CHECK(wrong == 0 && roots > 0 && proofs > 0 && commits > 0,
        "known-answer vectors: %u roots, %u proofs and %u commit match the "
        "independent RFC 9162 model (%u wrong)",
        roots, proofs, commits, wrong);
}

/* Every leaf of trees of 1 to 65 leaves proves and verifies; the proof has
 * exactly the RFC 9162 length; it does not verify at any other index or
 * against the root of a tree one leaf larger or smaller; one node more or
 * less is rejected. (As in RFC 9162 the root does not commit to the size,
 * so a verifier authenticates the size together with the root.) */
static void
check_every_leaf(void)
{
  static uint8_t leaves[MAX_LEAVES * H];
  uint8_t root[H], bigger_root[H], smaller_root[H], from_proof[H],
      proof[DEMOS_MERKLE_MAX_PROOF_BYTES + H];
  unsigned int failures = 0, wrong_index_accepted = 0, wrong_size_accepted = 0,
               wrong_length_accepted = 0, checked = 0;

  for (unsigned int size = 1; size <= 65; size++)
  {
    make_leaves(size + 1, leaves);
    get_merkle_root(size, leaves, root);
    get_merkle_root(size + 1, leaves, bigger_root);
    get_merkle_root(size - 1, leaves, smaller_root);

    for (unsigned int index = 0; index < size; index++)
    {
      const uint8_t *leaf = &leaves[index * H];
      const int len = get_merkle_proof(size, leaves, index, proof);
      const unsigned int nodes = len > 0 ? (unsigned int)len / H : 0;

      if (len != (int)(expected_proof_nodes(size, index) * H)
          || verify_merkle_proof(size, index, leaf, root, nodes, proof) != 0
          || get_merkle_root_from_proof(size, index, leaf, nodes, proof,
                                        from_proof)
                 != 0
          || memcmp(from_proof, root, H) != 0)
        failures++;

      for (unsigned int other = 0; other < size; other++)
        if (other != index
            && verify_merkle_proof(size, other, leaf, root, nodes, proof) == 0)
          wrong_index_accepted++;

      if (verify_merkle_proof(size + 1, index, leaf, bigger_root, nodes, proof)
              == 0
          || (size > index + 1
              && verify_merkle_proof(size - 1, index, leaf, smaller_root, nodes,
                                     proof)
                     == 0))
        wrong_size_accepted++;

      memset(&proof[nodes * H], 0, H);
      if (verify_merkle_proof(size, index, leaf, root, nodes + 1, proof) != -2
          || (nodes > 0
              && verify_merkle_proof(size, index, leaf, root, nodes - 1, proof)
                     != -2))
        wrong_length_accepted++;

      checked++;
    }
  }

  CHECK(failures == 0,
        "all %u leaves of trees of 1 to 65 leaves prove and "
        "verify with proofs of the RFC 9162 length (%u failures)",
        checked, failures);
  CHECK(wrong_index_accepted == 0,
        "a proof for index i verifies at no other index j (%u accepted)",
        wrong_index_accepted);
  CHECK(wrong_size_accepted == 0,
        "a proof for n leaves verifies against neither the n + 1 nor the "
        "n - 1 leaf root (%u accepted)",
        wrong_size_accepted);
  CHECK(wrong_length_accepted == 0,
        "a proof with one node more or one node less is rejected with -2 "
        "(%u not rejected)",
        wrong_length_accepted);
}

/* The four demonstrations of the audit (SEC-LIB-6) no longer collide. */
static void
check_audit_demonstrations(void)
{
  static uint8_t leaves[16 * H];
  uint8_t root3[H], root4[H], root8[H], other[H], pair[2 * H], blob[2 * H];
  uint8_t l[8][H], n[4][H], n4567[H], n0123[H];

  /* 1. [A, B, C] and [A, B, C, C]. */
  make_leaves(3, leaves);
  memcpy(&leaves[3 * H], &leaves[2 * H], H);
  get_merkle_root(3, leaves, root3);
  get_merkle_root(4, leaves, root4);
  CHECK(memcmp(root3, root4, H) != 0,
        "root([A, B, C]) differs from root([A, B, C, C])");

  /* 2. An interior node offered as a leaf. In the 8-leaf tree, n01 with its
   * true siblings n23 and n4567, or any shorter list, verifies at no size
   * and index. */
  make_leaves(8, leaves);
  get_merkle_root(8, leaves, root8);
  for (int i = 0; i < 8; i++)
    leaf_hash(&leaves[i * H], l[i]);
  for (int i = 0; i < 4; i++)
    node_hash(l[2 * i], l[2 * i + 1], n[i]);
  node_hash(n[2], n[3], n4567);
  node_hash(n[0], n[1], n0123);
  uint8_t forged[3 * H];
  memcpy(forged, n[1], H);
  memcpy(forged + H, n4567, H);
  unsigned int accepted = 0;
  for (unsigned int size = 1; size <= 16; size++)
    for (unsigned int index = 0; index < size; index++)
      for (unsigned int nodes = 0; nodes <= 2; nodes++)
        if (verify_merkle_proof(size, index, n[0], root8, nodes, forged) == 0)
          accepted++;
  memcpy(forged, n4567, H);
  for (unsigned int size = 1; size <= 16; size++)
    for (unsigned int index = 0; index < size; index++)
      if (verify_merkle_proof(size, index, n0123, root8, 1, forged) == 0)
        accepted++;
  node_hash(n0123, n4567, other);
  CHECK(accepted == 0 && memcmp(other, root8, H) == 0,
        "an interior node of an 8-leaf tree verifies as a leaf at no size "
        "and index (%u accepted)",
        accepted);

  /* 3. A 128-byte leaf as a second preimage. A binding that hashes each
   * leaf's data to 64 bytes turns the 128-byte leaves l0 || l1 and l2 || l3
   * (or v0 || v1 and v2 || v3) into two leaves; their tree must not have
   * the 4-leaf root, nor may the interior nodes themselves as leaves. */
  make_leaves(4, leaves);
  get_merkle_root(4, leaves, root4);
  memcpy(blob, l[0], H);
  memcpy(blob + H, l[1], H);
  crypto_hash_sha512(pair, blob, sizeof blob);
  memcpy(blob, l[2], H);
  memcpy(blob + H, l[3], H);
  crypto_hash_sha512(pair + H, blob, sizeof blob);
  get_merkle_root(2, pair, other);
  int collisions = memcmp(other, root4, H) == 0;
  crypto_hash_sha512(pair, leaves, 2 * H);
  crypto_hash_sha512(pair + H, leaves + 2 * H, 2 * H);
  get_merkle_root(2, pair, other);
  collisions += memcmp(other, root4, H) == 0;
  memcpy(pair, n[0], H);
  memcpy(pair + H, n[1], H);
  get_merkle_root(2, pair, other);
  collisions += memcmp(other, root4, H) == 0;
  CHECK(collisions == 0,
        "two leaves made from the 128-byte concatenations of a 4-leaf tree's "
        "children do not reproduce its root (%d collisions)",
        collisions);

  /* 4. commit(D, prev) and the trees and nodes over D and prev. */
  uint8_t details[H], previous[H], commitment[H], old_commit[H];
  crypto_hash_sha512(details, (const uint8_t *)"details", 7);
  crypto_hash_sha512(previous, (const uint8_t *)"previous", 8);
  commit(commitment, previous, details);
  memcpy(pair, details, H);
  memcpy(pair + H, previous, H);
  crypto_hash_sha512(old_commit, pair, sizeof pair);
  collisions = memcmp(commitment, old_commit, H) == 0;
  get_merkle_root(2, pair, other);
  collisions += memcmp(commitment, other, H) == 0;
  node_hash(details, previous, other);
  collisions += memcmp(commitment, other, H) == 0;
  leaf_hash(details, other);
  collisions += memcmp(commitment, other, H) == 0;
  memcpy(pair, previous, H);
  memcpy(pair + H, details, H);
  get_merkle_root(2, pair, other);
  collisions += memcmp(commitment, other, H) == 0;
  CHECK(collisions == 0,
        "commit(D, prev) equals neither SHA-512(D || prev), a two-leaf root "
        "over D and prev, an interior node over them nor a leaf hash (%d "
        "collisions)",
        collisions);
}

/* The single-artifact special case is gone: a single-leaf tree has an empty
 * proof, an honest two-leaf proof verifies, and the old junk proof that
 * offered the root as the element is rejected. */
static void
check_small_trees(void)
{
  uint8_t leaves[2 * H], root[H], expected[H],
      proof[DEMOS_MERKLE_MAX_PROOF_BYTES];

  make_leaves(2, leaves);
  get_merkle_root(1, leaves, root);
  leaf_hash(leaves, expected);
  const int len = get_merkle_proof(1, leaves, 0, proof);
  CHECK(len == 0 && memcmp(root, expected, H) == 0
            && verify_merkle_proof(1, 0, leaves, root, 0, NULL) == 0,
        "a single-leaf tree's root is its leaf hash and its proof is empty "
        "(%d bytes)",
        len);

  uint8_t junk[H];
  memset(junk, 0xEE, sizeof junk);
  CHECK(verify_merkle_proof(1, 0, root, root, 1, junk) == -2
            && verify_merkle_proof(1, 0, root, root, 0, NULL) == 1
            && verify_merkle_proof(2, 0, root, root, 1, junk) == 1,
        "the root offered as its own element, with or without a junk "
        "artifact, is rejected");

  get_merkle_root(2, leaves, root);
  unsigned int wrong = 0;
  for (unsigned int index = 0; index < 2; index++)
  {
    if (get_merkle_proof(2, leaves, index, proof) != H
        || verify_merkle_proof(2, index, &leaves[index * H], root, 1, proof)
               != 0)
      wrong++;
  }
  CHECK(wrong == 0,
        "both leaves of a two-leaf tree have verifying one-node "
        "proofs (%u wrong)",
        wrong);

  uint8_t empty[H];
  crypto_hash_sha512(expected, (const uint8_t *)"", 0);
  CHECK(get_merkle_root(0, NULL, empty) == 0 && memcmp(empty, expected, H) == 0
            && get_merkle_proof(0, NULL, 0, proof) == -1,
        "the empty tree hashes to SHA-512(\"\") and has no proofs");

  CHECK(
      get_merkle_proof(2, leaves, 2, proof) == -1
          && verify_merkle_proof(2, 2, leaves, root, 1, proof) == -1
          && get_merkle_root_from_proof(2, 2, leaves, 1, proof, expected) == -1
          && get_merkle_root_from_proof(2, 0, leaves, 2, proof, expected) == -2,
      "an index outside the tree is rejected with -1 and a proof of the "
      "wrong length with -2");
}

int
main(int argc, char **argv)
{
  check_vectors(argc > 1 ? argv[1] : DEMOS_VECTORS);
  check_every_leaf();
  check_audit_demonstrations();
  check_small_trees();

  return check_summary("Merkle");
}
