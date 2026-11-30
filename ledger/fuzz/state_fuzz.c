#include "demos_ledger_state.h"

#include <stdlib.h>
#include <string.h>

/* Mutation of a short claim sequence exercises both compressed-edge splits
   and duplicate insertion. Stateless witness verification is the oracle. */
static void
check_insertions(const uint8_t *data, size_t size)
{
  const size_t record = 1 + DEMOS_STATE_BYTES;
  if (size < record || size > 4 * record) return;
  demos_state *tree = demos_state_new();
  if (!tree) abort();
  while (size >= record)
  {
    enum demos_state_kind kind = (enum demos_state_kind)(1 + data[0] % 3);
    const uint8_t *id = data + 1;
    uint8_t old[64], expected[64], root[64], proof[DEMOS_STATE_MAX_PROOF];
    size_t length = 0;
    if (!demos_state_root(tree, old)
        || !demos_state_prove(tree, kind, id, proof, sizeof(proof), &length))
      abort();
    if (demos_state_verify(old, kind, id, 1, proof, length))
    {
      if (demos_state_insert(tree, kind, id)) abort();
    }
    else if (!demos_state_insert_root(old, kind, id, proof, length, expected)
             || !demos_state_insert(tree, kind, id)
             || !demos_state_root(tree, root)
             || memcmp(expected, root, sizeof(root)))
      abort();
    data += record;
    size -= record;
  }
  demos_state_free(tree);
}

/* A public claim + root followed by a possibly malformed DSS1 wire proof. */
int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  if (size && data[0] == 0)
  {
    check_insertions(data + 1, size - 1);
    return 0;
  }
  const size_t prefix = 2 + 2 * DEMOS_STATE_BYTES;
  if (size < prefix || size - prefix > DEMOS_STATE_MAX_PROOF) return 0;
  const uint8_t *root = data + 2, *id = root + DEMOS_STATE_BYTES,
                *proof = data + prefix;
  size_t length = size - prefix;
  enum demos_state_kind kind = (enum demos_state_kind)data[0];
  int present = data[1];
  uint8_t next[64];
  if (demos_state_verify(root, kind, id, present, proof, length)
      && present == 0)
  {
    uint8_t occupied[DEMOS_STATE_MAX_PROOF];
    if (!demos_state_insert_root(root, kind, id, proof, length, next)) abort();
    memcpy(occupied, proof, length);
    occupied[5] = 1;
    if (!demos_state_verify(next, kind, id, 1, occupied, length)) abort();
  }
  return 0;
}
