#ifndef DEMOS_LEDGER_MOVE_INTERNAL_H
#define DEMOS_LEDGER_MOVE_INTERNAL_H

/* Helpers of move.c for the test signer, the tests and the fuzz harness,
 * which link the static verifier library. They have hidden visibility, so
 * the shared library does not export them. */

#include "../include/demos_ledger.h"

/* One row of the suite registry (Appendix C). */
typedef struct
{
  const char *algorithm;
  uint16_t public_key_bytes;
  uint16_t signature_bytes;
  uint8_t in_moves; /* 1 if a move may use it */
} demos_ledger_suite_info;

/* The suite's row, or NULL for an unknown suite. */
const demos_ledger_suite_info *demos_ledger_suite(uint8_t suite);

/* A move decoded without a policy; every pointer points into the wire. */
typedef struct
{
  const uint8_t *unit_id;
  uint8_t suite;
  const uint8_t *nonce_hash;
  const uint8_t *public_key;
  size_t public_key_len;
  const uint8_t *signature;
  size_t signature_len;
} demos_ledger_decoded_input;

typedef struct
{
  uint8_t type;
  uint8_t suite;
  const uint8_t *commitment;
  const uint8_t *target; /* NULL for a unit */
  uint64_t amount;
} demos_ledger_decoded_output;

typedef struct
{
  uint8_t kind;
  const uint8_t *chain_id;
  uint64_t expiry_ms;
  uint64_t fee;
  size_t n_inputs;
  size_t n_outputs;
  size_t extra_len;
  demos_ledger_decoded_input inputs[DEMOS_LEDGER_MAX_INPUTS];
  demos_ledger_decoded_output outputs[DEMOS_LEDGER_MAX_OUTPUTS];
  const uint8_t *extra;
  size_t body_len;
  const uint8_t *witness;
  size_t witness_len;
} demos_ledger_decoded;

/* Decodes a wire of at most DEMOS_LEDGER_MAX_WIRE_BYTES as
 * demos_ledger_check_move does before it looks at the policy: the header,
 * the kind's count and extra rules (TRANSFER only), the lists and the
 * witness. Returns 0 or the first DEMOS_LEDGER_E_* code. */
int demos_ledger_decode(const uint8_t *wire, size_t len,
                        demos_ledger_decoded *out);

#endif
