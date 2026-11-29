#ifndef DEMOS_LEDGER_FUZZ_INPUT_H
#define DEMOS_LEDGER_FUZZ_INPUT_H

/* One input of the move fuzz harness: everything demos_ledger_check_move
 * takes, in the shape of the native worker's CHECK_MOVE request (without
 * its wire length):
 *
 *   chain ID 32 || spend suites u32 || receive suites u32 || consensus
 *   suites u32 || kinds u32 || amount rule u8 || max_expiry_ms u64 ||
 *   now_ms u64 || n_auths u8 ||
 *   n_auths * (kind u8 || id 64 || amount u64 || suite u8 || commitment 64
 *              || pk_len u16 || public key || consensus suite u8
 *              || cpk_len u16 || consensus public key)
 *   || wire (the rest)
 *
 * A record's keys point into the input; a length of 0 is a record without
 * that key (NULL, 0).
 */

#include "../check_input.h"

static inline void
fuzz_store(uint8_t *out, const size_t n, uint64_t value)
{
  for (size_t i = n; i-- > 0;)
  {
    out[i] = (uint8_t)value;
    value >>= 8;
  }
}

/* The number of bytes fuzz_input_write writes. */
static inline size_t
fuzz_input_size(const struct demos_check_input *in)
{
  size_t len = DEMOS_CHECK_FIXED + in->wire_len;
  for (size_t i = 0; i < in->n_auths; i++)
    len += DEMOS_CHECK_AUTH + in->auths[i].public_key_len
           + DEMOS_CHECK_CONSENSUS + in->auths[i].consensus_public_key_len;
  return len;
}

/* Writes an input to out (fuzz_input_size bytes) and returns its length. */
static inline size_t
fuzz_input_write(const struct demos_check_input *in, uint8_t *out)
{
  memcpy(out, in->policy.chain_id, DEMOS_LEDGER_CHAIN_ID_BYTES);
  size_t at = DEMOS_LEDGER_CHAIN_ID_BYTES;
  fuzz_store(&out[at], 4, in->policy.spend_suites);
  fuzz_store(&out[at + 4], 4, in->policy.receive_suites);
  fuzz_store(&out[at + 8], 4, in->policy.consensus_suites);
  fuzz_store(&out[at + 12], 4, in->policy.kinds);
  out[at + 16] = in->policy.amount_rule;
  fuzz_store(&out[at + 17], 8, in->policy.max_expiry_ms);
  fuzz_store(&out[at + 25], 8, in->now_ms);
  out[at + 33] = (uint8_t)in->n_auths;
  at = DEMOS_CHECK_FIXED;
  for (size_t i = 0; i < in->n_auths; i++)
  {
    const demos_ledger_auth *a = &in->auths[i];
    out[at] = a->kind;
    memcpy(&out[at + 1], a->id, DEMOS_LEDGER_HASH_BYTES);
    fuzz_store(&out[at + 1 + DEMOS_LEDGER_HASH_BYTES], 8, a->amount);
    out[at + 9 + DEMOS_LEDGER_HASH_BYTES] = a->suite;
    memcpy(&out[at + 10 + DEMOS_LEDGER_HASH_BYTES], a->commitment,
           DEMOS_LEDGER_HASH_BYTES);
    fuzz_store(&out[at + 10 + 2 * DEMOS_LEDGER_HASH_BYTES], 2,
               a->public_key_len);
    at += DEMOS_CHECK_AUTH;
    if (a->public_key_len > 0)
      memcpy(&out[at], a->public_key, a->public_key_len);
    at += a->public_key_len;
    out[at] = a->consensus_suite;
    fuzz_store(&out[at + 1], 2, a->consensus_public_key_len);
    at += DEMOS_CHECK_CONSENSUS;
    if (a->consensus_public_key_len > 0)
      memcpy(&out[at], a->consensus_public_key, a->consensus_public_key_len);
    at += a->consensus_public_key_len;
  }
  memcpy(&out[at], in->wire, in->wire_len);
  return at + in->wire_len;
}

#endif
