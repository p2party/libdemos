#ifndef DEMOS_LEDGER_CHECK_INPUT_H
#define DEMOS_LEDGER_CHECK_INPUT_H

/* Decode the policy, consensus time and authorizer records. The caller
 * interprets the remaining bytes as a length-prefixed move (worker) or
 * a raw move (fuzz corpus). Pointers borrow the input until verification. */
#include "move_internal.h"
#include <string.h>

#define DEMOS_CHECK_FIXED                                                      \
  (DEMOS_LEDGER_CHAIN_ID_BYTES + 4 + 4 + 4 + 4 + 1 + 8 + 8 + 1)
/* A record without its keys, and the bytes before its consensus key. */
#define DEMOS_CHECK_AUTH                                                       \
  (1 + DEMOS_LEDGER_HASH_BYTES + 8 + 1 + DEMOS_LEDGER_HASH_BYTES + 2)
#define DEMOS_CHECK_CONSENSUS (1 + 2)
#define DEMOS_CHECK_MAX_AUTHS 16

struct demos_check_input
{
  demos_ledger_policy policy;
  uint64_t now_ms;
  size_t n_auths;
  demos_ledger_auth auths[DEMOS_CHECK_MAX_AUTHS];
  const uint8_t *wire;
  size_t wire_len;
};

/* 1 if data holds a whole input. */
static inline int
demos_check_input_read(const uint8_t *data, const size_t size,
                       struct demos_check_input *in)
{
  memset(in, 0, sizeof *in);
  if (size < DEMOS_CHECK_FIXED) return 0;
  memcpy(in->policy.chain_id, data, DEMOS_LEDGER_CHAIN_ID_BYTES);
  size_t at = DEMOS_LEDGER_CHAIN_ID_BYTES;
  in->policy.spend_suites = (uint32_t)demos_ledger_load(&data[at], 4);
  in->policy.receive_suites = (uint32_t)demos_ledger_load(&data[at + 4], 4);
  in->policy.consensus_suites = (uint32_t)demos_ledger_load(&data[at + 8], 4);
  in->policy.kinds = (uint32_t)demos_ledger_load(&data[at + 12], 4);
  in->policy.amount_rule = data[at + 16];
  in->policy.max_expiry_ms = demos_ledger_load(&data[at + 17], 8);
  in->now_ms = demos_ledger_load(&data[at + 25], 8);
  in->n_auths = data[at + 33];
  at = DEMOS_CHECK_FIXED;
  if (in->n_auths > DEMOS_CHECK_MAX_AUTHS) return 0;
  for (size_t i = 0; i < in->n_auths; i++)
  {
    demos_ledger_auth *a = &in->auths[i];

    if (size - at < DEMOS_CHECK_AUTH) return 0;
    a->kind = data[at];
    memcpy(a->id, &data[at + 1], DEMOS_LEDGER_HASH_BYTES);
    a->amount = demos_ledger_load(&data[at + 1 + DEMOS_LEDGER_HASH_BYTES], 8);
    a->suite = data[at + 9 + DEMOS_LEDGER_HASH_BYTES];
    memcpy(a->commitment, &data[at + 10 + DEMOS_LEDGER_HASH_BYTES],
           DEMOS_LEDGER_HASH_BYTES);
    const size_t pk_len = (size_t)demos_ledger_load(
        &data[at + 10 + 2 * DEMOS_LEDGER_HASH_BYTES], 2);
    at += DEMOS_CHECK_AUTH;
    if (size - at < pk_len) return 0;
    a->public_key = pk_len ? &data[at] : NULL;
    a->public_key_len = pk_len;
    at += pk_len;
    if (size - at < DEMOS_CHECK_CONSENSUS) return 0;
    a->consensus_suite = data[at];
    const size_t cpk_len = (size_t)demos_ledger_load(&data[at + 1], 2);
    at += DEMOS_CHECK_CONSENSUS;
    if (size - at < cpk_len) return 0;
    a->consensus_public_key = cpk_len ? &data[at] : NULL;
    a->consensus_public_key_len = cpk_len;
    at += cpk_len;
  }
  in->wire = &data[at];
  in->wire_len = size - at;
  return 1;
}

#endif
