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

#include <string.h>

#include "../../include/demos_ledger.h"

#define FUZZ_INPUT_FIXED                                                       \
  (DEMOS_LEDGER_CHAIN_ID_BYTES + 4 + 4 + 4 + 4 + 1 + 8 + 8 + 1)
/* A record without its keys, and the bytes before its consensus key. */
#define FUZZ_INPUT_AUTH                                                        \
  (1 + DEMOS_LEDGER_HASH_BYTES + 8 + 1 + DEMOS_LEDGER_HASH_BYTES + 2)
#define FUZZ_INPUT_CONSENSUS (1 + 2)
#define FUZZ_INPUT_MAX_AUTHS 16

struct fuzz_input
{
  demos_ledger_policy policy;
  uint64_t now_ms;
  size_t n_auths;
  demos_ledger_auth auths[FUZZ_INPUT_MAX_AUTHS];
  const uint8_t *wire;
  size_t wire_len;
};

static inline uint64_t
fuzz_load(const uint8_t *in, const size_t n)
{
  uint64_t value = 0;
  for (size_t i = 0; i < n; i++)
    value = (value << 8) | in[i];
  return value;
}

static inline void
fuzz_store(uint8_t *out, const size_t n, uint64_t value)
{
  for (size_t i = n; i-- > 0;)
  {
    out[i] = (uint8_t)value;
    value >>= 8;
  }
}

/* 1 if data holds a whole input. */
static inline int
fuzz_input_read(const uint8_t *data, const size_t size, struct fuzz_input *in)
{
  memset(in, 0, sizeof *in);
  if (size < FUZZ_INPUT_FIXED) return 0;
  memcpy(in->policy.chain_id, data, DEMOS_LEDGER_CHAIN_ID_BYTES);
  size_t at = DEMOS_LEDGER_CHAIN_ID_BYTES;
  in->policy.spend_suites = (uint32_t)fuzz_load(&data[at], 4);
  in->policy.receive_suites = (uint32_t)fuzz_load(&data[at + 4], 4);
  in->policy.consensus_suites = (uint32_t)fuzz_load(&data[at + 8], 4);
  in->policy.kinds = (uint32_t)fuzz_load(&data[at + 12], 4);
  in->policy.amount_rule = data[at + 16];
  in->policy.max_expiry_ms = fuzz_load(&data[at + 17], 8);
  in->now_ms = fuzz_load(&data[at + 25], 8);
  in->n_auths = data[at + 33];
  at = FUZZ_INPUT_FIXED;
  if (in->n_auths > FUZZ_INPUT_MAX_AUTHS) return 0;
  for (size_t i = 0; i < in->n_auths; i++)
  {
    demos_ledger_auth *a = &in->auths[i];

    if (size - at < FUZZ_INPUT_AUTH) return 0;
    a->kind = data[at];
    memcpy(a->id, &data[at + 1], DEMOS_LEDGER_HASH_BYTES);
    a->amount = fuzz_load(&data[at + 1 + DEMOS_LEDGER_HASH_BYTES], 8);
    a->suite = data[at + 9 + DEMOS_LEDGER_HASH_BYTES];
    memcpy(a->commitment, &data[at + 10 + DEMOS_LEDGER_HASH_BYTES],
           DEMOS_LEDGER_HASH_BYTES);
    const size_t pk_len
        = (size_t)fuzz_load(&data[at + 10 + 2 * DEMOS_LEDGER_HASH_BYTES], 2);
    at += FUZZ_INPUT_AUTH;
    if (size - at < pk_len) return 0;
    a->public_key = pk_len ? &data[at] : NULL;
    a->public_key_len = pk_len;
    at += pk_len;
    if (size - at < FUZZ_INPUT_CONSENSUS) return 0;
    a->consensus_suite = data[at];
    const size_t cpk_len = (size_t)fuzz_load(&data[at + 1], 2);
    at += FUZZ_INPUT_CONSENSUS;
    if (size - at < cpk_len) return 0;
    a->consensus_public_key = cpk_len ? &data[at] : NULL;
    a->consensus_public_key_len = cpk_len;
    at += cpk_len;
  }
  in->wire = &data[at];
  in->wire_len = size - at;
  return 1;
}

/* The number of bytes fuzz_input_write writes. */
static inline size_t
fuzz_input_size(const struct fuzz_input *in)
{
  size_t len = FUZZ_INPUT_FIXED + in->wire_len;
  for (size_t i = 0; i < in->n_auths; i++)
    len += FUZZ_INPUT_AUTH + in->auths[i].public_key_len + FUZZ_INPUT_CONSENSUS
           + in->auths[i].consensus_public_key_len;
  return len;
}

/* Writes an input to out (fuzz_input_size bytes) and returns its length. */
static inline size_t
fuzz_input_write(const struct fuzz_input *in, uint8_t *out)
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
  at = FUZZ_INPUT_FIXED;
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
    at += FUZZ_INPUT_AUTH;
    if (a->public_key_len > 0)
      memcpy(&out[at], a->public_key, a->public_key_len);
    at += a->public_key_len;
    out[at] = a->consensus_suite;
    fuzz_store(&out[at + 1], 2, a->consensus_public_key_len);
    at += FUZZ_INPUT_CONSENSUS;
    if (a->consensus_public_key_len > 0)
      memcpy(&out[at], a->consensus_public_key, a->consensus_public_key_len);
    at += a->consensus_public_key_len;
  }
  memcpy(&out[at], in->wire, in->wire_len);
  return at + in->wire_len;
}

#endif
