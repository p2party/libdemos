#include <string.h>

#include <openssl/crypto.h>

#include "fixtures.h"

static void
store_u32(uint8_t out[4], const uint32_t value)
{
  out[0] = (uint8_t)(value >> 24);
  out[1] = (uint8_t)(value >> 16);
  out[2] = (uint8_t)(value >> 8);
  out[3] = (uint8_t)value;
}

void
fixture_bytes(const char *label, const uint32_t index, uint8_t *out,
              const size_t len)
{
  const size_t label_len = strlen(label);
  uint8_t input[64 + 8], block[DEMOS_LEDGER_HASH_BYTES];

  memcpy(input, label, label_len);
  store_u32(&input[label_len], index);
  for (size_t j = 0; j < len; j++)
  {
    if (j % DEMOS_LEDGER_HASH_BYTES == 0)
    {
      store_u32(&input[label_len + 4], (uint32_t)(j / DEMOS_LEDGER_HASH_BYTES));
      demos_ledger_test_sha512(input, label_len + 8, block);
    }
    out[j] = block[j % DEMOS_LEDGER_HASH_BYTES];
  }
}

void
fixture_chain(const uint32_t index, uint8_t out[DEMOS_LEDGER_CHAIN_ID_BYTES])
{
  fixture_bytes("chain", index, out, DEMOS_LEDGER_CHAIN_ID_BYTES);
}

int
fixture_key(const uint8_t suite, const uint32_t index,
            demos_ledger_test_key *key, uint8_t *seed)
{
  uint8_t bytes[96];
  const size_t len = demos_ledger_test_seed_bytes(suite);

  if (len == 0 || len > sizeof bytes) return 0;
  fixture_bytes("key", 16u * suite + index, bytes, len);
  if (seed != NULL) memcpy(seed, bytes, len);
  const int made = demos_ledger_test_key_from_seed(suite, bytes, len, key);
  OPENSSL_cleanse(bytes, sizeof bytes);
  return made;
}

demos_ledger_policy
fixture_policy(const uint32_t chain, const uint32_t suites)
{
  demos_ledger_policy policy;

  memset(&policy, 0, sizeof policy);
  fixture_chain(chain, policy.chain_id);
  policy.spend_suites = suites;
  policy.receive_suites = suites;
  policy.kinds = DEMOS_LEDGER_KIND_BIT(DEMOS_LEDGER_KIND_TRANSFER);
  policy.amount_rule = DEMOS_LEDGER_AMOUNT_ANY;
  policy.max_expiry_ms = DEMOS_LEDGER_MAX_EXPIRY_MS;
  return policy;
}

void
fixture_input(demos_ledger_test_body *body, const size_t i,
              const demos_ledger_test_key *key, const uint32_t unit,
              const uint64_t amount,
              uint8_t commitment[DEMOS_LEDGER_HASH_BYTES],
              demos_ledger_auth *auth)
{
  demos_ledger_test_input *in = &body->inputs[i];
  uint8_t nonce[32];

  fixture_bytes("unit", unit, in->unit_id, DEMOS_LEDGER_HASH_BYTES);
  fixture_bytes("nonce", unit, nonce, sizeof nonce);
  demos_ledger_test_sha512(nonce, sizeof nonce, in->nonce_hash);
  in->suite = key->suite;
  in->public_key = key->public_key;
  in->public_key_len = key->public_key_len;
  demos_ledger_test_commitment(DEMOS_LEDGER_TAG_OWNER, body->chain_id,
                               key->suite, in->nonce_hash, key->public_key,
                               key->public_key_len, commitment);

  memset(auth, 0, sizeof *auth);
  auth->kind = DEMOS_LEDGER_AUTH_UNIT;
  memcpy(auth->id, in->unit_id, DEMOS_LEDGER_HASH_BYTES);
  auth->amount = amount;
  auth->suite = key->suite;
  memcpy(auth->commitment, commitment, DEMOS_LEDGER_HASH_BYTES);
}

void
fixture_unit_output(demos_ledger_test_body *body, const size_t o,
                    const uint8_t suite, const uint32_t receiver,
                    const uint64_t amount)
{
  demos_ledger_output *out = &body->outputs[o];

  memset(out, 0, sizeof *out);
  out->type = DEMOS_LEDGER_OUTPUT_UNIT;
  out->suite = suite;
  fixture_bytes("receiver", receiver, out->commitment, DEMOS_LEDGER_HASH_BYTES);
  out->amount = amount;
}

void
fixture_position_output(demos_ledger_test_body *body, const size_t o,
                        const uint8_t return_suite, const uint32_t validator,
                        const uint32_t receiver, const uint64_t amount)
{
  demos_ledger_output *out = &body->outputs[o];

  memset(out, 0, sizeof *out);
  out->type = DEMOS_LEDGER_OUTPUT_POSITION;
  out->suite = return_suite;
  fixture_bytes("validator", validator, out->target, DEMOS_LEDGER_HASH_BYTES);
  fixture_bytes("receiver", receiver, out->commitment, DEMOS_LEDGER_HASH_BYTES);
  out->amount = amount;
}

void
fixture_body(demos_ledger_test_body *body, const uint64_t fee)
{
  memset(body, 0, sizeof *body);
  body->kind = DEMOS_LEDGER_KIND_TRANSFER;
  fixture_chain(0, body->chain_id);
  body->expiry_ms = FIXTURE_NOW_MS + FIXTURE_HOUR_MS;
  body->fee = fee;
}

void
fixture_body_from_decoded(const demos_ledger_decoded *d,
                          demos_ledger_test_body *body)
{
  memset(body, 0, sizeof *body);
  body->kind = d->kind;
  memcpy(body->chain_id, d->chain_id, DEMOS_LEDGER_CHAIN_ID_BYTES);
  body->expiry_ms = d->expiry_ms;
  body->fee = d->fee;
  body->n_inputs = d->n_inputs;
  body->n_outputs = d->n_outputs;
  body->extra = d->extra;
  body->extra_len = d->extra_len;
  for (size_t i = 0; i < d->n_inputs; i++)
  {
    demos_ledger_test_input *in = &body->inputs[i];

    memcpy(in->unit_id, d->inputs[i].unit_id, DEMOS_LEDGER_HASH_BYTES);
    in->suite = d->inputs[i].suite;
    memcpy(in->nonce_hash, d->inputs[i].nonce_hash, DEMOS_LEDGER_HASH_BYTES);
    in->public_key = d->inputs[i].public_key;
    in->public_key_len = d->inputs[i].public_key_len;
  }
  for (size_t o = 0; o < d->n_outputs; o++)
  {
    demos_ledger_output *out = &body->outputs[o];

    out->type = d->outputs[o].type;
    out->suite = d->outputs[o].suite;
    memcpy(out->commitment, d->outputs[o].commitment, DEMOS_LEDGER_HASH_BYTES);
    if (d->outputs[o].target != NULL)
      memcpy(out->target, d->outputs[o].target, DEMOS_LEDGER_HASH_BYTES);
    out->amount = d->outputs[o].amount;
  }
}
