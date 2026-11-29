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
  policy.consensus_suites = DEMOS_LEDGER_TESTNET2_CONSENSUS_SUITES;
  policy.kinds = DEMOS_LEDGER_TESTNET2_KINDS;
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

/* A header's body from its decoded fields, then its signature as found. */
static size_t
header_again(const demos_ledger_decoded_header *h, uint8_t *out,
             const size_t capacity)
{
  demos_ledger_test_header x;

  memset(&x, 0, sizeof x);
  x.version = h->body[0];
  memcpy(x.chain_id, h->chain_id, DEMOS_LEDGER_CHAIN_ID_BYTES);
  x.epoch = h->epoch;
  x.round = h->round;
  x.author = h->author;
  x.suite = h->suite;
  x.time_ms = h->time_ms;
  x.n_parents = h->n_parents;
  x.parents = h->parents;
  x.payload_length = h->payload_length;
  memcpy(x.payload_digest, h->payload_digest, DEMOS_LEDGER_HASH_BYTES);
  x.move_count = h->move_count;
  memcpy(x.exec, h->exec, sizeof x.exec);
  memcpy(x.fresh_root, h->fresh_root, DEMOS_LEDGER_HASH_BYTES);
  x.fresh_count = h->fresh_count;
  const size_t len = demos_ledger_test_encode_header(&x, out, capacity);
  if (len == 0 || capacity - len < h->signature_len) return 0;
  memcpy(&out[len], h->signature, h->signature_len);
  return len + h->signature_len;
}

/* The kind's extra data from its decoded fields. */
static size_t
extra_again(const demos_ledger_decoded *d, uint8_t *extra)
{
  if (d->kind == DEMOS_LEDGER_KIND_RECLAIM)
  {
    const demos_ledger_decoded_reclaim *r = &d->reclaim;
    demos_ledger_test_reclaim x;

    memcpy(x.position_id, r->position_id, DEMOS_LEDGER_HASH_BYTES);
    x.owner_suite = r->owner_suite;
    memcpy(x.owner_nonce_hash, r->owner_nonce_hash, DEMOS_LEDGER_HASH_BYTES);
    x.owner_public_key = r->owner_public_key;
    x.owner_public_key_len = r->owner_public_key_len;
    x.dest_suite = r->dest_suite;
    memcpy(x.dest_commitment, r->dest_commitment, DEMOS_LEDGER_HASH_BYTES);
    return demos_ledger_test_encode_reclaim(&x, extra, FIXTURE_EXTRA_CAPACITY);
  }
  if (d->kind == DEMOS_LEDGER_KIND_VALIDATOR)
  {
    const demos_ledger_decoded_validator *v = &d->validator;
    demos_ledger_test_validator x;

    memset(&x, 0, sizeof x);
    x.action = v->action;
    if (v->validator_id != NULL)
      memcpy(x.validator_id, v->validator_id, DEMOS_LEDGER_HASH_BYTES);
    x.operator_suite = v->operator_suite;
    x.operator_public_key = v->operator_public_key;
    x.operator_public_key_len = v->operator_public_key_len;
    x.for_epoch = v->for_epoch;
    x.consensus_suite = v->consensus_suite;
    x.consensus_public_key = v->consensus_public_key;
    x.consensus_public_key_len = v->consensus_public_key_len;
    x.endpoint = v->endpoint;
    x.endpoint_len = v->endpoint_len;
    x.commission_bps = v->commission_bps;
    x.signer_role = v->signer_role;
    return demos_ledger_test_encode_validator(&x, extra,
                                              FIXTURE_EXTRA_CAPACITY);
  }
  if (d->kind == DEMOS_LEDGER_KIND_EVIDENCE)
  {
    static uint8_t headers[2][FIXTURE_EXTRA_CAPACITY];
    size_t lens[2];

    for (size_t i = 0; i < 2; i++)
      if ((lens[i] = header_again(&d->evidence.headers[i], headers[i],
                                  sizeof headers[i]))
          == 0)
        return 0;
    return demos_ledger_test_encode_evidence(d->evidence.kind, headers[0],
                                             lens[0], headers[1], lens[1],
                                             extra, FIXTURE_EXTRA_CAPACITY);
  }
  return 0;
}

int
fixture_body_from_decoded(const demos_ledger_decoded *d,
                          demos_ledger_test_body *body, uint8_t *extra)
{
  memset(body, 0, sizeof *body);
  body->kind = d->kind;
  memcpy(body->chain_id, d->chain_id, DEMOS_LEDGER_CHAIN_ID_BYTES);
  body->expiry_ms = d->expiry_ms;
  body->fee = d->fee;
  body->n_inputs = d->n_inputs;
  body->n_outputs = d->n_outputs;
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
  if (d->kind == DEMOS_LEDGER_KIND_TRANSFER)
  {
    /* The decoder took a TRANSFER's extra_len bytes as they were. */
    body->extra = d->extra;
    body->extra_len = d->extra_len;
    return 1;
  }
  body->extra = extra;
  body->extra_len = extra_again(d, extra);
  return body->extra_len > 0;
}

void
fixture_position_record(demos_ledger_auth *auth,
                        const uint8_t position_id[DEMOS_LEDGER_HASH_BYTES],
                        const uint8_t suite,
                        const uint8_t commitment[DEMOS_LEDGER_HASH_BYTES],
                        const uint64_t amount)
{
  memset(auth, 0, sizeof *auth);
  auth->kind = DEMOS_LEDGER_AUTH_POSITION;
  memcpy(auth->id, position_id, DEMOS_LEDGER_HASH_BYTES);
  auth->amount = amount;
  auth->suite = suite;
  memcpy(auth->commitment, commitment, DEMOS_LEDGER_HASH_BYTES);
}

void
fixture_validator_record(demos_ledger_auth *auth,
                         const uint8_t chain_id[DEMOS_LEDGER_CHAIN_ID_BYTES],
                         const demos_ledger_test_key *operator_key,
                         const demos_ledger_test_key *consensus_key)
{
  memset(auth, 0, sizeof *auth);
  auth->kind = DEMOS_LEDGER_AUTH_VALIDATOR;
  demos_ledger_test_validator_id(chain_id, operator_key->suite,
                                 operator_key->public_key,
                                 operator_key->public_key_len, auth->id);
  auth->suite = operator_key->suite;
  demos_ledger_test_sha512(operator_key->public_key,
                           operator_key->public_key_len, auth->commitment);
  auth->public_key = operator_key->public_key;
  auth->public_key_len = operator_key->public_key_len;
  auth->consensus_suite = consensus_key->suite;
  auth->consensus_public_key = consensus_key->public_key;
  auth->consensus_public_key_len = consensus_key->public_key_len;
}

void
fixture_author_record(demos_ledger_auth *auth,
                      const demos_ledger_test_key *consensus_key)
{
  memset(auth, 0, sizeof *auth);
  auth->kind = DEMOS_LEDGER_AUTH_AUTHOR;
  auth->consensus_suite = consensus_key->suite;
  auth->consensus_public_key = consensus_key->public_key;
  auth->consensus_public_key_len = consensus_key->public_key_len;
}
