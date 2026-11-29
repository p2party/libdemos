/* libFuzzer harness for demos_ledger_check_move. An input is a policy, a
 * time, the records and a wire (test/fuzz_input.h); the seeds are the
 * known-answer vectors.
 *
 * Properties, each an abort when it fails:
 *  - the same check twice gives the same code and the same result;
 *  - a rejected move leaves the result zeroed;
 *  - an accepted wire is byte for byte the wire the signer produces for what
 *    the verifier decoded: its body encoded again, the kind's extra data
 *    and each block header included, and for each authorizer the
 *    deterministic signature of the key it reveals or its record gives
 *    (one of the fixture keys, or it is a forgery) over its authorization
 *    statement with its context string, and for each evidence header the
 *    author key's over its block message. A second valid signature for the
 *    same move, a non-canonical encoding the decoder tolerated or a key the
 *    harness never signed with all fail here: there is no malleability;
 *  - an accepted move's records are the ones it takes: a unit record per
 *    input, for its unit and suite, with no key, then the kind's record,
 *    each field as the header names it, a validator record's key hash and
 *    validator ID derived again here;
 *  - the result is the decoded move: its IDs recomputed, its outputs (type,
 *    suite, commitment, target and amount), its fee and expiry. */

#include <stdlib.h>
#include <string.h>

#include "../move_internal.h"
#include "../signer.h"
#include "../test/fixtures.h"
#include "../test/fuzz_input.h"

#define HASH DEMOS_LEDGER_HASH_BYTES
#define CACHE 64

static demos_ledger_test_key keys[DEMOS_LEDGER_SUITES + 1]
                                 [FIXTURE_KEYS_PER_SUITE];

/* Deterministic signatures already made: SLH-DSA signing is slow, and the
 * fuzzer accepts the same seed many times. */
static struct
{
  const demos_ledger_test_key *key;
  const char *context;
  uint8_t message[HASH];
  uint8_t signature[DEMOS_LEDGER_MAX_SIGNATURE_BYTES];
  size_t len;
} cache[CACHE];
static size_t cache_next = 0;

static const uint8_t *
deterministic_signature(const demos_ledger_test_key *key, const char *context,
                        const uint8_t message[HASH], size_t *len)
{
  for (size_t i = 0; i < CACHE; i++)
    if (cache[i].key == key && cache[i].context != NULL
        && strcmp(cache[i].context, context) == 0
        && memcmp(cache[i].message, message, HASH) == 0)
    {
      *len = cache[i].len;
      return cache[i].signature;
    }

  const size_t slot = cache_next++ % CACHE;
  cache[slot].key = key;
  cache[slot].context = context;
  memcpy(cache[slot].message, message, HASH);
  if (!demos_ledger_test_sign(key, context, 0, message, cache[slot].signature,
                              sizeof cache[slot].signature, &cache[slot].len))
    abort();
  *len = cache[slot].len;
  return cache[slot].signature;
}

/* The fixture key with this public key, or NULL: a key the harness never
 * signed with. */
static const demos_ledger_test_key *
key_of(const uint8_t suite, const uint8_t *public_key, const size_t len)
{
  if (suite < 1 || suite > DEMOS_LEDGER_SUITES) return NULL;
  for (size_t k = 0; k < FIXTURE_KEYS_PER_SUITE; k++)
  {
    const demos_ledger_test_key *key = &keys[suite][k];
    if (key->public_key_len == len
        && memcmp(key->public_key, public_key, len) == 0)
      return key;
  }
  return NULL;
}

/* The signature must be the deterministic one of a fixture key. */
static void
require_signature(const uint8_t suite, const uint8_t *public_key,
                  const size_t public_key_len, const char *context,
                  const uint8_t message[HASH], const uint8_t *signature,
                  const size_t signature_len)
{
  const demos_ledger_test_key *key = key_of(suite, public_key, public_key_len);
  size_t len = 0;

  if (key == NULL) abort();
  const uint8_t *expected
      = deterministic_signature(key, context, message, &len);
  if (len != signature_len || memcmp(expected, signature, len) != 0) abort();
}

/* The record of the move's kind, as an accepted move must have it. */
static void
check_kind_record(const demos_ledger_decoded *d, const demos_ledger_auth *a)
{
  if (d->kind == DEMOS_LEDGER_KIND_RECLAIM)
  {
    uint8_t commitment[HASH];

    demos_ledger_test_commitment(
        DEMOS_LEDGER_TAG_OWNER, d->chain_id, d->reclaim.owner_suite,
        d->reclaim.owner_nonce_hash, d->reclaim.owner_public_key,
        d->reclaim.owner_public_key_len, commitment);
    if (a->kind != DEMOS_LEDGER_AUTH_POSITION
        || memcmp(a->id, d->reclaim.position_id, HASH) != 0
        || a->suite != d->reclaim.owner_suite
        || memcmp(a->commitment, commitment, HASH) != 0 || a->amount < 1
        || a->amount > DEMOS_LEDGER_MAX_AMOUNT || a->public_key != NULL
        || a->public_key_len != 0 || a->consensus_suite != 0
        || a->consensus_public_key != NULL || a->consensus_public_key_len != 0)
      abort();
  }
  else if (d->kind == DEMOS_LEDGER_KIND_VALIDATOR)
  {
    uint8_t id[HASH], key_hash[HASH];

    /* The consensus key signs only a rotate of signer_role 0; elsewhere it
     * is the state's, of which the verifier can check its length only. */
    const int consensus_signs
        = d->validator.action == DEMOS_LEDGER_ACTION_ROTATE
          && d->validator.signer_role == DEMOS_LEDGER_SIGNER_CONSENSUS_KEY;
    if (a->kind != DEMOS_LEDGER_AUTH_VALIDATOR || a->amount != 0
        || key_of(a->suite, a->public_key, a->public_key_len) == NULL
        || !demos_ledger_key_of_suite(a->consensus_suite,
                                      a->consensus_public_key,
                                      a->consensus_public_key_len)
        || (consensus_signs
            && key_of(a->consensus_suite, a->consensus_public_key,
                      a->consensus_public_key_len)
                   == NULL))
      abort();
    demos_ledger_test_sha512(a->public_key, a->public_key_len, key_hash);
    demos_ledger_test_validator_id(d->chain_id, a->suite, a->public_key,
                                   a->public_key_len, id);
    if (memcmp(a->commitment, key_hash, HASH) != 0
        || memcmp(a->id, id, HASH) != 0
        || memcmp(d->validator.validator_id, id, HASH) != 0)
      abort();
  }
  else if (d->kind == DEMOS_LEDGER_KIND_EVIDENCE)
  {
    static const uint8_t zero[HASH];

    if (a->kind != DEMOS_LEDGER_AUTH_AUTHOR || memcmp(a->id, zero, HASH) != 0
        || a->amount != 0 || a->suite != 0
        || memcmp(a->commitment, zero, HASH) != 0 || a->public_key != NULL
        || a->public_key_len != 0
        || a->consensus_suite != d->evidence.headers[0].suite
        || a->consensus_suite != d->evidence.headers[1].suite
        || key_of(a->consensus_suite, a->consensus_public_key,
                  a->consensus_public_key_len)
               == NULL)
      abort();
  }
}

/* The kind's own signatures: each the deterministic one of its key, over
 * the statement the header documents or a header's block message. */
static void
check_kind_signatures(const demos_ledger_decoded *d, const demos_ledger_auth *a,
                      const uint8_t move_id[HASH])
{
  static const uint8_t zero[HASH];
  uint8_t statement[HASH];

  if (d->kind == DEMOS_LEDGER_KIND_RECLAIM)
  {
    demos_ledger_statement(d->chain_id, d->reclaim.owner_suite, a->commitment,
                           d->reclaim.position_id, move_id, d->expiry_ms,
                           statement);
    require_signature(d->reclaim.owner_suite, d->reclaim.owner_public_key,
                      d->reclaim.owner_public_key_len,
                      DEMOS_LEDGER_CONTEXT_MOVE, statement,
                      d->authorizer_signature, d->authorizer_signature_len);
  }
  else if (d->kind == DEMOS_LEDGER_KIND_VALIDATOR)
  {
    const demos_ledger_decoded_validator *x = &d->validator;
    uint8_t id[HASH];

    if (x->action == DEMOS_LEDGER_ACTION_REGISTER)
    {
      demos_ledger_test_validator_id(d->chain_id, x->operator_suite,
                                     x->operator_public_key,
                                     x->operator_public_key_len, id);
      demos_ledger_statement(d->chain_id, x->operator_suite, id, zero, move_id,
                             d->expiry_ms, statement);
      require_signature(x->operator_suite, x->operator_public_key,
                        x->operator_public_key_len, DEMOS_LEDGER_CONTEXT_MOVE,
                        statement, d->authorizer_signature,
                        d->authorizer_signature_len);
    }
    else if (x->action == DEMOS_LEDGER_ACTION_ROTATE
             && x->signer_role == DEMOS_LEDGER_SIGNER_CONSENSUS_KEY)
    {
      demos_ledger_statement(d->chain_id, a->consensus_suite, x->validator_id,
                             x->validator_id, move_id, d->expiry_ms, statement);
      require_signature(a->consensus_suite, a->consensus_public_key,
                        a->consensus_public_key_len,
                        DEMOS_LEDGER_CONTEXT_ROTATE, statement,
                        d->authorizer_signature, d->authorizer_signature_len);
    }
    else
    {
      demos_ledger_statement(d->chain_id, a->suite, x->validator_id,
                             x->validator_id, move_id, d->expiry_ms, statement);
      require_signature(a->suite, a->public_key, a->public_key_len,
                        DEMOS_LEDGER_CONTEXT_MOVE, statement,
                        d->authorizer_signature, d->authorizer_signature_len);
    }
  }
  else if (d->kind == DEMOS_LEDGER_KIND_EVIDENCE)
    for (size_t i = 0; i < 2; i++)
    {
      const demos_ledger_decoded_header *h = &d->evidence.headers[i];
      const demos_ledger_part body = { h->body, h->body_len };
      uint8_t message[HASH];

      demos_ledger_tagged_hash(DEMOS_LEDGER_TAG_BLOCK, &body, 1, message);
      require_signature(a->consensus_suite, a->consensus_public_key,
                        a->consensus_public_key_len, DEMOS_LEDGER_CONTEXT_BLOCK,
                        message, h->signature, h->signature_len);
    }
}

int LLVMFuzzerInitialize(int *argc, char ***argv);
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

int
LLVMFuzzerInitialize(int *argc, char ***argv)
{
  (void)argc;
  (void)argv;
  for (uint8_t s = 1; s <= DEMOS_LEDGER_SUITES; s++)
    for (uint32_t k = 0; k < FIXTURE_KEYS_PER_SUITE; k++)
      if (!fixture_key(s, k, &keys[s][k], NULL)) abort();
  return 0;
}

static void
check_accepted(const struct demos_check_input *in, const demos_ledger_result *r)
{
  static demos_ledger_test_body body;
  static uint8_t encoded[DEMOS_LEDGER_MAX_WIRE_BYTES];
  static uint8_t extra[FIXTURE_EXTRA_CAPACITY];
  static const uint8_t zero[HASH];
  demos_ledger_decoded d;

  if (demos_ledger_decode(in->wire, in->wire_len, &d) != 0) abort();

  /* The records are the ones the move takes: one unit record per input,
   * for its unit and suite, with no key, then the kind's record. */
  const int kind_record
      = d.kind != DEMOS_LEDGER_KIND_TRANSFER
        && !(d.kind == DEMOS_LEDGER_KIND_VALIDATOR
             && d.validator.action == DEMOS_LEDGER_ACTION_REGISTER);
  if (in->n_auths != d.n_inputs + (size_t)kind_record) abort();
  const demos_ledger_auth *kind_auth
      = kind_record ? &in->auths[d.n_inputs] : NULL;
  if (kind_record) check_kind_record(&d, kind_auth);

  /* The signer's wire is the body, one signature per input and one of the
   * kind's authorizer, and nothing else: the accepted wire has exactly that
   * length. */
  size_t signed_len = d.body_len;
  for (size_t i = 0; i < d.n_inputs; i++)
    signed_len += d.inputs[i].signature_len;
  if (d.has_authorizer)
  {
    uint8_t suite = d.authorizer_suite;
    if (suite == 0)
      suite = d.validator.action == DEMOS_LEDGER_ACTION_ROTATE
                      && d.validator.signer_role
                             == DEMOS_LEDGER_SIGNER_CONSENSUS_KEY
                  ? kind_auth->consensus_suite
                  : kind_auth->suite;
    signed_len += demos_ledger_suite(suite)->signature_bytes;
  }
  if (signed_len != in->wire_len) abort();

  /* The body, encoded again from what was decoded, by the helper the
   * round-trip test uses. */
  if (!fixture_body_from_decoded(&d, &body, extra)) abort();
  const size_t len
      = demos_ledger_test_encode_body(&body, encoded, sizeof encoded);
  if (len != d.body_len || memcmp(encoded, in->wire, len) != 0) abort();

  for (size_t i = 0; i < d.n_inputs; i++)
  {
    const demos_ledger_auth *a = &in->auths[i];
    if (a->kind != DEMOS_LEDGER_AUTH_UNIT
        || memcmp(a->id, d.inputs[i].unit_id, HASH) != 0
        || a->suite != d.inputs[i].suite || a->public_key != NULL
        || a->public_key_len != 0 || a->amount < 1
        || a->amount > DEMOS_LEDGER_MAX_AMOUNT)
      abort();
  }

  /* Each signature is the signer's deterministic one, by a known key. */
  uint8_t move_id[HASH];
  const demos_ledger_part part = { in->wire, d.body_len };
  demos_ledger_tagged_hash(DEMOS_LEDGER_TAG_MOVE_ID, &part, 1, move_id);
  for (size_t i = 0; i < d.n_inputs; i++)
  {
    const demos_ledger_decoded_input *x = &d.inputs[i];
    uint8_t statement[HASH], commitment[HASH];

    demos_ledger_test_commitment(DEMOS_LEDGER_TAG_OWNER, d.chain_id, x->suite,
                                 x->nonce_hash, x->public_key,
                                 x->public_key_len, commitment);
    if (memcmp(commitment, in->auths[i].commitment, HASH) != 0) abort();
    demos_ledger_statement(d.chain_id, x->suite, commitment, x->unit_id,
                           move_id, d.expiry_ms, statement);
    require_signature(x->suite, x->public_key, x->public_key_len,
                      DEMOS_LEDGER_CONTEXT_MOVE, statement, x->signature,
                      x->signature_len);
  }
  check_kind_signatures(&d, kind_auth, move_id);

  /* The result describes the decoded move. */
  uint8_t witness[HASH];
  const demos_ledger_part witness_part = { d.witness, d.witness_len };
  demos_ledger_tagged_hash(DEMOS_LEDGER_TAG_WITNESS, &witness_part, 1, witness);
  if (memcmp(r->move_id, move_id, HASH) != 0
      || memcmp(r->witness_hash, witness, HASH) != 0 || r->kind != d.kind
      || r->fee != d.fee || r->expiry_ms != d.expiry_ms
      || r->body_len != d.body_len || r->n_inputs != d.n_inputs
      || r->n_outputs != d.n_outputs)
    abort();
  for (size_t i = 0; i < d.n_inputs; i++)
    if (memcmp(r->input_ids[i], d.inputs[i].unit_id, HASH) != 0) abort();
  for (size_t o = 0; o < d.n_outputs; o++)
  {
    uint8_t id[HASH], index[2] = { (uint8_t)(o >> 8), (uint8_t)o };
    const demos_ledger_part parts[2] = { { move_id, HASH }, { index, 2 } };
    demos_ledger_tagged_hash(DEMOS_LEDGER_TAG_OUTPUT_ID, parts, 2, id);
    const uint8_t *target
        = d.outputs[o].target != NULL ? d.outputs[o].target : zero;
    if (memcmp(r->outputs[o].id, id, HASH) != 0
        || r->outputs[o].amount != d.outputs[o].amount
        || r->outputs[o].type != d.outputs[o].type
        || r->outputs[o].suite != d.outputs[o].suite
        || memcmp(r->outputs[o].commitment, d.outputs[o].commitment, HASH) != 0
        || memcmp(r->outputs[o].target, target, HASH) != 0)
      abort();
  }
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, const size_t size)
{
  static demos_ledger_result first, second;
  static const demos_ledger_result zero;
  struct demos_check_input in;

  if (!demos_check_input_read(data, size, &in)) return 0;

  /* An exact-size copy of the wire, so that a read past it is reported. */
  uint8_t *wire = malloc(in.wire_len ? in.wire_len : 1);
  if (wire == NULL) return 0;
  memcpy(wire, in.wire, in.wire_len);
  in.wire = wire;

  const int a = demos_ledger_check_move(&in.policy, in.auths, in.n_auths, wire,
                                        in.wire_len, in.now_ms, &first);
  const int b = demos_ledger_check_move(&in.policy, in.auths, in.n_auths, wire,
                                        in.wire_len, in.now_ms, &second);
  if (a != b || memcmp(&first, &second, sizeof first) != 0) abort();
  if (a == DEMOS_LEDGER_E_PROVIDER) abort();
  if (a != 0 && memcmp(&first, &zero, sizeof zero) != 0) abort();
  if (a == 0) check_accepted(&in, &first);

  free(wire);
  return 0;
}
