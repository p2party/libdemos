/* libFuzzer harness for demos_ledger_check_move. An input is a policy, a
 * time, the records and a wire (test/fuzz_input.h); the seeds are the
 * known-answer vectors.
 *
 * Properties, each an abort when it fails:
 *  - the same check twice gives the same code and the same result;
 *  - a rejected move leaves the result zeroed;
 *  - an accepted wire is byte for byte the wire the signer produces for what
 *    the verifier decoded: its body encoded again, and for each input the
 *    deterministic signature of the key whose public key it reveals (one of
 *    the fixture keys, or it is a forgery) over the authorization statement.
 *    A second valid signature for the same move, a non-canonical encoding
 *    the decoder tolerated or a key the harness never signed with all
 *    fail here: there is no malleability;
 *  - an accepted move's records are the ones it takes: a unit record per
 *    input, for its unit and suite, with no key;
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
  uint8_t statement[HASH];
  uint8_t signature[DEMOS_LEDGER_MAX_SIGNATURE_BYTES];
  size_t len;
} cache[CACHE];
static size_t cache_next = 0;

static const uint8_t *
deterministic_signature(const demos_ledger_test_key *key,
                        const uint8_t statement[HASH], size_t *len)
{
  for (size_t i = 0; i < CACHE; i++)
    if (cache[i].key == key && memcmp(cache[i].statement, statement, HASH) == 0)
    {
      *len = cache[i].len;
      return cache[i].signature;
    }

  const size_t slot = cache_next++ % CACHE;
  cache[slot].key = key;
  memcpy(cache[slot].statement, statement, HASH);
  if (!demos_ledger_test_sign(key, DEMOS_LEDGER_CONTEXT_MOVE, 0, statement,
                              cache[slot].signature,
                              sizeof cache[slot].signature, &cache[slot].len))
    abort();
  *len = cache[slot].len;
  return cache[slot].signature;
}

static const demos_ledger_test_key *
key_of(const demos_ledger_decoded_input *in)
{
  if (in->suite < 1 || in->suite > DEMOS_LEDGER_SUITES) return NULL;
  for (size_t k = 0; k < FIXTURE_KEYS_PER_SUITE; k++)
  {
    const demos_ledger_test_key *key = &keys[in->suite][k];
    if (key->public_key_len == in->public_key_len
        && memcmp(key->public_key, in->public_key, in->public_key_len) == 0)
      return key;
  }
  return NULL;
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
check_accepted(const struct fuzz_input *in, const demos_ledger_result *r)
{
  static demos_ledger_test_body body;
  static uint8_t encoded[DEMOS_LEDGER_MAX_WIRE_BYTES];
  static const uint8_t zero[HASH];
  demos_ledger_decoded d;

  if (demos_ledger_decode(in->wire, in->wire_len, &d) != 0) abort();

  /* The signer's wire is the body and one signature per input, and
   * nothing else: the accepted wire has exactly that length. */
  size_t signed_len = d.body_len;
  for (size_t i = 0; i < d.n_inputs; i++)
    signed_len += d.inputs[i].signature_len;
  if (signed_len != in->wire_len) abort();

  /* The body, encoded again from what was decoded, by the helper the
   * round-trip test uses. */
  fixture_body_from_decoded(&d, &body);
  const size_t len
      = demos_ledger_test_encode_body(&body, encoded, sizeof encoded);
  if (len != d.body_len || memcmp(encoded, in->wire, len) != 0) abort();

  /* The records are the ones the move takes: one unit record per input,
   * for its unit and suite, with no key. */
  if (in->n_auths != d.n_inputs) abort();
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
    const demos_ledger_test_key *key = key_of(&d.inputs[i]);
    uint8_t statement[HASH], commitment[HASH];
    size_t signature_len = 0;

    if (key == NULL) abort();
    demos_ledger_test_commitment(DEMOS_LEDGER_TAG_OWNER, d.chain_id,
                                 d.inputs[i].suite, d.inputs[i].nonce_hash,
                                 key->public_key, key->public_key_len,
                                 commitment);
    if (memcmp(commitment, in->auths[i].commitment, HASH) != 0) abort();
    demos_ledger_statement(d.chain_id, d.inputs[i].suite, commitment,
                           d.inputs[i].unit_id, move_id, d.expiry_ms,
                           statement);
    const uint8_t *signature
        = deterministic_signature(key, statement, &signature_len);
    if (signature_len != d.inputs[i].signature_len
        || memcmp(signature, d.inputs[i].signature, signature_len) != 0)
      abort();
  }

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
  struct fuzz_input in;

  if (!fuzz_input_read(data, size, &in)) return 0;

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
