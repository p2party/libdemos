/* The ledger's move format, version 2: decoding and the stateless verifier.
 * The format, the identifiers, the checks, their order and the error codes
 * are described in include/demos_ledger.h; this file runs the steps of its
 * check order, and the kinds RECLAIM, VALIDATOR and EVIDENCE have their own
 * code in kind_reclaim.c, kind_validator.c and kind_evidence.c. Every byte
 * the verifier reads comes through one bounds-checked reader
 * (demos_ledger_take), and every count and length taken from the wire is
 * checked against its limit before it is used. Nothing here signs: the
 * test signer (signer.c) is a separate translation unit that the shipped
 * libraries do not contain. */

#include <string.h>

#include <openssl/core_names.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/params.h>

#include "../include/demos_ledger.h"
#include "move_internal.h"

/* libdemos's tagged hash and its ownership-proof statement: the same
 * sources the core library compiles, compiled here too, so there is one
 * implementation of each. They come with the vendored libsodium's SHA-512,
 * which this library links. */
#include "../src/utils/tagged_hash.c"

#include "../src/proof_statement.c"

/* The SHA-512 of ledger/vectors/v2.json, written by CMake at configure time
 * (DEMOS_LEDGER_VECTORS_SHA512). */
#include "ledger_vectors_sha512.h"

#define HASH DEMOS_LEDGER_HASH_BYTES

/* The statement is the core library's: its version, domain and action. */
_Static_assert(DEMOS_LEDGER_STATEMENT_VERSION == DEMOS_PROOF_VERSION,
               "the statement version is the ownership proof's");
_Static_assert(DEMOS_LEDGER_CHAIN_ID_BYTES == DEMOS_PROOF_DOMAIN_BYTES,
               "the chain ID is the statement's domain");
_Static_assert(HASH == DEMOS_PROOF_ACTION_BYTES
                   && HASH == crypto_hash_sha512_BYTES,
               "the move ID is the statement's action");
/* The header's DEMOS_LEDGER_STATEMENT_TAG names the core's DEMOS_PROOF_TAG,
 * which builds the statement. C cannot compare two strings at compile time,
 * so ledger_move does: it hashes the statement under the header's tag and
 * requires the core's bytes, and it rebuilds the rules digest, which holds
 * the core's tag, with the header's. */

static const demos_ledger_suite_info suites[DEMOS_LEDGER_SUITES] = {
  { DEMOS_LEDGER_ML_DSA_65_ALGORITHM, DEMOS_LEDGER_ML_DSA_65_PUBLIC_KEY_BYTES,
    DEMOS_LEDGER_ML_DSA_65_SIGNATURE_BYTES, 1 },
  { DEMOS_LEDGER_SLH_DSA_SHA2_192S_ALGORITHM,
    DEMOS_LEDGER_SLH_DSA_SHA2_192S_PUBLIC_KEY_BYTES,
    DEMOS_LEDGER_SLH_DSA_SHA2_192S_SIGNATURE_BYTES, 1 },
  { DEMOS_LEDGER_ML_DSA_87_ALGORITHM, DEMOS_LEDGER_ML_DSA_87_PUBLIC_KEY_BYTES,
    DEMOS_LEDGER_ML_DSA_87_SIGNATURE_BYTES, 1 },
  { DEMOS_LEDGER_SLH_DSA_SHAKE_256S_ALGORITHM,
    DEMOS_LEDGER_SLH_DSA_SHAKE_256S_PUBLIC_KEY_BYTES,
    DEMOS_LEDGER_SLH_DSA_SHAKE_256S_SIGNATURE_BYTES, 1 },
  { DEMOS_LEDGER_ML_DSA_44_ALGORITHM, DEMOS_LEDGER_ML_DSA_44_PUBLIC_KEY_BYTES,
    DEMOS_LEDGER_ML_DSA_44_SIGNATURE_BYTES, 0 },
};

/* What this verifier checks of each kind: whether it checks it at all, the
 * input and output counts the kind allows (a VALIDATOR's action narrows
 * them), and the most extra data its layout can hold. */
typedef struct
{
  uint8_t checked;
  uint8_t min_inputs, max_inputs;
  uint8_t min_outputs, max_outputs;
  uint16_t max_extra;
} kind_rule;

/* The longest extra data of RECLAIM (an owner key of suite 3) and of a
 * VALIDATOR register (keys of suite 3 and an endpoint of 255 bytes, the
 * most endpoint_len can say); an EVIDENCE's is bounded by the format. */
#define RECLAIM_MAX_EXTRA                                                      \
  (HASH + 1 + HASH + DEMOS_LEDGER_MAX_PUBLIC_KEY_BYTES + 1 + HASH)
#define VALIDATOR_MAX_EXTRA                                                    \
  (1 + 1 + DEMOS_LEDGER_MAX_PUBLIC_KEY_BYTES + 4 + 1                           \
   + DEMOS_LEDGER_MAX_PUBLIC_KEY_BYTES + 1 + 255 + 2)

_Static_assert(RECLAIM_MAX_EXTRA == 2786 && VALIDATOR_MAX_EXTRA == 5449,
               "the kinds' longest extra data, as the header documents");

static const kind_rule kinds[DEMOS_LEDGER_KINDS] = {
  { 1, 1, DEMOS_LEDGER_MAX_INPUTS, 1, DEMOS_LEDGER_MAX_OUTPUTS, 0 },
  { 1, 0, 0, 0, 0, RECLAIM_MAX_EXTRA },
  { 1, 0, DEMOS_LEDGER_MAX_INPUTS, 0, DEMOS_LEDGER_MAX_OUTPUTS,
    VALIDATOR_MAX_EXTRA },
  { 1, 0, 0, 0, 0, DEMOS_LEDGER_MAX_EXTRA_BYTES },
  { 0, 0, 0, 0, 0, 0 },
  { 0, 0, 0, 0, 0, 0 },
  { 0, 0, 0, 0, 0, 0 },
  { 0, 0, 0, 0, 0, 0 },
  { 0, 0, 0, 0, 0, 0 },
};

const demos_ledger_suite_info *
demos_ledger_suite(const uint8_t suite)
{
  if (suite < 1 || suite > DEMOS_LEDGER_SUITES) return NULL;

  return &suites[suite - 1];
}

int
demos_ledger_suite_in_moves(const uint8_t suite)
{
  const demos_ledger_suite_info *info = demos_ledger_suite(suite);

  if (info == NULL) return DEMOS_LEDGER_E_SUITE_UNKNOWN;
  if (!info->in_moves) return DEMOS_LEDGER_E_SUITE_NOT_LEDGER;
  return 0;
}

static void
store_u16(uint8_t out[2], const uint16_t value)
{
  out[0] = (uint8_t)(value >> 8);
  out[1] = (uint8_t)value;
}

void
demos_ledger_tagged_hash(const char *tag, const demos_ledger_part *parts,
                         const size_t n, uint8_t out[HASH])
{
  crypto_hash_sha512_state state;

  demos_tagged_hash_init(&state, tag);
  for (size_t i = 0; i < n; i++)
    crypto_hash_sha512_update(&state, parts[i].data, parts[i].len);
  crypto_hash_sha512_final(&state, out);
}

void
demos_ledger_sha512(const uint8_t *data, const size_t len, uint8_t out[HASH])
{
  crypto_hash_sha512(out, data, len);
}

void
demos_ledger_statement(const uint8_t chain_id[DEMOS_LEDGER_CHAIN_ID_BYTES],
                       const uint8_t suite, const uint8_t current[HASH],
                       const uint8_t previous[HASH], const uint8_t action[HASH],
                       const uint64_t expiry_ms, uint8_t out[HASH])
{
  demos_proof_message(out, DEMOS_PROOF_VERSION, chain_id, suite, current,
                      previous, DEMOS_LEDGER_STATEMENT_IDENTITIES, action,
                      expiry_ms);
}

void
demos_ledger_validator_id(const uint8_t chain_id[DEMOS_LEDGER_CHAIN_ID_BYTES],
                          const uint8_t suite, const uint8_t key_hash[HASH],
                          uint8_t out[HASH])
{
  const demos_ledger_part parts[3] = {
    { chain_id, DEMOS_LEDGER_CHAIN_ID_BYTES }, { &suite, 1 }, { key_hash, HASH }
  };
  demos_ledger_tagged_hash(DEMOS_LEDGER_TAG_VALIDATOR_ID, parts, 3, out);
}

int
demos_ledger_owner_v2(const uint8_t chain_id[DEMOS_LEDGER_CHAIN_ID_BYTES],
                      const uint8_t suite, const uint8_t nonce_hash[HASH],
                      const uint8_t pk_hash[HASH], uint8_t out[HASH])
{
  if (chain_id == NULL || nonce_hash == NULL || pk_hash == NULL || out == NULL)
    return DEMOS_LEDGER_E_ARGUMENT;

  const int usable = demos_ledger_suite_in_moves(suite);
  if (usable != 0) return usable;

  const demos_ledger_part parts[4]
      = { { chain_id, DEMOS_LEDGER_CHAIN_ID_BYTES },
          { &suite, 1 },
          { nonce_hash, HASH },
          { pk_hash, HASH } };
  demos_ledger_tagged_hash(DEMOS_LEDGER_TAG_OWNER, parts, 4, out);
  return 0;
}

int
demos_ledger_no_keys(const demos_ledger_auth *auth)
{
  return auth->public_key == NULL && auth->public_key_len == 0
         && auth->consensus_suite == 0 && auth->consensus_public_key == NULL
         && auth->consensus_public_key_len == 0;
}

int
demos_ledger_key_of_suite(const uint8_t suite, const uint8_t *key,
                          const size_t len)
{
  return demos_ledger_suite_in_moves(suite) == 0 && key != NULL
         && len == demos_ledger_suite(suite)->public_key_bytes;
}

/* Steps 4 to 10: the fixed header, magic, version, kind and the three
 * counts, each against the limits of the format. */
static int
decode_header(demos_ledger_reader *r, demos_ledger_decoded *d)
{
  const uint8_t *h = demos_ledger_take(r, DEMOS_LEDGER_HEADER_BYTES);

  if (h == NULL) return DEMOS_LEDGER_E_TRUNCATED;
  if (h[0] != DEMOS_LEDGER_MAGIC_0 || h[1] != DEMOS_LEDGER_MAGIC_1)
    return DEMOS_LEDGER_E_MAGIC;
  if (h[2] != DEMOS_LEDGER_FORMAT_VERSION) return DEMOS_LEDGER_E_VERSION;
  if (h[3] < 1 || h[3] > DEMOS_LEDGER_KINDS) return DEMOS_LEDGER_E_KIND_UNKNOWN;

  d->kind = h[3];
  d->chain_id = &h[4];
  d->expiry_ms = demos_ledger_load(&h[36], 8);
  d->fee = demos_ledger_load(&h[44], 8);
  d->n_inputs = h[52];
  d->n_outputs = h[53];
  d->extra_len = (size_t)demos_ledger_load(&h[54], 2);

  if (d->n_inputs > DEMOS_LEDGER_MAX_INPUTS)
    return DEMOS_LEDGER_E_TOO_MANY_INPUTS;
  if (d->n_outputs > DEMOS_LEDGER_MAX_OUTPUTS)
    return DEMOS_LEDGER_E_TOO_MANY_OUTPUTS;
  if (d->extra_len > DEMOS_LEDGER_MAX_EXTRA_BYTES)
    return DEMOS_LEDGER_E_EXTRA_TOO_LONG;
  return 0;
}

/* Steps 14 to 16 (and 12 for the decoder alone): the kind's counts and the
 * most extra data it can hold. */
static int
check_kind_shape(const demos_ledger_decoded *d)
{
  const kind_rule *rule = &kinds[d->kind - 1];

  if (!rule->checked) return DEMOS_LEDGER_E_KIND_UNSUPPORTED;
  if (d->n_inputs < rule->min_inputs) return DEMOS_LEDGER_E_NO_INPUTS;
  if (d->n_inputs > rule->max_inputs) return DEMOS_LEDGER_E_KIND_INPUTS;
  if (d->n_outputs < rule->min_outputs) return DEMOS_LEDGER_E_NO_OUTPUTS;
  if (d->n_outputs > rule->max_outputs) return DEMOS_LEDGER_E_KIND_OUTPUTS;
  if (d->extra_len > rule->max_extra) return DEMOS_LEDGER_E_EXTRA;
  return 0;
}

/* Step 17: inputs, outputs and the extra data's bytes, after the header. */
static int
decode_lists(demos_ledger_reader *r, demos_ledger_decoded *d)
{
  for (size_t i = 0; i < d->n_inputs; i++)
  {
    demos_ledger_decoded_input *in = &d->inputs[i];

    if ((in->unit_id = demos_ledger_take(r, HASH)) == NULL)
      return DEMOS_LEDGER_E_TRUNCATED;
    const uint8_t *suite = demos_ledger_take(r, 1);
    if (suite == NULL) return DEMOS_LEDGER_E_TRUNCATED;
    const int usable = demos_ledger_suite_in_moves(*suite);
    if (usable != 0) return usable;

    in->suite = *suite;
    in->public_key_len = demos_ledger_suite(in->suite)->public_key_bytes;
    in->signature_len = demos_ledger_suite(in->suite)->signature_bytes;
    if ((in->nonce_hash = demos_ledger_take(r, HASH)) == NULL
        || (in->public_key = demos_ledger_take(r, in->public_key_len)) == NULL)
      return DEMOS_LEDGER_E_TRUNCATED;
  }

  for (size_t o = 0; o < d->n_outputs; o++)
  {
    demos_ledger_decoded_output *out = &d->outputs[o];
    const uint8_t *type = demos_ledger_take(r, 1);

    if (type == NULL) return DEMOS_LEDGER_E_TRUNCATED;
    out->type = *type;
    if (out->type == DEMOS_LEDGER_OUTPUT_UNIT) out->target = NULL;
    else if (out->type == DEMOS_LEDGER_OUTPUT_POSITION)
    {
      if ((out->target = demos_ledger_take(r, HASH)) == NULL)
        return DEMOS_LEDGER_E_TRUNCATED;
    }
    else
      return DEMOS_LEDGER_E_OUTPUT_TYPE;

    const uint8_t *suite = demos_ledger_take(r, 1);
    if (suite == NULL) return DEMOS_LEDGER_E_TRUNCATED;
    const int usable = demos_ledger_suite_in_moves(*suite);
    if (usable != 0) return usable;
    out->suite = *suite;
    if ((out->commitment = demos_ledger_take(r, HASH)) == NULL)
      return DEMOS_LEDGER_E_TRUNCATED;
    const uint8_t *amount = demos_ledger_take(r, 8);
    if (amount == NULL) return DEMOS_LEDGER_E_TRUNCATED;
    out->amount = demos_ledger_load(amount, 8);
  }

  if ((d->extra = demos_ledger_take(r, d->extra_len)) == NULL)
    return DEMOS_LEDGER_E_TRUNCATED;
  return 0;
}

/* Step 18: the kind's extra data. A TRANSFER has none (step 16). */
static int
decode_extra(demos_ledger_decoded *d)
{
  switch (d->kind)
  {
  case DEMOS_LEDGER_KIND_RECLAIM:
    return demos_ledger_reclaim_decode(d);
  case DEMOS_LEDGER_KIND_VALIDATOR:
    return demos_ledger_validator_decode(d);
  case DEMOS_LEDGER_KIND_EVIDENCE:
    return demos_ledger_evidence_decode(d);
  default:
    return 0;
  }
}

/* Steps 19 and 20: the signatures, then nothing after them. */
static int
decode_witness(demos_ledger_reader *r, const size_t len,
               demos_ledger_decoded *d)
{
  d->body_len = len - r->left;
  d->witness = r->next;
  for (size_t i = 0; i < d->n_inputs; i++)
  {
    demos_ledger_decoded_input *in = &d->inputs[i];

    if ((in->signature = demos_ledger_take(r, in->signature_len)) == NULL)
      return DEMOS_LEDGER_E_TRUNCATED;
  }
  if (d->has_authorizer)
  {
    /* A suite the wire gives fixes the length; otherwise the record's
     * suite does, at step 33, and the signature is the rest. */
    d->authorizer_signature_len
        = d->authorizer_suite != 0
              ? demos_ledger_suite(d->authorizer_suite)->signature_bytes
              : r->left;
    d->authorizer_signature = demos_ledger_take(r, d->authorizer_signature_len);
    if (d->authorizer_signature == NULL) return DEMOS_LEDGER_E_TRUNCATED;
  }
  d->witness_len = len - d->body_len - r->left;

  if (r->left != 0) return DEMOS_LEDGER_E_TRAILING;
  return 0;
}

/* Steps 17 to 20. */
static int
decode_body(demos_ledger_reader *r, const size_t len, demos_ledger_decoded *d)
{
  int res = decode_lists(r, d);
  if (res == 0) res = decode_extra(d);
  if (res == 0) res = decode_witness(r, len, d);
  return res;
}

int
demos_ledger_decode(const uint8_t *wire, const size_t len,
                    demos_ledger_decoded *out)
{
  if (wire == NULL || out == NULL) return DEMOS_LEDGER_E_ARGUMENT;
  if (len > DEMOS_LEDGER_MAX_WIRE_BYTES) return DEMOS_LEDGER_E_SIZE;

  demos_ledger_reader r = { wire, len };
  memset(out, 0, sizeof *out);
  int res = decode_header(&r, out);
  if (res == 0) res = check_kind_shape(out);
  if (res == 0) res = decode_body(&r, len, out);
  return res;
}

/* Step 2: 0 if the policy is one a genesis could pin. */
static int
check_policy(const demos_ledger_policy *p)
{
  const uint32_t all_kinds
      = DEMOS_LEDGER_KIND_BIT(DEMOS_LEDGER_KINDS) * 2u - 1u;
  const uint32_t not_ledger = ~(uint32_t)DEMOS_LEDGER_MOVE_SUITES;

  if ((p->spend_suites & not_ledger) != 0
      || (p->receive_suites & not_ledger) != 0
      || (p->consensus_suites & not_ledger) != 0 || (p->kinds & ~all_kinds) != 0
      || p->amount_rule > DEMOS_LEDGER_AMOUNT_ONE || p->max_expiry_ms == 0
      || p->max_expiry_ms > DEMOS_LEDGER_MAX_EXPIRY_MS)
    return DEMOS_LEDGER_E_POLICY;
  return 0;
}

int
demos_ledger_suite_allowed(const uint32_t mask, const uint8_t suite)
{
  return (mask & DEMOS_LEDGER_SUITE_BIT(suite)) != 0;
}

static int
amount_allowed(const uint8_t rule, const uint64_t amount)
{
  if (rule == DEMOS_LEDGER_AMOUNT_POWER_OF_TWO)
    return (amount & (amount - 1)) == 0;
  if (rule == DEMOS_LEDGER_AMOUNT_ONE) return amount == 1;
  return 1;
}

/* Steps 21 to 23: every suite of the wire against the policy. */
static int
check_suites(const demos_ledger_policy *p, const demos_ledger_decoded *d)
{
  for (size_t i = 0; i < d->n_inputs; i++)
    if (!demos_ledger_suite_allowed(p->spend_suites, d->inputs[i].suite))
      return DEMOS_LEDGER_E_SPEND_SUITE_DISABLED;
  for (size_t o = 0; o < d->n_outputs; o++)
  {
    const demos_ledger_decoded_output *out = &d->outputs[o];

    if (out->type == DEMOS_LEDGER_OUTPUT_POSITION
        && !demos_ledger_suite_allowed(p->spend_suites, out->suite))
      return DEMOS_LEDGER_E_SPEND_SUITE_DISABLED;
    if (out->type == DEMOS_LEDGER_OUTPUT_UNIT
        && !demos_ledger_suite_allowed(p->receive_suites, out->suite))
      return DEMOS_LEDGER_E_RECEIVE_SUITE_DISABLED;
  }

  switch (d->kind)
  {
  case DEMOS_LEDGER_KIND_RECLAIM:
    return demos_ledger_reclaim_suites(p, d);
  case DEMOS_LEDGER_KIND_VALIDATOR:
    return demos_ledger_validator_suites(p, d);
  case DEMOS_LEDGER_KIND_EVIDENCE:
    return demos_ledger_evidence_suites(p, d);
  default:
    return 0;
  }
}

/* Steps 24 to 26: the amounts and the amount rule, then duplicates. */
static int
check_contents(const demos_ledger_policy *p, const demos_ledger_decoded *d)
{
  for (size_t o = 0; o < d->n_outputs; o++)
  {
    const uint64_t amount = d->outputs[o].amount;

    if (amount < 1 || amount > DEMOS_LEDGER_MAX_AMOUNT)
      return DEMOS_LEDGER_E_AMOUNT;
    if (!amount_allowed(p->amount_rule, amount))
      return DEMOS_LEDGER_E_AMOUNT_RULE;
  }

  for (size_t i = 0; i < d->n_inputs; i++)
    for (size_t j = 0; j < i; j++)
      if (memcmp(d->inputs[i].unit_id, d->inputs[j].unit_id, HASH) == 0)
        return DEMOS_LEDGER_E_DUPLICATE_INPUT;
  for (size_t o = 0; o < d->n_outputs; o++)
    for (size_t j = 0; j < o; j++)
      if (memcmp(d->outputs[o].commitment, d->outputs[j].commitment, HASH) == 0)
        return DEMOS_LEDGER_E_DUPLICATE_OUTPUT;
  return 0;
}

/* Steps 27 to 29. */
static int
check_expiry(const demos_ledger_policy *p, const uint64_t expiry_ms,
             const uint64_t now_ms)
{
  if (expiry_ms == 0) return DEMOS_LEDGER_E_EXPIRY_ZERO;
  if (expiry_ms < now_ms) return DEMOS_LEDGER_E_EXPIRED;
  /* expiry_ms >= now_ms, so the difference cannot wrap. */
  if (expiry_ms - now_ms > p->max_expiry_ms)
    return DEMOS_LEDGER_E_EXPIRY_TOO_FAR;
  return 0;
}

/* Step 30. */
static int
check_kind_rules(const demos_ledger_decoded *d)
{
  switch (d->kind)
  {
  case DEMOS_LEDGER_KIND_VALIDATOR:
    return demos_ledger_validator_rules(d);
  case DEMOS_LEDGER_KIND_EVIDENCE:
    return demos_ledger_evidence_rules(d);
  default:
    return 0;
  }
}

/* 1 if the move takes a record of its kind after the inputs' records. */
static int
takes_kind_record(const demos_ledger_decoded *d)
{
  return d->kind == DEMOS_LEDGER_KIND_RECLAIM
         || d->kind == DEMOS_LEDGER_KIND_EVIDENCE
         || (d->kind == DEMOS_LEDGER_KIND_VALIDATOR
             && demos_ledger_validator_takes_record(d));
}

/* Steps 31 and 32: one unit record per input, then the kind's record. */
static int
check_records(const demos_ledger_decoded *d, const demos_ledger_auth *auths,
              const size_t n_auths)
{
  if (n_auths != d->n_inputs + (size_t)takes_kind_record(d))
    return DEMOS_LEDGER_E_AUTH_COUNT;

  for (size_t i = 0; i < d->n_inputs; i++)
  {
    const demos_ledger_auth *auth = &auths[i];

    if (auth->kind != DEMOS_LEDGER_AUTH_UNIT
        || memcmp(auth->id, d->inputs[i].unit_id, HASH) != 0
        || auth->suite != d->inputs[i].suite || !demos_ledger_no_keys(auth))
      return DEMOS_LEDGER_E_AUTH_MISMATCH;
    if (auth->amount < 1 || auth->amount > DEMOS_LEDGER_MAX_AMOUNT)
      return DEMOS_LEDGER_E_AUTH_AMOUNT;
  }

  if (!takes_kind_record(d)) return 0;
  const demos_ledger_auth *auth = &auths[d->n_inputs];
  switch (d->kind)
  {
  case DEMOS_LEDGER_KIND_RECLAIM:
    return demos_ledger_reclaim_record(d, auth);
  case DEMOS_LEDGER_KIND_VALIDATOR:
    return demos_ledger_validator_record(d, auth);
  default:
    return demos_ledger_evidence_record(d, auth);
  }
}

/* Step 33: the last signature of a rotate, an endpoint or a retire, whose
 * suite the validator record gives. */
static int
check_record_signature(const demos_ledger_decoded *d,
                       const demos_ledger_auth *auths)
{
  if (!d->has_authorizer || d->authorizer_suite != 0) return 0;

  uint8_t suite = 0;
  const uint8_t *key = NULL;
  size_t key_len = 0;
  const char *context = NULL;
  demos_ledger_validator_signer(d, &auths[d->n_inputs], &suite, &key, &key_len,
                                &context);
  const size_t want = demos_ledger_suite(suite)->signature_bytes;
  if (d->authorizer_signature_len < want) return DEMOS_LEDGER_E_TRUNCATED;
  if (d->authorizer_signature_len > want) return DEMOS_LEDGER_E_TRAILING;
  return 0;
}

/* An exact sum of at most 17 amounts below 2^64: no wrap-around. */
struct sum
{
  uint64_t high;
  uint64_t low;
};

static void
add_amount(struct sum *s, const uint64_t amount)
{
  s->low += amount;
  s->high += s->low < amount;
}

/* Step 34: a move that spends units balances them against its outputs and
 * fee. RECLAIM's fee comes from its position at release, and the kinds
 * without inputs pay none here: both are the state layer's. */
static int
check_conservation(const demos_ledger_decoded *d,
                   const demos_ledger_auth *auths)
{
  if (d->n_inputs == 0) return 0;

  struct sum in = { 0, 0 }, out = { 0, 0 };
  for (size_t i = 0; i < d->n_inputs; i++)
    add_amount(&in, auths[i].amount);
  for (size_t o = 0; o < d->n_outputs; o++)
    add_amount(&out, d->outputs[o].amount);
  add_amount(&out, d->fee);
  if (in.high != out.high || in.low != out.low)
    return DEMOS_LEDGER_E_CONSERVATION;
  return 0;
}

/* Step 35: each revealed nonce hash and public key must open the commitment
 * of the unit it spends, under this chain; then the kind's record. */
static int
check_openings(const demos_ledger_decoded *d, const demos_ledger_auth *auths)
{
  for (size_t i = 0; i < d->n_inputs; i++)
  {
    const demos_ledger_decoded_input *in = &d->inputs[i];
    uint8_t pk_hash[HASH], commitment[HASH];

    demos_ledger_sha512(in->public_key, in->public_key_len, pk_hash);
    if (demos_ledger_owner_v2(d->chain_id, in->suite, in->nonce_hash, pk_hash,
                              commitment)
            != 0
        || memcmp(commitment, auths[i].commitment, HASH) != 0)
      return DEMOS_LEDGER_E_OPENING;
  }

  if (d->kind == DEMOS_LEDGER_KIND_RECLAIM)
    return demos_ledger_reclaim_opening(d, &auths[d->n_inputs]);
  if (d->kind == DEMOS_LEDGER_KIND_VALIDATOR && takes_kind_record(d))
    return demos_ledger_validator_opening(d, &auths[d->n_inputs]);
  return 0;
}

int
demos_ledger_verify_context(const uint8_t suite, const uint8_t *public_key,
                            const size_t public_key_len, const uint8_t *context,
                            size_t context_len, const uint8_t message[HASH],
                            const uint8_t *signature,
                            const size_t signature_len)
{
  const char *algorithm = demos_ledger_suite(suite)->algorithm;
  int res = DEMOS_LEDGER_E_PROVIDER;

  ERR_set_mark();
  EVP_PKEY *key = EVP_PKEY_new_raw_public_key_ex(NULL, algorithm, NULL,
                                                 public_key, public_key_len);
  EVP_PKEY_CTX *ctx = key ? EVP_PKEY_CTX_new_from_pkey(NULL, key, NULL) : NULL;
  EVP_SIGNATURE *verifier
      = ctx ? EVP_SIGNATURE_fetch(NULL, algorithm, NULL) : NULL;
  OSSL_PARAM params[2] = { OSSL_PARAM_construct_octet_string(
                               OSSL_SIGNATURE_PARAM_CONTEXT_STRING,
                               (void *)(uintptr_t)context, context_len),
                           OSSL_PARAM_construct_end() };

  if (verifier != NULL
      && EVP_PKEY_verify_message_init(ctx, verifier, params) == 1)
  {
    const int verified
        = EVP_PKEY_verify(ctx, signature, signature_len, message, HASH);
    if (verified == 1) res = 0;
    else if (verified == 0)
      res = DEMOS_LEDGER_E_SIGNATURE;
  }

  EVP_SIGNATURE_free(verifier);
  EVP_PKEY_CTX_free(ctx);
  EVP_PKEY_free(key);
  ERR_pop_to_mark();
  return res;
}

int
demos_ledger_verify(const uint8_t suite, const uint8_t *public_key,
                    const size_t public_key_len, const char *context,
                    const uint8_t message[HASH], const uint8_t *signature,
                    const size_t signature_len)
{
  return demos_ledger_verify_context(suite, public_key, public_key_len,
                                     (const uint8_t *)context, strlen(context),
                                     message, signature, signature_len);
}

/* Step 36: the inputs' signatures in input order, then the kind's own. */
static int
check_signatures(const demos_ledger_decoded *d, const demos_ledger_auth *auths,
                 const uint8_t move_id[HASH])
{
  for (size_t i = 0; i < d->n_inputs; i++)
  {
    const demos_ledger_decoded_input *in = &d->inputs[i];
    uint8_t statement[HASH];

    demos_ledger_statement(d->chain_id, in->suite, auths[i].commitment,
                           in->unit_id, move_id, d->expiry_ms, statement);
    const int res = demos_ledger_verify(
        in->suite, in->public_key, in->public_key_len,
        DEMOS_LEDGER_CONTEXT_MOVE, statement, in->signature, in->signature_len);
    if (res != 0) return res;
  }

  const demos_ledger_auth *kind_record
      = takes_kind_record(d) ? &auths[d->n_inputs] : NULL;
  switch (d->kind)
  {
  case DEMOS_LEDGER_KIND_RECLAIM:
    return demos_ledger_reclaim_signature(d, kind_record, move_id);
  case DEMOS_LEDGER_KIND_VALIDATOR:
    return demos_ledger_validator_signature(d, kind_record, move_id);
  case DEMOS_LEDGER_KIND_EVIDENCE:
    return demos_ledger_evidence_signature(d, kind_record);
  default:
    return 0;
  }
}

static void
fill_result(const demos_ledger_decoded *d, const uint8_t move_id[HASH],
            demos_ledger_result *out)
{
  out->kind = d->kind;
  memcpy(out->move_id, move_id, HASH);
  const demos_ledger_part witness = { d->witness, d->witness_len };
  demos_ledger_tagged_hash(DEMOS_LEDGER_TAG_WITNESS, &witness, 1,
                           out->witness_hash);
  out->expiry_ms = d->expiry_ms;
  out->fee = d->fee;
  out->body_len = d->body_len;
  out->n_inputs = d->n_inputs;
  for (size_t i = 0; i < d->n_inputs; i++)
    memcpy(out->input_ids[i], d->inputs[i].unit_id, HASH);
  out->n_outputs = d->n_outputs;
  for (size_t o = 0; o < d->n_outputs; o++)
  {
    demos_ledger_output *output = &out->outputs[o];
    uint8_t index[2];

    output->type = d->outputs[o].type;
    output->suite = d->outputs[o].suite;
    memcpy(output->commitment, d->outputs[o].commitment, HASH);
    if (d->outputs[o].target != NULL)
      memcpy(output->target, d->outputs[o].target, HASH);
    output->amount = d->outputs[o].amount;
    store_u16(index, (uint16_t)o);
    const demos_ledger_part parts[2] = { { move_id, HASH }, { index, 2 } };
    demos_ledger_tagged_hash(DEMOS_LEDGER_TAG_OUTPUT_ID, parts, 2, output->id);
  }
}

int
demos_ledger_check_move(const demos_ledger_policy *p,
                        const demos_ledger_auth *auths, const size_t n_auths,
                        const uint8_t *wire, const size_t len,
                        const uint64_t now_ms, demos_ledger_result *out)
{
  if (out == NULL) return DEMOS_LEDGER_E_ARGUMENT;
  memset(out, 0, sizeof *out);
  if (p == NULL || wire == NULL || (auths == NULL && n_auths != 0))
    return DEMOS_LEDGER_E_ARGUMENT;

  int res = check_policy(p);
  if (res != 0) return res;
  if (len > DEMOS_LEDGER_MAX_WIRE_BYTES) return DEMOS_LEDGER_E_SIZE;

  demos_ledger_decoded d;
  demos_ledger_reader r = { wire, len };
  memset(&d, 0, sizeof d);
  if ((res = decode_header(&r, &d)) != 0) return res;
  if ((p->kinds & DEMOS_LEDGER_KIND_BIT(d.kind)) == 0)
    return DEMOS_LEDGER_E_KIND_DISABLED;
  if (!kinds[d.kind - 1].checked) return DEMOS_LEDGER_E_KIND_UNSUPPORTED;
  if (memcmp(d.chain_id, p->chain_id, DEMOS_LEDGER_CHAIN_ID_BYTES) != 0)
    return DEMOS_LEDGER_E_CHAIN;
  if ((res = check_kind_shape(&d)) != 0 || (res = decode_body(&r, len, &d)) != 0
      || (res = check_suites(p, &d)) != 0 || (res = check_contents(p, &d)) != 0
      || (res = check_expiry(p, d.expiry_ms, now_ms)) != 0
      || (res = check_kind_rules(&d)) != 0
      || (res = check_records(&d, auths, n_auths)) != 0
      || (res = check_record_signature(&d, auths)) != 0
      || (res = check_conservation(&d, auths)) != 0
      || (res = check_openings(&d, auths)) != 0)
    return res;

  uint8_t move_id[HASH];
  const demos_ledger_part body = { wire, d.body_len };
  demos_ledger_tagged_hash(DEMOS_LEDGER_TAG_MOVE_ID, &body, 1, move_id);
  if ((res = check_signatures(&d, auths, move_id)) != 0) return res;

  fill_result(&d, move_id, out);
  return 0;
}

/* The rules digest's encoding (include/demos_ledger.h), built in place. */
struct encoding
{
  uint8_t bytes[1024];
  size_t len;
  int full;
};

static void
put(struct encoding *e, const void *data, const size_t n)
{
  if (n > sizeof e->bytes - e->len)
  {
    e->full = 1;
    return;
  }
  memcpy(&e->bytes[e->len], data, n);
  e->len += n;
}

static void
put_u8(struct encoding *e, const uint8_t value)
{
  put(e, &value, 1);
}

static void
put_u16(struct encoding *e, const uint16_t value)
{
  uint8_t bytes[2];
  store_u16(bytes, value);
  put(e, bytes, 2);
}

static void
put_u32(struct encoding *e, const uint32_t value)
{
  const uint8_t bytes[4] = { (uint8_t)(value >> 24), (uint8_t)(value >> 16),
                             (uint8_t)(value >> 8), (uint8_t)value };
  put(e, bytes, 4);
}

static void
put_u64(struct encoding *e, const uint64_t value)
{
  uint8_t bytes[8];
  demos_store_u64_be(bytes, value);
  put(e, bytes, 8);
}

static void
put_string(struct encoding *e, const char *text)
{
  const size_t n = strlen(text);
  put_u8(e, (uint8_t)n);
  put(e, text, n);
}

int
demos_ledger_rules_digest(uint8_t out[HASH])
{
  static const char *const tags[7] = { DEMOS_LEDGER_TAG_MOVE_ID,
                                       DEMOS_LEDGER_TAG_WITNESS,
                                       DEMOS_LEDGER_TAG_OUTPUT_ID,
                                       DEMOS_LEDGER_TAG_OWNER,
                                       DEMOS_LEDGER_TAG_VALIDATOR_ID,
                                       DEMOS_LEDGER_TAG_BLOCK,
                                       DEMOS_PROOF_TAG };
  static const char *const contexts[3]
      = { DEMOS_LEDGER_CONTEXT_MOVE, DEMOS_LEDGER_CONTEXT_ROTATE,
          DEMOS_LEDGER_CONTEXT_BLOCK };
  static const uint8_t vectors[HASH] = { DEMOS_LEDGER_VECTORS_SHA512 };
  struct encoding e;

  if (out == NULL) return DEMOS_LEDGER_E_ARGUMENT;

  e.len = 0;
  e.full = 0;
  put_string(&e, DEMOS_LEDGER_RULES_VERSION);
  put_u8(&e, DEMOS_LEDGER_MAGIC_0);
  put_u8(&e, DEMOS_LEDGER_MAGIC_1);
  put_u8(&e, DEMOS_LEDGER_FORMAT_VERSION);
  put_u8(&e, 7);
  for (size_t i = 0; i < 7; i++)
    put_string(&e, tags[i]);
  put_u8(&e, DEMOS_LEDGER_STATEMENT_VERSION);
  put_u64(&e, DEMOS_LEDGER_STATEMENT_IDENTITIES);
  put_u8(&e, 3);
  for (size_t i = 0; i < 3; i++)
    put_string(&e, contexts[i]);
  put_u8(&e, DEMOS_LEDGER_SUITES);
  for (uint8_t s = 1; s <= DEMOS_LEDGER_SUITES; s++)
  {
    const demos_ledger_suite_info *info = demos_ledger_suite(s);
    put_u8(&e, s);
    put_string(&e, info->algorithm);
    put_u16(&e, info->public_key_bytes);
    put_u16(&e, info->signature_bytes);
    put_u8(&e, info->in_moves);
  }
  put_u8(&e, DEMOS_LEDGER_KINDS);
  for (uint8_t k = 1; k <= DEMOS_LEDGER_KINDS; k++)
  {
    const kind_rule *rule = &kinds[k - 1];
    put_u8(&e, k);
    put_u8(&e, rule->checked);
    put_u8(&e, rule->min_inputs);
    put_u8(&e, rule->max_inputs);
    put_u8(&e, rule->min_outputs);
    put_u8(&e, rule->max_outputs);
    put_u16(&e, rule->max_extra);
  }
  put_u8(&e, DEMOS_LEDGER_ACTIONS);
  for (uint8_t a = 1; a <= DEMOS_LEDGER_ACTIONS; a++)
  {
    const demos_ledger_action_rule *rule = demos_ledger_action(a);
    put_u8(&e, a);
    put_u8(&e, rule->min_inputs);
    put_u8(&e, rule->max_inputs);
    put_u8(&e, rule->min_outputs);
    put_u8(&e, rule->max_outputs);
  }
  put_u8(&e, 4);
  put_u8(&e, DEMOS_LEDGER_AUTH_UNIT);
  put_u8(&e, DEMOS_LEDGER_AUTH_POSITION);
  put_u8(&e, DEMOS_LEDGER_AUTH_VALIDATOR);
  put_u8(&e, DEMOS_LEDGER_AUTH_AUTHOR);
  put_u16(&e, DEMOS_LEDGER_HEADER_BYTES);
  put_u16(&e, DEMOS_LEDGER_INPUT_FIXED_BYTES);
  put_u16(&e, DEMOS_LEDGER_UNIT_OUTPUT_BYTES);
  put_u16(&e, DEMOS_LEDGER_POSITION_OUTPUT_BYTES);
  put_u8(&e, DEMOS_LEDGER_MAX_INPUTS);
  put_u8(&e, DEMOS_LEDGER_MAX_OUTPUTS);
  put_u16(&e, DEMOS_LEDGER_MAX_EXTRA_BYTES);
  put_u32(&e, DEMOS_LEDGER_MAX_WIRE_BYTES);
  put_u64(&e, DEMOS_LEDGER_MAX_AMOUNT);
  put_u64(&e, DEMOS_LEDGER_MAX_EXPIRY_MS);
  put_u8(&e, DEMOS_LEDGER_MAX_ENDPOINT_BYTES);
  put_u16(&e, DEMOS_LEDGER_MAX_COMMISSION_BPS);
  put_u8(&e, DEMOS_LEDGER_BLOCK_VERSION);
  put_u16(&e, DEMOS_LEDGER_BLOCK_HEADER_FIXED_BYTES);
  put_u16(&e, DEMOS_LEDGER_BLOCK_PARENT_BYTES);
  put_u32(&e, DEMOS_LEDGER_MAX_PAYLOAD_BYTES);
  put_u16(&e, DEMOS_LEDGER_MAX_BLOCK_MOVES);
  put_u8(&e, 2);
  put_u8(&e, 3);
  put_u8(&e, DEMOS_LEDGER_AMOUNT_ANY);
  put_u8(&e, DEMOS_LEDGER_AMOUNT_POWER_OF_TWO);
  put_u8(&e, DEMOS_LEDGER_AMOUNT_ONE);
  put(&e, vectors, HASH);
  /* The constants above fit with room to spare; this cannot happen. */
  if (e.full) return DEMOS_LEDGER_E_SIZE;

  const demos_ledger_part encoding = { e.bytes, e.len };
  demos_ledger_tagged_hash(DEMOS_LEDGER_TAG_RULES, &encoding, 1, out);
  return 0;
}
