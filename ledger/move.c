/* The ledger's move format, version 2: decoding and the stateless verifier.
 * The format, the identifiers, the checks and the error codes are described
 * in include/demos_ledger.h. Every byte the verifier reads comes through one
 * bounds-checked reader (struct reader), and every count and length taken
 * from the wire is checked against its limit before it is used. Nothing
 * here signs: the test signer (signer.c) is a separate translation unit
 * that the shipped libraries do not contain. */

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

/* What this verifier checks of each kind: only TRANSFER, with 1 to 8
 * inputs, 1 to 16 outputs and no extra data. */
typedef struct
{
  uint8_t checked;
  uint8_t min_inputs, max_inputs;
  uint8_t min_outputs, max_outputs;
  uint16_t max_extra;
} kind_rule;

static const kind_rule kinds[DEMOS_LEDGER_KINDS] = {
  { 1, 1, DEMOS_LEDGER_MAX_INPUTS, 1, DEMOS_LEDGER_MAX_OUTPUTS, 0 },
  { 0, 0, 0, 0, 0, 0 },
  { 0, 0, 0, 0, 0, 0 },
  { 0, 0, 0, 0, 0, 0 },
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

/* The wire, consumed from the front. take returns the next n bytes, or NULL
 * and consumes nothing when fewer than n are left. */
struct reader
{
  const uint8_t *next;
  size_t left;
};

static const uint8_t *
take(struct reader *r, const size_t n)
{
  if (n > r->left) return NULL;

  const uint8_t *bytes = r->next;
  r->next += n;
  r->left -= n;
  return bytes;
}

static uint16_t
load_u16(const uint8_t in[2])
{
  return (uint16_t)((in[0] << 8) | in[1]);
}

static uint64_t
load_u64(const uint8_t in[8])
{
  uint64_t value = 0;
  for (int i = 0; i < 8; i++)
    value = (value << 8) | in[i];

  return value;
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
demos_ledger_statement(const uint8_t chain_id[DEMOS_LEDGER_CHAIN_ID_BYTES],
                       const uint8_t suite, const uint8_t commitment[HASH],
                       const uint8_t previous[HASH], const uint8_t action[HASH],
                       const uint64_t expiry_ms, uint8_t out[HASH])
{
  demos_proof_message(out, DEMOS_PROOF_VERSION, chain_id, suite, commitment,
                      previous, DEMOS_LEDGER_STATEMENT_IDENTITIES, action,
                      expiry_ms);
}

/* 0 if a move may use the suite, else why not. */
static int
suite_in_moves(const uint8_t suite)
{
  const demos_ledger_suite_info *info = demos_ledger_suite(suite);

  if (info == NULL) return DEMOS_LEDGER_E_SUITE_UNKNOWN;
  if (!info->in_moves) return DEMOS_LEDGER_E_SUITE_NOT_LEDGER;
  return 0;
}

int
demos_ledger_owner_v2(const uint8_t chain_id[DEMOS_LEDGER_CHAIN_ID_BYTES],
                      const uint8_t suite, const uint8_t nonce_hash[HASH],
                      const uint8_t pk_hash[HASH], uint8_t out[HASH])
{
  if (chain_id == NULL || nonce_hash == NULL || pk_hash == NULL || out == NULL)
    return DEMOS_LEDGER_E_ARGUMENT;

  const int usable = suite_in_moves(suite);
  if (usable != 0) return usable;

  const demos_ledger_part parts[4]
      = { { chain_id, DEMOS_LEDGER_CHAIN_ID_BYTES },
          { &suite, 1 },
          { nonce_hash, HASH },
          { pk_hash, HASH } };
  demos_ledger_tagged_hash(DEMOS_LEDGER_TAG_OWNER, parts, 4, out);
  return 0;
}

/* The fixed header: magic, version, kind and the three counts, each against
 * the limits of the format. */
static int
decode_header(struct reader *r, demos_ledger_decoded *d)
{
  const uint8_t *h = take(r, DEMOS_LEDGER_HEADER_BYTES);

  if (h == NULL) return DEMOS_LEDGER_E_TRUNCATED;
  if (h[0] != DEMOS_LEDGER_MAGIC_0 || h[1] != DEMOS_LEDGER_MAGIC_1)
    return DEMOS_LEDGER_E_MAGIC;
  if (h[2] != DEMOS_LEDGER_FORMAT_VERSION) return DEMOS_LEDGER_E_VERSION;
  if (h[3] < 1 || h[3] > DEMOS_LEDGER_KINDS) return DEMOS_LEDGER_E_KIND_UNKNOWN;

  d->kind = h[3];
  d->chain_id = &h[4];
  d->expiry_ms = load_u64(&h[36]);
  d->fee = load_u64(&h[44]);
  d->n_inputs = h[52];
  d->n_outputs = h[53];
  d->extra_len = load_u16(&h[54]);

  if (d->n_inputs > DEMOS_LEDGER_MAX_INPUTS)
    return DEMOS_LEDGER_E_TOO_MANY_INPUTS;
  if (d->n_outputs > DEMOS_LEDGER_MAX_OUTPUTS)
    return DEMOS_LEDGER_E_TOO_MANY_OUTPUTS;
  if (d->extra_len > DEMOS_LEDGER_MAX_EXTRA_BYTES)
    return DEMOS_LEDGER_E_EXTRA_TOO_LONG;
  return 0;
}

/* The kind's own count and extra rules. Only TRANSFER is checked here. */
static int
check_kind_shape(const demos_ledger_decoded *d)
{
  const kind_rule *rule = &kinds[d->kind - 1];

  if (!rule->checked) return DEMOS_LEDGER_E_KIND_UNSUPPORTED;
  if (d->n_inputs < rule->min_inputs) return DEMOS_LEDGER_E_NO_INPUTS;
  if (d->n_outputs < rule->min_outputs) return DEMOS_LEDGER_E_NO_OUTPUTS;
  if (d->extra_len > rule->max_extra) return DEMOS_LEDGER_E_EXTRA;
  return 0;
}

/* Inputs, outputs, extra data and the witness, after the header. */
static int
decode_lists(struct reader *r, const size_t len, demos_ledger_decoded *d)
{
  for (size_t i = 0; i < d->n_inputs; i++)
  {
    demos_ledger_decoded_input *in = &d->inputs[i];

    if ((in->unit_id = take(r, HASH)) == NULL) return DEMOS_LEDGER_E_TRUNCATED;
    const uint8_t *suite = take(r, 1);
    if (suite == NULL) return DEMOS_LEDGER_E_TRUNCATED;
    const int usable = suite_in_moves(*suite);
    if (usable != 0) return usable;

    in->suite = *suite;
    in->public_key_len = demos_ledger_suite(in->suite)->public_key_bytes;
    in->signature_len = demos_ledger_suite(in->suite)->signature_bytes;
    if ((in->nonce_hash = take(r, HASH)) == NULL
        || (in->public_key = take(r, in->public_key_len)) == NULL)
      return DEMOS_LEDGER_E_TRUNCATED;
  }

  for (size_t o = 0; o < d->n_outputs; o++)
  {
    demos_ledger_decoded_output *out = &d->outputs[o];
    const uint8_t *type = take(r, 1);

    if (type == NULL) return DEMOS_LEDGER_E_TRUNCATED;
    out->type = *type;
    if (out->type == DEMOS_LEDGER_OUTPUT_UNIT) out->target = NULL;
    else if (out->type == DEMOS_LEDGER_OUTPUT_POSITION)
    {
      if ((out->target = take(r, HASH)) == NULL)
        return DEMOS_LEDGER_E_TRUNCATED;
    }
    else
      return DEMOS_LEDGER_E_OUTPUT_TYPE;

    const uint8_t *suite = take(r, 1);
    if (suite == NULL) return DEMOS_LEDGER_E_TRUNCATED;
    const int usable = suite_in_moves(*suite);
    if (usable != 0) return usable;
    out->suite = *suite;
    if ((out->commitment = take(r, HASH)) == NULL)
      return DEMOS_LEDGER_E_TRUNCATED;
    const uint8_t *amount = take(r, 8);
    if (amount == NULL) return DEMOS_LEDGER_E_TRUNCATED;
    out->amount = load_u64(amount);
  }

  if ((d->extra = take(r, d->extra_len)) == NULL)
    return DEMOS_LEDGER_E_TRUNCATED;
  d->body_len = len - r->left;

  d->witness = r->next;
  for (size_t i = 0; i < d->n_inputs; i++)
  {
    demos_ledger_decoded_input *in = &d->inputs[i];

    if ((in->signature = take(r, in->signature_len)) == NULL)
      return DEMOS_LEDGER_E_TRUNCATED;
  }
  d->witness_len = len - d->body_len - r->left;

  if (r->left != 0) return DEMOS_LEDGER_E_TRAILING;
  return 0;
}

int
demos_ledger_decode(const uint8_t *wire, const size_t len,
                    demos_ledger_decoded *out)
{
  if (wire == NULL || out == NULL) return DEMOS_LEDGER_E_ARGUMENT;
  if (len > DEMOS_LEDGER_MAX_WIRE_BYTES) return DEMOS_LEDGER_E_SIZE;

  struct reader r = { wire, len };
  memset(out, 0, sizeof *out);
  int res = decode_header(&r, out);
  if (res == 0) res = check_kind_shape(out);
  if (res == 0) res = decode_lists(&r, len, out);
  return res;
}

/* 0 if the policy is one a genesis could pin. */
static int
check_policy(const demos_ledger_policy *p)
{
  const uint32_t all_kinds
      = DEMOS_LEDGER_KIND_BIT(DEMOS_LEDGER_KINDS) * 2u - 1u;

  if ((p->spend_suites & ~(uint32_t)DEMOS_LEDGER_MOVE_SUITES) != 0
      || (p->receive_suites & ~(uint32_t)DEMOS_LEDGER_MOVE_SUITES) != 0
      || (p->kinds & ~all_kinds) != 0
      || p->amount_rule > DEMOS_LEDGER_AMOUNT_ONE || p->max_expiry_ms == 0
      || p->max_expiry_ms > DEMOS_LEDGER_MAX_EXPIRY_MS)
    return DEMOS_LEDGER_E_POLICY;
  return 0;
}

static int
suite_allowed(const uint32_t mask, const uint8_t suite)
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

/* The policy's suites, the amounts and the amount rule, and duplicates. */
static int
check_contents(const demos_ledger_policy *p, const demos_ledger_decoded *d)
{
  for (size_t i = 0; i < d->n_inputs; i++)
    if (!suite_allowed(p->spend_suites, d->inputs[i].suite))
      return DEMOS_LEDGER_E_SPEND_SUITE_DISABLED;
  for (size_t o = 0; o < d->n_outputs; o++)
  {
    const demos_ledger_decoded_output *out = &d->outputs[o];

    if (out->type == DEMOS_LEDGER_OUTPUT_POSITION
        && !suite_allowed(p->spend_suites, out->suite))
      return DEMOS_LEDGER_E_SPEND_SUITE_DISABLED;
    if (out->type == DEMOS_LEDGER_OUTPUT_UNIT
        && !suite_allowed(p->receive_suites, out->suite))
      return DEMOS_LEDGER_E_RECEIVE_SUITE_DISABLED;
  }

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

/* One unit record per input, for that unit and suite, then conservation. */
static int
check_records(const demos_ledger_decoded *d, const demos_ledger_auth *auths,
              const size_t n_auths)
{
  if (n_auths != d->n_inputs) return DEMOS_LEDGER_E_AUTH_COUNT;

  struct sum in = { 0, 0 }, out = { 0, 0 };
  for (size_t i = 0; i < d->n_inputs; i++)
  {
    const demos_ledger_auth *auth = &auths[i];

    if (auth->kind != DEMOS_LEDGER_AUTH_UNIT
        || memcmp(auth->id, d->inputs[i].unit_id, HASH) != 0
        || auth->suite != d->inputs[i].suite || auth->public_key != NULL
        || auth->public_key_len != 0)
      return DEMOS_LEDGER_E_AUTH_MISMATCH;
    if (auth->amount < 1 || auth->amount > DEMOS_LEDGER_MAX_AMOUNT)
      return DEMOS_LEDGER_E_AUTH_AMOUNT;
    add_amount(&in, auth->amount);
  }

  for (size_t o = 0; o < d->n_outputs; o++)
    add_amount(&out, d->outputs[o].amount);
  add_amount(&out, d->fee);
  if (in.high != out.high || in.low != out.low)
    return DEMOS_LEDGER_E_CONSERVATION;
  return 0;
}

/* Each revealed nonce hash and public key must open the commitment of the
 * unit it spends, under this chain. */
static int
check_openings(const demos_ledger_decoded *d, const demos_ledger_auth *auths)
{
  for (size_t i = 0; i < d->n_inputs; i++)
  {
    const demos_ledger_decoded_input *in = &d->inputs[i];
    uint8_t pk_hash[HASH], commitment[HASH];

    crypto_hash_sha512(pk_hash, in->public_key, in->public_key_len);
    if (demos_ledger_owner_v2(d->chain_id, in->suite, in->nonce_hash, pk_hash,
                              commitment)
            != 0
        || memcmp(commitment, auths[i].commitment, HASH) != 0)
      return DEMOS_LEDGER_E_OPENING;
  }
  return 0;
}

/* Verifies one signature over a 64-byte statement in the pure mode of FIPS
 * 204 or 205 with the move context string. OpenSSL's answer 0 is a
 * rejection; anything else that is not 1 is a local fault. The thread's
 * error queue is left as it was. */
static int
verify_signature(const demos_ledger_decoded_input *in,
                 const uint8_t statement[HASH])
{
  const char *algorithm = demos_ledger_suite(in->suite)->algorithm;
  int res = DEMOS_LEDGER_E_PROVIDER;

  ERR_set_mark();
  EVP_PKEY *key = EVP_PKEY_new_raw_public_key_ex(
      NULL, algorithm, NULL, in->public_key, in->public_key_len);
  EVP_PKEY_CTX *ctx = key ? EVP_PKEY_CTX_new_from_pkey(NULL, key, NULL) : NULL;
  EVP_SIGNATURE *signature
      = ctx ? EVP_SIGNATURE_fetch(NULL, algorithm, NULL) : NULL;
  OSSL_PARAM params[2] = { OSSL_PARAM_construct_octet_string(
                               OSSL_SIGNATURE_PARAM_CONTEXT_STRING,
                               (void *)(uintptr_t)DEMOS_LEDGER_CONTEXT_MOVE,
                               sizeof DEMOS_LEDGER_CONTEXT_MOVE - 1),
                           OSSL_PARAM_construct_end() };

  if (signature != NULL
      && EVP_PKEY_verify_message_init(ctx, signature, params) == 1)
  {
    const int verified = EVP_PKEY_verify(ctx, in->signature, in->signature_len,
                                         statement, HASH);
    if (verified == 1) res = 0;
    else if (verified == 0)
      res = DEMOS_LEDGER_E_SIGNATURE;
  }

  EVP_SIGNATURE_free(signature);
  EVP_PKEY_CTX_free(ctx);
  EVP_PKEY_free(key);
  ERR_pop_to_mark();
  return res;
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
  struct reader r = { wire, len };
  memset(&d, 0, sizeof d);
  if ((res = decode_header(&r, &d)) != 0) return res;
  if ((p->kinds & DEMOS_LEDGER_KIND_BIT(d.kind)) == 0)
    return DEMOS_LEDGER_E_KIND_DISABLED;
  if (!kinds[d.kind - 1].checked) return DEMOS_LEDGER_E_KIND_UNSUPPORTED;
  if (memcmp(d.chain_id, p->chain_id, DEMOS_LEDGER_CHAIN_ID_BYTES) != 0)
    return DEMOS_LEDGER_E_CHAIN;
  if ((res = check_kind_shape(&d)) != 0
      || (res = decode_lists(&r, len, &d)) != 0
      || (res = check_contents(p, &d)) != 0
      || (res = check_expiry(p, d.expiry_ms, now_ms)) != 0
      || (res = check_records(&d, auths, n_auths)) != 0
      || (res = check_openings(&d, auths)) != 0)
    return res;

  uint8_t move_id[HASH];
  const demos_ledger_part body = { wire, d.body_len };
  demos_ledger_tagged_hash(DEMOS_LEDGER_TAG_MOVE_ID, &body, 1, move_id);

  for (size_t i = 0; i < d.n_inputs; i++)
  {
    uint8_t statement[HASH];

    demos_ledger_statement(d.chain_id, d.inputs[i].suite, auths[i].commitment,
                           d.inputs[i].unit_id, move_id, d.expiry_ms,
                           statement);
    if ((res = verify_signature(&d.inputs[i], statement)) != 0) return res;
  }

  out->kind = d.kind;
  memcpy(out->move_id, move_id, HASH);
  const demos_ledger_part witness = { d.witness, d.witness_len };
  demos_ledger_tagged_hash(DEMOS_LEDGER_TAG_WITNESS, &witness, 1,
                           out->witness_hash);
  out->expiry_ms = d.expiry_ms;
  out->fee = d.fee;
  out->body_len = d.body_len;
  out->n_inputs = d.n_inputs;
  for (size_t i = 0; i < d.n_inputs; i++)
    memcpy(out->input_ids[i], d.inputs[i].unit_id, HASH);
  out->n_outputs = d.n_outputs;
  for (size_t o = 0; o < d.n_outputs; o++)
  {
    demos_ledger_output *output = &out->outputs[o];
    uint8_t index[2];

    output->type = d.outputs[o].type;
    output->suite = d.outputs[o].suite;
    memcpy(output->commitment, d.outputs[o].commitment, HASH);
    if (d.outputs[o].target != NULL)
      memcpy(output->target, d.outputs[o].target, HASH);
    output->amount = d.outputs[o].amount;
    store_u16(index, (uint16_t)o);
    const demos_ledger_part parts[2] = { { move_id, HASH }, { index, 2 } };
    demos_ledger_tagged_hash(DEMOS_LEDGER_TAG_OUTPUT_ID, parts, 2, output->id);
  }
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
  static const char *const tags[5]
      = { DEMOS_LEDGER_TAG_MOVE_ID, DEMOS_LEDGER_TAG_WITNESS,
          DEMOS_LEDGER_TAG_OUTPUT_ID, DEMOS_LEDGER_TAG_OWNER, DEMOS_PROOF_TAG };
  static const uint8_t vectors[HASH] = { DEMOS_LEDGER_VECTORS_SHA512 };
  struct encoding e;

  if (out == NULL) return DEMOS_LEDGER_E_ARGUMENT;

  e.len = 0;
  e.full = 0;
  put_string(&e, DEMOS_LEDGER_RULES_VERSION);
  put_u8(&e, DEMOS_LEDGER_MAGIC_0);
  put_u8(&e, DEMOS_LEDGER_MAGIC_1);
  put_u8(&e, DEMOS_LEDGER_FORMAT_VERSION);
  put_u8(&e, 5);
  for (size_t i = 0; i < 5; i++)
    put_string(&e, tags[i]);
  put_u8(&e, DEMOS_LEDGER_STATEMENT_VERSION);
  put_u64(&e, DEMOS_LEDGER_STATEMENT_IDENTITIES);
  put_u8(&e, 1);
  put_string(&e, DEMOS_LEDGER_CONTEXT_MOVE);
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
