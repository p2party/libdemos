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

#define HASH DEMOS_LEDGER_HASH_BYTES

/* The statement is the core library's: its version, domain and action. */
_Static_assert(DEMOS_LEDGER_STATEMENT_VERSION == DEMOS_PROOF_VERSION,
               "the statement version is the ownership proof's");
_Static_assert(DEMOS_LEDGER_CHAIN_ID_BYTES == DEMOS_PROOF_DOMAIN_BYTES,
               "the chain ID is the statement's domain");
_Static_assert(HASH == DEMOS_PROOF_ACTION_BYTES
                   && HASH == crypto_hash_sha512_BYTES,
               "the move ID is the statement's action");
_Static_assert(sizeof DEMOS_LEDGER_STATEMENT_TAG == sizeof DEMOS_PROOF_TAG,
               "the statement tag is the ownership proof's");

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
