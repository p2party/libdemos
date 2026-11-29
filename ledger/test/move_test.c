/* Unit tests of the move verifier: the rules digest against the header's
 * constants, identifiers and the statement against an independent
 * construction (OpenSSL's SHA-512 and the layout the header documents),
 * re-signing, the arguments and policies the verifier refuses, the size
 * and expiry bounds, purity, and the decoder's round trip. */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <openssl/err.h>

#include "../../__tests__/check.h"
#include "../move_internal.h"
#include "../signer.h"
#include "codes.h"
#include "files.h"
#include "fixtures.h"
#include "json.h"

#define HASH DEMOS_LEDGER_HASH_BYTES
#define CAPACITY (DEMOS_LEDGER_MAX_WIRE_BYTES + 4096)
#define COIN UINT64_C(100000000)

/* The rules digest of this tree, DEMOS_LEDGER_RULES_DIGEST_KAT, is pinned
 * once, in ledger/CMakeLists.txt (DEMOS_LEDGER_RULES_DIGEST), for this test
 * and for demos-ledger --rules. */

static demos_ledger_test_key keys[DEMOS_LEDGER_SUITES + 1]
                                 [FIXTURE_KEYS_PER_SUITE];

/* TH(tag, m) through OpenSSL's SHA-512, written out from the header's
 * definition rather than through libdemos's tagged hash. */
static void
th(const char *tag, const uint8_t *m, const size_t n, uint8_t out[HASH])
{
  const size_t tag_len = strlen(tag);
  uint8_t *input = malloc(1 + tag_len + n);

  if (input == NULL)
  {
    memset(out, 0, HASH);
    return;
  }
  input[0] = (uint8_t)tag_len;
  memcpy(&input[1], tag, tag_len);
  if (n > 0) memcpy(&input[1 + tag_len], m, n);
  demos_ledger_test_sha512(input, 1 + tag_len + n, out);
  free(input);
}

static void
store(uint8_t *out, const size_t n, uint64_t value)
{
  for (size_t i = n; i-- > 0;)
  {
    out[i] = (uint8_t)value;
    value >>= 8;
  }
}

/* A move of the fixtures, and what checking it needs. */
struct move
{
  demos_ledger_test_body body;
  const demos_ledger_test_key *signers[DEMOS_LEDGER_TEST_MAX_INPUTS];
  uint8_t commitments[DEMOS_LEDGER_TEST_MAX_INPUTS][HASH];
  demos_ledger_auth auths[DEMOS_LEDGER_TEST_MAX_INPUTS];
  demos_ledger_policy policy;
  uint64_t now_ms;
  uint8_t wire[CAPACITY];
  size_t len;
};

static struct move moves[4];

/* One input of the suite's key 0 to a receiver and change, with a position
 * output too. */
static void
simple(struct move *m, const uint8_t suite, const uint32_t unit)
{
  memset(m, 0, sizeof *m);
  fixture_body(&m->body, 1000);
  fixture_input(&m->body, 0, &keys[suite][0], unit, 10 * COIN,
                m->commitments[0], &m->auths[0]);
  m->signers[0] = &keys[suite][0];
  m->body.n_inputs = 1;
  fixture_unit_output(&m->body, 0, DEMOS_LEDGER_SUITE_ML_DSA_65, 1, 3 * COIN);
  fixture_position_output(&m->body, 1, suite, 2, 3, 2 * COIN);
  fixture_unit_output(&m->body, 2, suite, 4, 5 * COIN - 1000);
  m->body.n_outputs = 3;
  m->policy = fixture_policy(0, DEMOS_LEDGER_MOVE_SUITES);
  m->now_ms = FIXTURE_NOW_MS;
}

static int
sign(struct move *m, const demos_ledger_test_sign_options *options)
{
  m->len = demos_ledger_test_sign_move(&m->body, m->signers,
                                       (const uint8_t (*)[HASH])m->commitments,
                                       options, m->wire, sizeof m->wire);
  return m->len > 0;
}

static int
check(const struct move *m, demos_ledger_result *result)
{
  return demos_ledger_check_move(&m->policy, m->auths, m->body.n_inputs,
                                 m->wire, m->len, m->now_ms, result);
}

/* The digest's encoding, written out again from the header's macros. */
struct encoding
{
  uint8_t bytes[2048];
  size_t len;
};

static void
put(struct encoding *e, const void *data, const size_t n)
{
  memcpy(&e->bytes[e->len], data, n);
  e->len += n;
}

static void
put_n(struct encoding *e, const size_t n, const uint64_t value)
{
  store(&e->bytes[e->len], n, value);
  e->len += n;
}

static void
put_text(struct encoding *e, const char *text)
{
  put_n(e, 1, strlen(text));
  put(e, text, strlen(text));
}

static void
check_rules_digest(void)
{
  static const struct
  {
    const char *algorithm;
    size_t public_key, signature;
    int in_moves;
  } suites[DEMOS_LEDGER_SUITES] = {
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
  struct encoding e;
  uint8_t vectors[HASH], expected[HASH], digest[HASH];
  size_t len = 0;
  char *file = test_read_file(DEMOS_LEDGER_VECTORS_FILE, &len);

  e.len = 0;
  demos_ledger_test_sha512((const uint8_t *)file, len, vectors);
  free(file);
  put_text(&e, DEMOS_LEDGER_RULES_VERSION);
  put_n(&e, 1, DEMOS_LEDGER_MAGIC_0);
  put_n(&e, 1, DEMOS_LEDGER_MAGIC_1);
  put_n(&e, 1, DEMOS_LEDGER_FORMAT_VERSION);
  put_n(&e, 1, 7);
  put_text(&e, DEMOS_LEDGER_TAG_MOVE_ID);
  put_text(&e, DEMOS_LEDGER_TAG_WITNESS);
  put_text(&e, DEMOS_LEDGER_TAG_OUTPUT_ID);
  put_text(&e, DEMOS_LEDGER_TAG_OWNER);
  put_text(&e, DEMOS_LEDGER_TAG_VALIDATOR_ID);
  put_text(&e, DEMOS_LEDGER_TAG_BLOCK);
  put_text(&e, DEMOS_LEDGER_STATEMENT_TAG);
  put_n(&e, 1, DEMOS_LEDGER_STATEMENT_VERSION);
  put_n(&e, 8, DEMOS_LEDGER_STATEMENT_IDENTITIES);
  put_n(&e, 1, 3);
  put_text(&e, DEMOS_LEDGER_CONTEXT_MOVE);
  put_text(&e, DEMOS_LEDGER_CONTEXT_ROTATE);
  put_text(&e, DEMOS_LEDGER_CONTEXT_BLOCK);
  put_n(&e, 1, DEMOS_LEDGER_SUITES);
  for (size_t s = 0; s < DEMOS_LEDGER_SUITES; s++)
  {
    put_n(&e, 1, s + 1);
    put_text(&e, suites[s].algorithm);
    put_n(&e, 2, suites[s].public_key);
    put_n(&e, 2, suites[s].signature);
    put_n(&e, 1, (uint64_t)suites[s].in_moves);
  }
  /* The kinds table as the header documents it: checked, the input and
   * output counts and the longest extra data (step 16). */
  static const struct
  {
    unsigned checked, min_in, max_in, min_out, max_out, max_extra;
  } kinds[DEMOS_LEDGER_KINDS] = {
    { 1, 1, 8, 1, 16, 0 },    { 1, 0, 0, 0, 0, 2786 }, { 1, 0, 8, 0, 16, 5449 },
    { 1, 0, 0, 0, 0, 16384 }, { 0, 0, 0, 0, 0, 0 },    { 0, 0, 0, 0, 0, 0 },
    { 0, 0, 0, 0, 0, 0 },     { 0, 0, 0, 0, 0, 0 },    { 0, 0, 0, 0, 0, 0 },
  };
  static const unsigned actions[DEMOS_LEDGER_ACTIONS][4]
      = { { 1, 8, 0, 16 }, { 0, 0, 0, 0 }, { 1, 8, 0, 16 }, { 0, 0, 0, 0 } };
  put_n(&e, 1, DEMOS_LEDGER_KINDS);
  for (unsigned k = 1; k <= DEMOS_LEDGER_KINDS; k++)
  {
    put_n(&e, 1, k);
    put_n(&e, 1, kinds[k - 1].checked);
    put_n(&e, 1, kinds[k - 1].min_in);
    put_n(&e, 1, kinds[k - 1].max_in);
    put_n(&e, 1, kinds[k - 1].min_out);
    put_n(&e, 1, kinds[k - 1].max_out);
    put_n(&e, 2, kinds[k - 1].max_extra);
  }
  put_n(&e, 1, DEMOS_LEDGER_ACTIONS);
  for (unsigned a = 1; a <= DEMOS_LEDGER_ACTIONS; a++)
  {
    put_n(&e, 1, a);
    for (unsigned i = 0; i < 4; i++)
      put_n(&e, 1, actions[a - 1][i]);
  }
  put_n(&e, 1, 4);
  put_n(&e, 1, DEMOS_LEDGER_AUTH_UNIT);
  put_n(&e, 1, DEMOS_LEDGER_AUTH_POSITION);
  put_n(&e, 1, DEMOS_LEDGER_AUTH_VALIDATOR);
  put_n(&e, 1, DEMOS_LEDGER_AUTH_AUTHOR);
  put_n(&e, 2, DEMOS_LEDGER_HEADER_BYTES);
  put_n(&e, 2, DEMOS_LEDGER_INPUT_FIXED_BYTES);
  put_n(&e, 2, DEMOS_LEDGER_UNIT_OUTPUT_BYTES);
  put_n(&e, 2, DEMOS_LEDGER_POSITION_OUTPUT_BYTES);
  put_n(&e, 1, DEMOS_LEDGER_MAX_INPUTS);
  put_n(&e, 1, DEMOS_LEDGER_MAX_OUTPUTS);
  put_n(&e, 2, DEMOS_LEDGER_MAX_EXTRA_BYTES);
  put_n(&e, 4, DEMOS_LEDGER_MAX_WIRE_BYTES);
  put_n(&e, 8, DEMOS_LEDGER_MAX_AMOUNT);
  put_n(&e, 8, DEMOS_LEDGER_MAX_EXPIRY_MS);
  put_n(&e, 1, DEMOS_LEDGER_MAX_ENDPOINT_BYTES);
  put_n(&e, 2, DEMOS_LEDGER_MAX_COMMISSION_BPS);
  put_n(&e, 1, DEMOS_LEDGER_BLOCK_VERSION);
  put_n(&e, 2, DEMOS_LEDGER_BLOCK_HEADER_FIXED_BYTES);
  put_n(&e, 2, DEMOS_LEDGER_BLOCK_PARENT_BYTES);
  put_n(&e, 4, DEMOS_LEDGER_MAX_PAYLOAD_BYTES);
  put_n(&e, 2, DEMOS_LEDGER_MAX_BLOCK_MOVES);
  put_n(&e, 1, 2);
  put_n(&e, 1, 3);
  put_n(&e, 1, DEMOS_LEDGER_AMOUNT_ANY);
  put_n(&e, 1, DEMOS_LEDGER_AMOUNT_POWER_OF_TWO);
  put_n(&e, 1, DEMOS_LEDGER_AMOUNT_ONE);
  put(&e, vectors, HASH);
  th(DEMOS_LEDGER_TAG_RULES, e.bytes, e.len, expected);

  const int res = demos_ledger_rules_digest(digest);
  char hex[2 * HASH + 1];
  for (size_t i = 0; i < HASH; i++)
    snprintf(&hex[2 * i], 3, "%02x", digest[i]);
  CHECK(res == 0 && memcmp(digest, expected, HASH) == 0,
        "the rules digest is TH(rules, the header's constants, tables and "
        "SHA-512 of the vectors file), %zu encoded bytes: %s",
        e.len, hex);
  CHECK(strcmp(hex, DEMOS_LEDGER_RULES_DIGEST_KAT) == 0,
        "the rules digest is the recorded one (%s)",
        DEMOS_LEDGER_RULES_DIGEST_KAT);
  CHECK(demos_ledger_rules_digest(NULL) == DEMOS_LEDGER_E_ARGUMENT,
        "demos_ledger_rules_digest(NULL) is refused");
}

static void
check_owner(void)
{
  uint8_t chain[DEMOS_LEDGER_CHAIN_ID_BYTES], nonce_hash[HASH], pk_hash[HASH];
  uint8_t got[HASH], want[HASH], m[DEMOS_LEDGER_CHAIN_ID_BYTES + 1 + 2 * HASH];
  int right = 1;

  fixture_chain(0, chain);
  fixture_bytes("nonce hash", 0, nonce_hash, HASH);
  fixture_bytes("pk hash", 0, pk_hash, HASH);
  for (uint8_t suite = 1; suite <= 4; suite++)
  {
    memcpy(m, chain, sizeof chain);
    m[sizeof chain] = suite;
    memcpy(&m[sizeof chain + 1], nonce_hash, HASH);
    memcpy(&m[sizeof chain + 1 + HASH], pk_hash, HASH);
    th(DEMOS_LEDGER_TAG_OWNER, m, sizeof m, want);
    right
        = right
          && demos_ledger_owner_v2(chain, suite, nonce_hash, pk_hash, got) == 0
          && memcmp(got, want, HASH) == 0;
  }
  CHECK(right,
        "demos_ledger_owner_v2 is TH(owner, chain ID || suite || nonce hash || "
        "public key hash) for suites 1 to 4");
  CHECK(demos_ledger_owner_v2(chain, 0, nonce_hash, pk_hash, got)
                == DEMOS_LEDGER_E_SUITE_UNKNOWN
            && demos_ledger_owner_v2(chain, 6, nonce_hash, pk_hash, got)
                   == DEMOS_LEDGER_E_SUITE_UNKNOWN
            && demos_ledger_owner_v2(chain, 5, nonce_hash, pk_hash, got)
                   == DEMOS_LEDGER_E_SUITE_NOT_LEDGER,
        "owner commitments for suites 0 and 6 are unknown and for suite 5 not "
        "for the ledger");
  CHECK(demos_ledger_owner_v2(NULL, 1, nonce_hash, pk_hash, got)
                == DEMOS_LEDGER_E_ARGUMENT
            && demos_ledger_owner_v2(chain, 1, NULL, pk_hash, got)
                   == DEMOS_LEDGER_E_ARGUMENT
            && demos_ledger_owner_v2(chain, 1, nonce_hash, NULL, got)
                   == DEMOS_LEDGER_E_ARGUMENT
            && demos_ledger_owner_v2(chain, 1, nonce_hash, pk_hash, NULL)
                   == DEMOS_LEDGER_E_ARGUMENT,
        "demos_ledger_owner_v2 refuses each NULL argument");
}

/* The identifiers of an accepted move against TH computed here. */
static void
check_identifiers(void)
{
  struct move *m = &moves[0];
  demos_ledger_result r;
  uint8_t move_id[HASH], witness[HASH], id[HASH], index_m[HASH + 2];

  simple(m, DEMOS_LEDGER_SUITE_ML_DSA_65, 1);
  const int signed_ok = sign(m, NULL);
  const int res = check(m, &r);
  demos_ledger_decoded d;
  const int decoded = demos_ledger_decode(m->wire, m->len, &d) == 0;

  th(DEMOS_LEDGER_TAG_MOVE_ID, m->wire, d.body_len, move_id);
  th(DEMOS_LEDGER_TAG_WITNESS, &m->wire[d.body_len], m->len - d.body_len,
     witness);
  int ids = r.n_outputs == 3;
  for (size_t o = 0; ids && o < r.n_outputs; o++)
  {
    memcpy(index_m, move_id, HASH);
    store(&index_m[HASH], 2, o);
    th(DEMOS_LEDGER_TAG_OUTPUT_ID, index_m, sizeof index_m, id);
    const demos_ledger_output *x = &r.outputs[o];
    const demos_ledger_output *b = &m->body.outputs[o];
    uint8_t zero[HASH] = { 0 };
    ids = ids && memcmp(x->id, id, HASH) == 0 && x->type == b->type
          && x->suite == b->suite && x->amount == b->amount
          && memcmp(x->commitment, b->commitment, HASH) == 0
          && memcmp(x->target,
                    b->type == DEMOS_LEDGER_OUTPUT_POSITION ? b->target : zero,
                    HASH)
                 == 0;
  }
  CHECK(signed_ok && res == 0 && decoded
            && d.body_len
                   == DEMOS_LEDGER_HEADER_BYTES + DEMOS_LEDGER_INPUT_FIXED_BYTES
                          + DEMOS_LEDGER_ML_DSA_65_PUBLIC_KEY_BYTES
                          + 2 * DEMOS_LEDGER_UNIT_OUTPUT_BYTES
                          + DEMOS_LEDGER_POSITION_OUTPUT_BYTES
            && m->len == d.body_len + DEMOS_LEDGER_ML_DSA_65_SIGNATURE_BYTES
            && r.body_len == d.body_len,
        "a 1-input ML-DSA-65 move with two unit outputs and a position is "
        "accepted, and its body and wire have the documented lengths "
        "(%zu and %zu bytes)",
        d.body_len, m->len);
  CHECK(memcmp(r.move_id, move_id, HASH) == 0
            && memcmp(r.witness_hash, witness, HASH) == 0 && ids
            && r.n_inputs == 1
            && memcmp(r.input_ids[0], m->body.inputs[0].unit_id, HASH) == 0
            && r.fee == m->body.fee && r.expiry_ms == m->body.expiry_ms
            && r.kind == DEMOS_LEDGER_KIND_TRANSFER,
        "the move ID covers the body only, the witness hash the signatures, "
        "and each output ID is TH(output-id, move ID || u16 index)");
}

/* The statement written out from the header's documentation: a move signed
 * over it is accepted. */
static void
check_statement_layout(void)
{
  struct move *m = &moves[1];
  demos_ledger_result r;
  uint8_t move_id[HASH], statement[HASH], internal[HASH];
  uint8_t s[1 + DEMOS_LEDGER_CHAIN_ID_BYTES + 1 + HASH + HASH + 8 + HASH + 8];
  size_t at = 0, written = 0;

  simple(m, DEMOS_LEDGER_SUITE_ML_DSA_65, 2);
  m->len = demos_ledger_test_encode_body(&m->body, m->wire, sizeof m->wire);
  th(DEMOS_LEDGER_TAG_MOVE_ID, m->wire, m->len, move_id);
  s[at++] = 2;
  memcpy(&s[at], m->body.chain_id, DEMOS_LEDGER_CHAIN_ID_BYTES);
  at += DEMOS_LEDGER_CHAIN_ID_BYTES;
  s[at++] = DEMOS_LEDGER_SUITE_ML_DSA_65;
  memcpy(&s[at], m->commitments[0], HASH);
  at += HASH;
  memcpy(&s[at], m->body.inputs[0].unit_id, HASH);
  at += HASH;
  store(&s[at], 8, 1);
  at += 8;
  memcpy(&s[at], move_id, HASH);
  at += HASH;
  store(&s[at], 8, m->body.expiry_ms);
  at += 8;
  th(DEMOS_LEDGER_STATEMENT_TAG, s, at, statement);
  demos_ledger_statement(m->body.chain_id, DEMOS_LEDGER_SUITE_ML_DSA_65,
                         m->commitments[0], m->body.inputs[0].unit_id, move_id,
                         m->body.expiry_ms, internal);

  const int signed_ok = demos_ledger_test_sign(
      m->signers[0], "p2party/ledger/v2/move", 0, statement, &m->wire[m->len],
      sizeof m->wire - m->len, &written);
  m->len += written;
  CHECK(at == sizeof s && memcmp(statement, internal, HASH) == 0 && signed_ok
            && check(m, &r) == 0,
        "the authorization statement is TH(%s, u8 2 || chain ID || u8 "
        "suite || commitment || unit ID || u64 1 || move ID || u64 expiry), "
        "the same bytes as the core library's, and a move signed over it "
        "with context p2party/ledger/v2/move is accepted",
        DEMOS_LEDGER_STATEMENT_TAG);
}

/* The statement written out from the header's documentation, signed with a
 * context string: TH(demos/proof/v2, u8 2 || chain ID || u8 suite ||
 * current || previous || u64 1 || move ID || u64 expiry). */
static size_t
sign_statement_here(const demos_ledger_test_key *key, const char *context,
                    const uint8_t chain[DEMOS_LEDGER_CHAIN_ID_BYTES],
                    const uint8_t current[HASH], const uint8_t previous[HASH],
                    const uint8_t move_id[HASH], const uint64_t expiry,
                    uint8_t *out, const size_t capacity)
{
  uint8_t s[1 + DEMOS_LEDGER_CHAIN_ID_BYTES + 1 + HASH + HASH + 8 + HASH + 8];
  uint8_t statement[HASH];
  size_t at = 0, written = 0;

  s[at++] = 2;
  memcpy(&s[at], chain, DEMOS_LEDGER_CHAIN_ID_BYTES);
  at += DEMOS_LEDGER_CHAIN_ID_BYTES;
  s[at++] = key->suite;
  memcpy(&s[at], current, HASH);
  at += HASH;
  memcpy(&s[at], previous, HASH);
  at += HASH;
  store(&s[at], 8, 1);
  at += 8;
  memcpy(&s[at], move_id, HASH);
  at += HASH;
  store(&s[at], 8, expiry);
  at += 8;
  th(DEMOS_LEDGER_STATEMENT_TAG, s, at, statement);
  return demos_ledger_test_sign(key, context, 0, statement, out, capacity,
                                &written)
             ? written
             : 0;
}

/* The validator ID written out: TH(validator-id, chain ID || u8 suite ||
 * SHA-512(key)), through OpenSSL's SHA-512. */
static void
validator_id_here(const uint8_t chain[DEMOS_LEDGER_CHAIN_ID_BYTES],
                  const demos_ledger_test_key *key, uint8_t out[HASH])
{
  uint8_t m[DEMOS_LEDGER_CHAIN_ID_BYTES + 1 + HASH];

  memcpy(m, chain, DEMOS_LEDGER_CHAIN_ID_BYTES);
  m[DEMOS_LEDGER_CHAIN_ID_BYTES] = key->suite;
  demos_ledger_test_sha512(key->public_key, key->public_key_len,
                           &m[DEMOS_LEDGER_CHAIN_ID_BYTES + 1]);
  th("p2party/ledger/v2/validator-id", m, sizeof m, out);
}

/* A register, a rotate of signer_role 0 and an equivocation, each built
 * here from the layouts the header documents and signed over statements
 * and messages written out here: each is accepted. */
static void
check_kind_layouts(void)
{
  struct move *m = &moves[0];
  const demos_ledger_test_key *operator_key
      = &keys[DEMOS_LEDGER_SUITE_ML_DSA_65][FIXTURE_OPERATOR];
  const demos_ledger_test_key *consensus_key
      = &keys[DEMOS_LEDGER_SUITE_ML_DSA_65][FIXTURE_CONSENSUS];
  static const uint8_t zero[HASH];
  static uint8_t extra[FIXTURE_EXTRA_CAPACITY];
  uint8_t id[HASH], internal_id[HASH], move_id[HASH], key_hash[HASH];
  demos_ledger_result r;

  /* register: one input pays the fee; the operator signs with previous =
   * 64 zero bytes. */
  memset(m, 0, sizeof *m);
  fixture_body(&m->body, 1000);
  m->body.kind = DEMOS_LEDGER_KIND_VALIDATOR;
  fixture_input(&m->body, 0, &keys[1][FIXTURE_OWNER], 90, 2 * COIN,
                m->commitments[0], &m->auths[0]);
  m->signers[0] = &keys[1][FIXTURE_OWNER];
  m->body.n_inputs = 1;
  fixture_unit_output(&m->body, 0, DEMOS_LEDGER_SUITE_ML_DSA_65, 91,
                      2 * COIN - 1000);
  m->body.n_outputs = 1;
  {
    const char endpoint[] = "https://validator.example";
    demos_ledger_test_validator x;
    memset(&x, 0, sizeof x);
    x.action = DEMOS_LEDGER_ACTION_REGISTER;
    x.operator_suite = operator_key->suite;
    x.operator_public_key = operator_key->public_key;
    x.operator_public_key_len = operator_key->public_key_len;
    x.for_epoch = 3;
    x.consensus_suite = consensus_key->suite;
    x.consensus_public_key = consensus_key->public_key;
    x.consensus_public_key_len = consensus_key->public_key_len;
    x.endpoint = (const uint8_t *)endpoint;
    x.endpoint_len = sizeof endpoint - 1;
    m->body.extra = extra;
    m->body.extra_len
        = demos_ledger_test_encode_validator(&x, extra, sizeof extra);
  }
  m->policy = fixture_policy(0, DEMOS_LEDGER_TESTNET2_SPEND_SUITES);
  m->now_ms = FIXTURE_NOW_MS;
  validator_id_here(m->body.chain_id, operator_key, id);
  demos_ledger_test_sha512(operator_key->public_key,
                           operator_key->public_key_len, key_hash);
  demos_ledger_validator_id(m->body.chain_id, operator_key->suite, key_hash,
                            internal_id);
  m->len = demos_ledger_test_sign_move(&m->body, m->signers,
                                       (const uint8_t (*)[HASH])m->commitments,
                                       NULL, m->wire, sizeof m->wire);
  const size_t body_len = m->len - DEMOS_LEDGER_ML_DSA_65_SIGNATURE_BYTES;
  th(DEMOS_LEDGER_TAG_MOVE_ID, m->wire, body_len, move_id);
  m->len += sign_statement_here(
      operator_key, "p2party/ledger/v2/move", m->body.chain_id, id, zero,
      move_id, m->body.expiry_ms, &m->wire[m->len], sizeof m->wire - m->len);
  const int registered = demos_ledger_check_move(
      &m->policy, m->auths, 1, m->wire, m->len, m->now_ms, &r);
  CHECK(memcmp(id, internal_id, HASH) == 0 && registered == 0
            && m->body.extra_len == 1 + 1 + 1952 + 4 + 1 + 1952 + 1 + 25 + 2,
        "a register is the action, operator key, for_epoch, consensus key, "
        "endpoint and commission; its validator ID is TH(validator-id, chain "
        "ID || suite || SHA-512(operator key)); signed by the operator over "
        "current = that ID and previous = 64 zero bytes, it is accepted (%s)",
        code_name(registered));

  /* rotate, signer_role 0: the consensus key signs with the rotate
   * context, current = previous = the validator ID. */
  memset(m, 0, sizeof *m);
  fixture_body(&m->body, 0);
  m->body.kind = DEMOS_LEDGER_KIND_VALIDATOR;
  validator_id_here(m->body.chain_id, operator_key, id);
  {
    demos_ledger_test_validator x;
    memset(&x, 0, sizeof x);
    x.action = DEMOS_LEDGER_ACTION_ROTATE;
    memcpy(x.validator_id, id, HASH);
    x.signer_role = 0;
    x.for_epoch = 4;
    x.consensus_suite = DEMOS_LEDGER_SUITE_ML_DSA_65;
    x.consensus_public_key = keys[1][FIXTURE_OTHER].public_key;
    x.consensus_public_key_len = keys[1][FIXTURE_OTHER].public_key_len;
    m->body.extra = extra;
    m->body.extra_len
        = demos_ledger_test_encode_validator(&x, extra, sizeof extra);
  }
  fixture_validator_record(&m->auths[0], m->body.chain_id, operator_key,
                           consensus_key);
  m->policy = fixture_policy(0, DEMOS_LEDGER_TESTNET2_SPEND_SUITES);
  m->len = demos_ledger_test_encode_body(&m->body, m->wire, sizeof m->wire);
  th(DEMOS_LEDGER_TAG_MOVE_ID, m->wire, m->len, move_id);
  m->len += sign_statement_here(
      consensus_key, "p2party/consensus/v2/rotate", m->body.chain_id, id, id,
      move_id, m->body.expiry_ms, &m->wire[m->len], sizeof m->wire - m->len);
  const int rotated = demos_ledger_check_move(&m->policy, m->auths, 1, m->wire,
                                              m->len, FIXTURE_NOW_MS, &r);
  CHECK(rotated == 0 && m->len == 5388,
        "a rotate of signer_role 0, signed by the current consensus key over "
        "current = previous = the validator ID with the context "
        "p2party/consensus/v2/rotate, is accepted (%s), and is %zu bytes, the "
        "design's 5,388",
        code_name(rotated), m->len);

  /* equivocation: each header signed over TH(p2party/consensus/v2/block,
   * body) with that context string. */
  memset(m, 0, sizeof *m);
  fixture_body(&m->body, 0);
  m->body.kind = DEMOS_LEDGER_KIND_EVIDENCE;
  {
    static uint8_t headers[2][8192];
    size_t lens[2];
    for (size_t i = 0; i < 2; i++)
    {
      demos_ledger_test_header h;
      uint8_t message[HASH];
      size_t written = 0;
      memset(&h, 0, sizeof h);
      h.version = 2;
      memcpy(h.chain_id, m->body.chain_id, DEMOS_LEDGER_CHAIN_ID_BYTES);
      h.epoch = 9;
      h.round = 12;
      h.author = 1;
      h.suite = consensus_key->suite;
      h.payload_length = (uint32_t)(100 + i);
      lens[i] = demos_ledger_test_encode_header(&h, headers[i], 8192);
      th("p2party/consensus/v2/block", headers[i], lens[i], message);
      demos_ledger_test_sign(consensus_key, "p2party/consensus/v2/block", 0,
                             message, &headers[i][lens[i]], 8192 - lens[i],
                             &written);
      lens[i] += written;
    }
    m->body.extra = extra;
    m->body.extra_len = demos_ledger_test_encode_evidence(
        1, headers[0], lens[0], headers[1], lens[1], extra, sizeof extra);
    CHECK(lens[0] == 398 + 3309 && lens[1] == lens[0],
          "a block header with no parent is 398 bytes and its ML-DSA-65 "
          "signature 3,309");
  }
  fixture_author_record(&m->auths[0], consensus_key);
  m->policy = fixture_policy(0, DEMOS_LEDGER_TESTNET2_SPEND_SUITES);
  m->len = demos_ledger_test_encode_body(&m->body, m->wire, sizeof m->wire);
  const int proven = demos_ledger_check_move(&m->policy, m->auths, 1, m->wire,
                                             m->len, FIXTURE_NOW_MS, &r);
  CHECK(proven == 0 && r.kind == DEMOS_LEDGER_KIND_EVIDENCE
            && r.body_len == m->len,
        "an equivocation whose headers are signed over TH(p2party/consensus"
        "/v2/block, body) with that context string is accepted, and has no "
        "witness (%s)",
        code_name(proven));
}

/* The endpoint rules of the header, byte by byte. */
static void
check_endpoint_rules(void)
{
  static const struct
  {
    const char *endpoint;
    size_t len;
    int valid;
  } cases[] = {
    { "https://a", 0, 1 },
    { "https://a.example:8443/x?y=z", 0, 1 },
    { "https://[2001:db8::1]:443/", 0, 1 },
    { "https://h/@user", 0, 1 },
    { "https://h?#", 0, 0 },
    { "https://", 0, 0 },
    { "https:/", 0, 0 },
    { "https:/a", 0, 0 },
    { "https://:1", 0, 0 },
    { "https:///", 0, 0 },
    { "https://?", 0, 0 },
    { "https://u@h", 0, 0 },
    { "https://h#", 0, 0 },
    { "https://h ", 0, 0 },
    { "https://h\x7f", 0, 0 },
    { "https://h\x20", 0, 0 },
    { "https://h\x21", 0, 1 },
    { "https://h\x7e", 0, 1 },
    { "https://h\x80", 0, 0 },
    { "Https://h", 0, 0 },
    { "https:\\\\h", 0, 0 },
    { "", 0, 0 },
  };
  size_t right = 0;
  for (size_t i = 0; i < sizeof cases / sizeof cases[0]; i++)
  {
    const size_t len = cases[i].len ? cases[i].len : strlen(cases[i].endpoint);
    right
        += demos_ledger_endpoint_valid((const uint8_t *)cases[i].endpoint, len)
           == cases[i].valid;
  }
  uint8_t longest[DEMOS_LEDGER_MAX_ENDPOINT_BYTES + 1];
  memset(longest, 'a', sizeof longest);
  memcpy(longest, "https://", 8);
  const int at_200 = demos_ledger_endpoint_valid(longest, 200);
  const int at_201 = demos_ledger_endpoint_valid(longest, 201);
  CHECK(right == sizeof cases / sizeof cases[0] && at_200 && !at_201,
        "the endpoint rules hold for %zu of %zu cases, and an endpoint of 200 "
        "bytes is allowed and one of 201 refused",
        right, sizeof cases / sizeof cases[0]);
}

/* Records with a field their kind does not use, and policies with a
 * consensus suite no move may use. */
static void
check_records_and_policies(void)
{
  struct move *m = &moves[0];
  demos_ledger_result r;

  simple(m, DEMOS_LEDGER_SUITE_ML_DSA_65, 8);
  const int signed_ok = sign(m, NULL);
  m->auths[0].consensus_suite = DEMOS_LEDGER_SUITE_ML_DSA_65;
  const int suite_only = check(m, &r);
  m->auths[0].consensus_public_key = keys[1][FIXTURE_CONSENSUS].public_key;
  m->auths[0].consensus_public_key_len
      = keys[1][FIXTURE_CONSENSUS].public_key_len;
  const int keyed = check(m, &r);
  memset(&m->auths[0].consensus_suite, 0, 1);
  m->auths[0].consensus_public_key = NULL;
  m->auths[0].consensus_public_key_len = 0;
  CHECK(signed_ok && suite_only == DEMOS_LEDGER_E_AUTH_MISMATCH
            && keyed == DEMOS_LEDGER_E_AUTH_MISMATCH && check(m, &r) == 0,
        "a unit record with a consensus suite (%s), or a consensus key too "
        "(%s), is refused",
        code_name(suite_only), code_name(keyed));

  demos_ledger_policy policy = m->policy;
  policy.consensus_suites |= DEMOS_LEDGER_SUITE_BIT(5);
  const int five = demos_ledger_check_move(&policy, m->auths, 1, m->wire,
                                           m->len, m->now_ms, &r);
  policy = m->policy;
  policy.consensus_suites |= DEMOS_LEDGER_SUITE_BIT(6);
  const int six = demos_ledger_check_move(&policy, m->auths, 1, m->wire, m->len,
                                          m->now_ms, &r);
  policy = m->policy;
  policy.consensus_suites = DEMOS_LEDGER_MOVE_SUITES;
  const int all = demos_ledger_check_move(&policy, m->auths, 1, m->wire, m->len,
                                          m->now_ms, &r);
  CHECK(five == DEMOS_LEDGER_E_POLICY && six == DEMOS_LEDGER_E_POLICY
            && all == 0,
        "a policy that enables suite 5 (%s) or 6 (%s) for consensus is "
        "invalid; one that enables suites 1 to 4 is valid (%s)",
        code_name(five), code_name(six), code_name(all));
}

/* Hedged re-signing changes the signatures, not the move. */
static void
check_resign(void)
{
  struct move *a = &moves[0], *b = &moves[1];
  demos_ledger_result ra, rb;
  const demos_ledger_test_sign_options hedged = { NULL, NULL, NULL, NULL, 1 };

  for (uint8_t suite = 1; suite <= 2; suite++)
  {
    simple(a, suite, 3);
    simple(b, suite, 3);
    const int signed_ok = sign(a, &hedged) && sign(b, &hedged);
    const int ok = check(a, &ra) == 0 && check(b, &rb) == 0;
    CHECK(signed_ok && ok && a->len == b->len
              && memcmp(a->wire, b->wire, a->len) != 0
              && memcmp(ra.move_id, rb.move_id, HASH) == 0
              && memcmp(ra.outputs[0].id, rb.outputs[0].id, HASH) == 0
              && memcmp(ra.witness_hash, rb.witness_hash, HASH) != 0,
          "suite %u: a move signed twice with hedged signing gives two wires, "
          "one move ID and the same output IDs, and two witness hashes",
          (unsigned)suite);
  }
}

static int
zeroed(const demos_ledger_result *r)
{
  const uint8_t *bytes = (const uint8_t *)r;
  for (size_t i = 0; i < sizeof *r; i++)
    if (bytes[i] != 0) return 0;
  return 1;
}

static void
check_arguments_and_policies(void)
{
  struct move *m = &moves[0];
  demos_ledger_result r;

  simple(m, DEMOS_LEDGER_SUITE_ML_DSA_65, 4);
  const int signed_ok = sign(m, NULL);

  CHECK(signed_ok
            && demos_ledger_check_move(&m->policy, m->auths, 1, m->wire, m->len,
                                       m->now_ms, NULL)
                   == DEMOS_LEDGER_E_ARGUMENT
            && demos_ledger_check_move(NULL, m->auths, 1, m->wire, m->len,
                                       m->now_ms, &r)
                   == DEMOS_LEDGER_E_ARGUMENT
            && demos_ledger_check_move(&m->policy, m->auths, 1, NULL, m->len,
                                       m->now_ms, &r)
                   == DEMOS_LEDGER_E_ARGUMENT
            && demos_ledger_check_move(&m->policy, NULL, 1, m->wire, m->len,
                                       m->now_ms, &r)
                   == DEMOS_LEDGER_E_ARGUMENT,
        "a NULL result, policy, wire, or records for a non-zero count are "
        "refused");

  memset(&r, 0xa5, sizeof r);
  m->auths[0].amount += 1;
  const int unbalanced = check(m, &r);
  m->auths[0].amount -= 1;
  CHECK(unbalanced == DEMOS_LEDGER_E_CONSERVATION && zeroed(&r),
        "a rejected move leaves the whole result zeroed (%s)",
        code_name(unbalanced));

  m->auths[0].public_key = keys[1][0].public_key;
  m->auths[0].public_key_len = keys[1][0].public_key_len;
  const int keyed = check(m, &r);
  m->auths[0].public_key = NULL;
  m->auths[0].public_key_len = 0;
  CHECK(keyed == DEMOS_LEDGER_E_AUTH_MISMATCH,
        "a unit record that carries a public key is refused (%s)",
        code_name(keyed));

  m->auths[0].kind = DEMOS_LEDGER_AUTH_POSITION;
  const int position = check(m, &r);
  m->auths[0].kind = DEMOS_LEDGER_AUTH_UNIT;
  CHECK(position == DEMOS_LEDGER_E_AUTH_MISMATCH,
        "a position record for a TRANSFER input is refused (%s)",
        code_name(position));

  const struct
  {
    const char *what;
    demos_ledger_policy policy;
  } invalid[] = {
    { "suite 5 to spend", m->policy },
    { "suite 5 to receive", m->policy },
    { "suite 6 to spend", m->policy },
    { "kind 10", m->policy },
    { "amount rule 3", m->policy },
    { "max_expiry_ms 0", m->policy },
    { "max_expiry_ms 86,400,001", m->policy },
  };
  demos_ledger_policy policies[7];
  for (size_t i = 0; i < 7; i++)
    policies[i] = invalid[i].policy;
  policies[0].spend_suites |= DEMOS_LEDGER_SUITE_BIT(5);
  policies[1].receive_suites |= DEMOS_LEDGER_SUITE_BIT(5);
  policies[2].spend_suites |= DEMOS_LEDGER_SUITE_BIT(6);
  policies[3].kinds |= DEMOS_LEDGER_KIND_BIT(10);
  policies[4].amount_rule = 3;
  policies[5].max_expiry_ms = 0;
  policies[6].max_expiry_ms = DEMOS_LEDGER_MAX_EXPIRY_MS + 1;
  for (size_t i = 0; i < 7; i++)
  {
    const int res = demos_ledger_check_move(&policies[i], m->auths, 1, m->wire,
                                            m->len, m->now_ms, &r);
    CHECK(res == DEMOS_LEDGER_E_POLICY, "a policy with %s is invalid (%s)",
          invalid[i].what, code_name(res));
  }

  /* The largest wire is decoded; one byte more is refused unread. */
  uint8_t *big = calloc(1, DEMOS_LEDGER_MAX_WIRE_BYTES + 1);
  if (big != NULL) memcpy(big, m->wire, DEMOS_LEDGER_HEADER_BYTES);
  const int largest = big ? demos_ledger_check_move(
                                &m->policy, m->auths, 1, big,
                                DEMOS_LEDGER_MAX_WIRE_BYTES, m->now_ms, &r)
                          : 1;
  const int over = big ? demos_ledger_check_move(
                             &m->policy, m->auths, 1, big,
                             DEMOS_LEDGER_MAX_WIRE_BYTES + 1, m->now_ms, &r)
                       : 1;

  /* The first two pairs of the documented order, which the vectors file
   * cannot hold (a NULL pointer, a wire of 131,073 bytes): the arguments
   * before the policy, and the policy before the size. */
  const int argument_first = demos_ledger_check_move(
      &policies[0], m->auths, 1, NULL, m->len, m->now_ms, &r);
  const int policy_first
      = big ? demos_ledger_check_move(&policies[0], m->auths, 1, big,
                                      DEMOS_LEDGER_MAX_WIRE_BYTES + 1,
                                      m->now_ms, &r)
            : 1;
  free(big);
  CHECK(argument_first == DEMOS_LEDGER_E_ARGUMENT
            && policy_first == DEMOS_LEDGER_E_POLICY,
        "a NULL wire under an invalid policy is refused for the argument "
        "(%s), and a wire of 131,073 bytes under an invalid policy for the "
        "policy (%s)",
        code_name(argument_first), code_name(policy_first));
  CHECK(largest != DEMOS_LEDGER_E_SIZE && over == DEMOS_LEDGER_E_SIZE,
        "a wire of 131,072 bytes is decoded (%s) and one of 131,073 is "
        "refused for its size (%s)",
        code_name(largest), code_name(over));
}

/* Expiry at the edges of uint64_t: the bound cannot wrap. */
static void
check_expiry_arithmetic(void)
{
  struct move *m = &moves[0];
  demos_ledger_result r;
  const struct
  {
    uint64_t now, expiry, max;
    int want;
  } cases[] = {
    { UINT64_MAX - DEMOS_LEDGER_MAX_EXPIRY_MS, UINT64_MAX,
      DEMOS_LEDGER_MAX_EXPIRY_MS, 0 },
    { UINT64_MAX, UINT64_MAX, DEMOS_LEDGER_MAX_EXPIRY_MS, 0 },
    { UINT64_MAX - DEMOS_LEDGER_MAX_EXPIRY_MS - 1, UINT64_MAX,
      DEMOS_LEDGER_MAX_EXPIRY_MS, DEMOS_LEDGER_E_EXPIRY_TOO_FAR },
    { 0, DEMOS_LEDGER_MAX_EXPIRY_MS, DEMOS_LEDGER_MAX_EXPIRY_MS, 0 },
    { 0, DEMOS_LEDGER_MAX_EXPIRY_MS + 1, DEMOS_LEDGER_MAX_EXPIRY_MS,
      DEMOS_LEDGER_E_EXPIRY_TOO_FAR },
    { 1, 1, 1, 0 },
    { 1, 2, 1, 0 },
    { 1, 3, 1, DEMOS_LEDGER_E_EXPIRY_TOO_FAR },
    { 2, 1, 1, DEMOS_LEDGER_E_EXPIRED },
    { 0, 0, 1, DEMOS_LEDGER_E_EXPIRY_ZERO },
  };

  for (size_t i = 0; i < sizeof cases / sizeof cases[0]; i++)
  {
    simple(m, DEMOS_LEDGER_SUITE_ML_DSA_65, 5);
    m->body.expiry_ms = cases[i].expiry;
    m->now_ms = cases[i].now;
    m->policy.max_expiry_ms = cases[i].max;
    const int res = sign(m, NULL) ? check(m, &r) : 1;
    CHECK(res == cases[i].want,
          "expiry %llu at %llu with a bound of %llu ms: %s (expected %s)",
          (unsigned long long)cases[i].expiry, (unsigned long long)cases[i].now,
          (unsigned long long)cases[i].max, code_name(res),
          code_name(cases[i].want));
  }
}

/* The same call gives the same answer, changes none of its inputs and
 * leaves the OpenSSL error queue as it was. */
static void
check_purity(void)
{
  struct move *m = &moves[0], *copy = &moves[2];
  demos_ledger_result r1, r2;

  simple(m, DEMOS_LEDGER_SUITE_SLH_DSA_SHA2_192S, 6);
  const int signed_ok = sign(m, NULL);
  *copy = *m;
  const int first = check(m, &r1), second = check(m, &r2);
  CHECK(signed_ok && first == 0 && second == 0
            && memcmp(&r1, &r2, sizeof r1) == 0
            && memcmp(copy, m, sizeof *m) == 0,
        "checking a move twice gives the same result and changes neither the "
        "wire, the records nor the policy");

  ERR_clear_error();
  ERR_raise(ERR_LIB_USER, 42);
  const unsigned long marker = ERR_peek_last_error();
  m->wire[m->len - 1] ^= 1;
  const int bad = check(m, &r1);
  m->wire[m->len - 1] ^= 1;
  const int good = check(m, &r2);
  const unsigned long left = ERR_get_error();
  const unsigned long more = ERR_get_error();
  CHECK(bad == DEMOS_LEDGER_E_SIGNATURE && good == 0 && left == marker
            && more == 0,
        "a rejected and an accepted signature leave the thread's OpenSSL "
        "error queue as it was (%s, %s)",
        code_name(bad), code_name(good));
}

/* What the decoder reads of every accepted vector, encoded again from its
 * fields by the helper the fuzz oracle uses, is the wire's body. */
static void
check_vector_round_trips(void)
{
  static uint8_t encoded[DEMOS_LEDGER_MAX_WIRE_BYTES];
  static uint8_t extra[FIXTURE_EXTRA_CAPACITY];
  size_t len = 0, accepted = 0, same = 0;
  char *text = test_read_file(DEMOS_LEDGER_VECTORS_FILE, &len);
  struct json *root = text ? json_parse(text, len) : NULL;
  const struct json *list = json_get(root, "vectors");
  unsigned kinds = 0;

  for (size_t i = 0; i < json_count(list); i++)
  {
    const struct json *v = json_item(list, i);
    if (json_int(json_get(v, "code")) != 0) continue;
    size_t wire_len = 0;
    uint8_t *wire = json_hex_alloc(json_get(v, "wire"), &wire_len);
    demos_ledger_decoded d;
    demos_ledger_test_body body;
    accepted++;
    if (wire != NULL && demos_ledger_decode(wire, wire_len, &d) == 0
        && fixture_body_from_decoded(&d, &body, extra))
    {
      const size_t n
          = demos_ledger_test_encode_body(&body, encoded, sizeof encoded);
      if (n == d.body_len && memcmp(encoded, wire, n) == 0) same++;
      kinds |= 1u << d.kind;
    }
    free(wire);
  }
  json_free(root);
  free(text);
  CHECK(accepted > 0 && same == accepted && kinds == 0x1e,
        "each of the %zu accepted vectors (kinds 1 to 4), decoded and encoded "
        "again from its fields, is its wire's body (%zu)",
        accepted, same);
}

/* What the decoder reads, encoded again, is the body. */
static void
check_round_trip(void)
{
  struct move *m = &moves[0], *again = &moves[1];
  demos_ledger_decoded d;

  simple(m, DEMOS_LEDGER_SUITE_ML_DSA_87, 7);
  const int signed_ok = sign(m, NULL);
  const int decoded = demos_ledger_decode(m->wire, m->len, &d) == 0;
  static uint8_t extra[FIXTURE_EXTRA_CAPACITY];
  memset(again, 0, sizeof *again);
  fixture_body_from_decoded(&d, &again->body, extra);
  const size_t len = demos_ledger_test_encode_body(&again->body, again->wire,
                                                   sizeof again->wire);
  CHECK(signed_ok && decoded && len == d.body_len
            && memcmp(again->wire, m->wire, len) == 0
            && d.witness_len == m->len - d.body_len,
        "the decoded body, encoded again, is the wire's body");
}

static void
check_codes(void)
{
  int distinct = 1;

  for (size_t i = 1; i < DEMOS_LEDGER_CODE_COUNT; i++)
  {
    distinct = distinct && demos_ledger_codes[i].code < 0;
    for (size_t j = 0; j < i; j++)
      distinct = distinct
                 && demos_ledger_codes[i].code != demos_ledger_codes[j].code;
  }
  CHECK(distinct && DEMOS_LEDGER_CODE_COUNT == 53,
        "the %zu results are distinct, and every error is negative",
        (size_t)DEMOS_LEDGER_CODE_COUNT);
}

int
main(void)
{
  for (uint8_t s = 1; s <= DEMOS_LEDGER_SUITES; s++)
    for (uint32_t k = 0; k < FIXTURE_KEYS_PER_SUITE; k++)
      if (!fixture_key(s, k, &keys[s][k], NULL))
      {
        printf("FAIL: cannot make the key of suite %u\n", (unsigned)s);
        return 1;
      }

  check_codes();
  check_rules_digest();
  check_owner();
  check_identifiers();
  check_statement_layout();
  check_resign();
  check_arguments_and_policies();
  check_expiry_arithmetic();
  check_purity();
  check_round_trip();
  check_vector_round_trips();
  check_kind_layouts();
  check_endpoint_rules();
  check_records_and_policies();

  for (uint8_t s = 1; s <= DEMOS_LEDGER_SUITES; s++)
    for (uint32_t k = 0; k < FIXTURE_KEYS_PER_SUITE; k++)
      demos_ledger_test_key_free(&keys[s][k]);
  return check_summary("ledger move");
}
