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
#include "fixtures.h"

#define HASH DEMOS_LEDGER_HASH_BYTES
#define CAPACITY (DEMOS_LEDGER_MAX_WIRE_BYTES + 4096)
#define COIN UINT64_C(100000000)

/* The rules digest of this tree, printed by demos-ledger --rules. A change
 * to any constant, table or vector changes it; update it, and the README,
 * deliberately. */
#define RULES_DIGEST_KAT                                                       \
  "8a055a2080afaad1f8a16d3a2c9fde6df43d97dd0af96335e43587761c21da6e"           \
  "b115d5aa4d31363f92ccb2c1653e83e41d9c825ad2c79541dea966c7429f6dc1"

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

static char *
read_file(const char *path, size_t *len)
{
  FILE *f = fopen(path, "rb");
  char *bytes = NULL;
  size_t capacity = 0;

  *len = 0;
  if (f == NULL) return NULL;
  for (;;)
  {
    if (*len == capacity)
    {
      capacity = capacity ? 2 * capacity : 1 << 20;
      char *grown = realloc(bytes, capacity);
      if (grown == NULL) break;
      bytes = grown;
    }
    const size_t n = fread(&bytes[*len], 1, capacity - *len, f);
    *len += n;
    if (n == 0) break;
  }
  fclose(f);
  return bytes;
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
  char *file = read_file(DEMOS_LEDGER_VECTORS_FILE, &len);

  e.len = 0;
  demos_ledger_test_sha512((const uint8_t *)file, len, vectors);
  free(file);
  put_text(&e, DEMOS_LEDGER_RULES_VERSION);
  put_n(&e, 1, DEMOS_LEDGER_MAGIC_0);
  put_n(&e, 1, DEMOS_LEDGER_MAGIC_1);
  put_n(&e, 1, DEMOS_LEDGER_FORMAT_VERSION);
  put_n(&e, 1, 5);
  put_text(&e, DEMOS_LEDGER_TAG_MOVE_ID);
  put_text(&e, DEMOS_LEDGER_TAG_WITNESS);
  put_text(&e, DEMOS_LEDGER_TAG_OUTPUT_ID);
  put_text(&e, DEMOS_LEDGER_TAG_OWNER);
  put_text(&e, DEMOS_LEDGER_STATEMENT_TAG);
  put_n(&e, 1, DEMOS_LEDGER_STATEMENT_VERSION);
  put_n(&e, 8, DEMOS_LEDGER_STATEMENT_IDENTITIES);
  put_n(&e, 1, 1);
  put_text(&e, DEMOS_LEDGER_CONTEXT_MOVE);
  put_n(&e, 1, DEMOS_LEDGER_SUITES);
  for (size_t s = 0; s < DEMOS_LEDGER_SUITES; s++)
  {
    put_n(&e, 1, s + 1);
    put_text(&e, suites[s].algorithm);
    put_n(&e, 2, suites[s].public_key);
    put_n(&e, 2, suites[s].signature);
    put_n(&e, 1, (uint64_t)suites[s].in_moves);
  }
  put_n(&e, 1, DEMOS_LEDGER_KINDS);
  for (unsigned k = 1; k <= DEMOS_LEDGER_KINDS; k++)
  {
    const int transfer = k == DEMOS_LEDGER_KIND_TRANSFER;
    put_n(&e, 1, k);
    put_n(&e, 1, (uint64_t)transfer);
    put_n(&e, 1, (uint64_t)transfer);
    put_n(&e, 1, transfer ? DEMOS_LEDGER_MAX_INPUTS : 0);
    put_n(&e, 1, (uint64_t)transfer);
    put_n(&e, 1, transfer ? DEMOS_LEDGER_MAX_OUTPUTS : 0);
    put_n(&e, 2, 0);
  }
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
  CHECK(strcmp(hex, RULES_DIGEST_KAT) == 0,
        "the rules digest is the recorded one (%s)", RULES_DIGEST_KAT);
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
  th("demos/proof/v2", s, at, statement);
  demos_ledger_statement(m->body.chain_id, DEMOS_LEDGER_SUITE_ML_DSA_65,
                         m->commitments[0], m->body.inputs[0].unit_id, move_id,
                         m->body.expiry_ms, internal);

  const int signed_ok = demos_ledger_test_sign(
      m->signers[0], "p2party/ledger/v2/move", 0, statement, &m->wire[m->len],
      sizeof m->wire - m->len, &written);
  m->len += written;
  CHECK(at == sizeof s && memcmp(statement, internal, HASH) == 0 && signed_ok
            && check(m, &r) == 0,
        "the authorization statement is TH(demos/proof/v2, u8 2 || chain ID "
        "|| u8 suite || commitment || unit ID || u64 1 || move ID || u64 "
        "expiry) and a move signed over it with context "
        "p2party/ledger/v2/move is accepted");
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

/* What the decoder reads, encoded again, is the body. */
static void
check_round_trip(void)
{
  struct move *m = &moves[0], *again = &moves[1];
  demos_ledger_decoded d;

  simple(m, DEMOS_LEDGER_SUITE_ML_DSA_87, 7);
  const int signed_ok = sign(m, NULL);
  const int decoded = demos_ledger_decode(m->wire, m->len, &d) == 0;
  memset(again, 0, sizeof *again);
  demos_ledger_test_body *b = &again->body;
  b->kind = d.kind;
  memcpy(b->chain_id, d.chain_id, sizeof b->chain_id);
  b->expiry_ms = d.expiry_ms;
  b->fee = d.fee;
  b->n_inputs = d.n_inputs;
  b->n_outputs = d.n_outputs;
  for (size_t i = 0; i < d.n_inputs; i++)
  {
    memcpy(b->inputs[i].unit_id, d.inputs[i].unit_id, HASH);
    b->inputs[i].suite = d.inputs[i].suite;
    memcpy(b->inputs[i].nonce_hash, d.inputs[i].nonce_hash, HASH);
    b->inputs[i].public_key = d.inputs[i].public_key;
    b->inputs[i].public_key_len = d.inputs[i].public_key_len;
  }
  for (size_t o = 0; o < d.n_outputs; o++)
  {
    b->outputs[o].type = d.outputs[o].type;
    b->outputs[o].suite = d.outputs[o].suite;
    memcpy(b->outputs[o].commitment, d.outputs[o].commitment, HASH);
    if (d.outputs[o].target != NULL)
      memcpy(b->outputs[o].target, d.outputs[o].target, HASH);
    b->outputs[o].amount = d.outputs[o].amount;
  }
  const size_t len
      = demos_ledger_test_encode_body(b, again->wire, sizeof again->wire);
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
  CHECK(distinct && DEMOS_LEDGER_CODE_COUNT == 37,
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

  for (uint8_t s = 1; s <= DEMOS_LEDGER_SUITES; s++)
    for (uint32_t k = 0; k < FIXTURE_KEYS_PER_SUITE; k++)
      demos_ledger_test_key_free(&keys[s][k]);
  return check_summary("ledger move");
}
