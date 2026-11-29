/* Writes ledger/vectors/v2.json: known-answer vectors for move format v2,
 * made with the test signer and checked with the verifier. A vector whose
 * result is not the one it is written for (an accepted move rejected, or a
 * move rejected for another reason than its name) stops the generator.
 *
 *   ledger_vectors_generate            writes the vectors to stdout
 *   ledger_vectors_generate --check F  fails unless F is exactly that output
 */

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../move_internal.h"
#include "../signer.h"
#include "../test/codes.h"
#include "../test/files.h"
#include "../test/fixtures.h"

#define HASH DEMOS_LEDGER_HASH_BYTES
#define MAX_VECTORS 512
#define CAPACITY (2 * DEMOS_LEDGER_MAX_WIRE_BYTES)
#define TESTNET2 DEMOS_LEDGER_TESTNET2_SPEND_SUITES
#define ALL_SUITES DEMOS_LEDGER_MOVE_SUITES
#define COIN UINT64_C(100000000)

static const char *const suite_names[DEMOS_LEDGER_SUITES + 1]
    = { "",          "ml-dsa-65",          "slh-dsa-sha2-192s",
        "ml-dsa-87", "slh-dsa-shake-256s", "ml-dsa-44" };

static demos_ledger_test_key keys[DEMOS_LEDGER_SUITES + 1]
                                 [FIXTURE_KEYS_PER_SUITE];
static uint8_t seeds[DEMOS_LEDGER_SUITES + 1][FIXTURE_KEYS_PER_SUITE][96];

/* The records of a vector: one per input, and one of the move's kind. */
#define MAX_AUTHS (DEMOS_LEDGER_TEST_MAX_INPUTS + 1)

struct vector
{
  char name[64];
  const char *description;
  demos_ledger_policy policy;
  uint64_t now_ms;
  size_t n_auths;
  demos_ledger_auth auths[MAX_AUTHS];
  char auth_keys[MAX_AUTHS][48];
  uint32_t auth_units[MAX_AUTHS];
  uint8_t *wire;
  size_t wire_len;
  int expect;
  demos_ledger_result result;
};

static struct vector vectors[MAX_VECTORS];
static size_t n_vectors = 0;

#if defined __GNUC__ || defined __clang__
#define PRINTF_LIKE __attribute__((format(printf, 1, 2)))
#else
#define PRINTF_LIKE
#endif

static void fail(const char *format, ...) PRINTF_LIKE;
static void emit(const char *format, ...) PRINTF_LIKE;

static void
fail(const char *format, ...)
{
  va_list args;

  va_start(args, format);
  fprintf(stderr, "ledger_vectors_generate: ");
  vfprintf(stderr, format, args);
  fprintf(stderr, "\n");
  va_end(args);
  exit(1);
}

/* A move under construction. The record of its kind, if it takes one,
 * follows the inputs' records; its own authorizer signs after the inputs. */
struct build
{
  demos_ledger_test_body body;
  const demos_ledger_test_key *signers[DEMOS_LEDGER_TEST_MAX_INPUTS];
  uint8_t commitments[DEMOS_LEDGER_TEST_MAX_INPUTS][HASH];
  demos_ledger_auth auths[DEMOS_LEDGER_TEST_MAX_INPUTS];
  char auth_keys[DEMOS_LEDGER_TEST_MAX_INPUTS][48];
  uint32_t auth_units[DEMOS_LEDGER_TEST_MAX_INPUTS];
  int has_kind_record;
  demos_ledger_auth kind_record;
  char kind_record_key[48];
  uint32_t kind_record_unit;
  int has_authorizer;
  demos_ledger_test_authorizer authorizer;
  /* The kind's extra data, encoded when the move is signed from these
   * fields (extra_from), then lengthened or shortened by extra_adjust
   * bytes. */
  enum
  {
    EXTRA_AS_SET,
    EXTRA_RECLAIM,
    EXTRA_VALIDATOR,
    EXTRA_EVIDENCE
  } extra_from;
  int extra_adjust;
  demos_ledger_test_reclaim reclaim;
  demos_ledger_test_validator validator;
  uint8_t endpoint[256];
  struct
  {
    uint8_t kind;
    demos_ledger_test_header headers[2];
    uint8_t parents[2][8 * DEMOS_LEDGER_BLOCK_PARENT_BYTES];
    const demos_ledger_test_key *signers[2];
    const char *contexts[2];
    int unsigned_header[2];
    int64_t length_adjust[2];
  } evidence;
  uint8_t extra[DEMOS_LEDGER_MAX_EXTRA_BYTES + 256];
  const demos_ledger_test_key *operator_key, *consensus_key;
  demos_ledger_test_sign_options options;
  demos_ledger_policy policy;
  uint64_t now_ms;
};

static void encode_extra(struct build *b);

static void
start(struct build *b, const uint64_t fee)
{
  memset(b, 0, sizeof *b);
  fixture_body(&b->body, fee);
  b->policy = fixture_policy(0, TESTNET2);
  b->now_ms = FIXTURE_NOW_MS;
}

static void
input(struct build *b, const uint8_t suite, const uint32_t key,
      const uint32_t unit, const uint64_t amount)
{
  const size_t i = b->body.n_inputs++;

  fixture_input(&b->body, i, &keys[suite][key], unit, amount, b->commitments[i],
                &b->auths[i]);
  b->signers[i] = &keys[suite][key];
  snprintf(b->auth_keys[i], sizeof b->auth_keys[i], "%s/%u", suite_names[suite],
           (unsigned)key);
  b->auth_units[i] = unit;
}

static void
unit_out(struct build *b, const uint8_t suite, const uint32_t receiver,
         const uint64_t amount)
{
  fixture_unit_output(&b->body, b->body.n_outputs++, suite, receiver, amount);
}

static void
position_out(struct build *b, const uint8_t return_suite,
             const uint32_t validator, const uint32_t receiver,
             const uint64_t amount)
{
  fixture_position_output(&b->body, b->body.n_outputs++, return_suite,
                          validator, receiver, amount);
}

static struct vector *
next_vector(const char *name, const char *description, const int expect)
{
  if (n_vectors == MAX_VECTORS) fail("too many vectors");
  struct vector *v = &vectors[n_vectors++];

  if (strlen(name) >= sizeof v->name) fail("%s: the name is too long", name);
  memset(v, 0, sizeof *v);
  snprintf(v->name, sizeof v->name, "%s", name);
  v->description = description;
  v->expect = expect;
  return v;
}

/* Signs the move into v: its wire, policy, time and records. */
static void
sign_into(struct build *b, struct vector *v)
{
  uint8_t *wire = malloc(CAPACITY);

  if (wire == NULL) fail("out of memory");
  encode_extra(b);
  const size_t len = demos_ledger_test_sign_move_as(
      &b->body, b->signers, (const uint8_t (*)[HASH])b->commitments,
      &b->options, b->has_authorizer ? &b->authorizer : NULL, wire, CAPACITY);
  if (len == 0) fail("%s: the signer failed", v->name);

  v->wire = wire;
  v->wire_len = len;
  v->policy = b->policy;
  v->now_ms = b->now_ms;
  v->n_auths = b->body.n_inputs;
  memcpy(v->auths, b->auths, sizeof b->auths);
  memcpy(v->auth_keys, b->auth_keys, sizeof b->auth_keys);
  memcpy(v->auth_units, b->auth_units, sizeof b->auth_units);
  if (b->has_kind_record)
  {
    v->auths[v->n_auths] = b->kind_record;
    snprintf(v->auth_keys[v->n_auths], sizeof v->auth_keys[v->n_auths], "%s",
             b->kind_record_key);
    v->auth_units[v->n_auths] = b->kind_record_unit;
    v->n_auths++;
  }
}

/* Signs the move and records it as a vector. */
static struct vector *
sign_as(struct build *b, const char *name, const char *description,
        const int expect)
{
  struct vector *v = next_vector(name, description, expect);

  sign_into(b, v);
  return v;
}

/* A copy of another vector, to change one thing in it. */
static struct vector *
copy_of(const struct vector *from, const char *name, const char *description,
        const int expect)
{
  struct vector *v = next_vector(name, description, expect);
  const struct vector source = *from;

  *v = source;
  snprintf(v->name, sizeof v->name, "%s", name);
  v->description = description;
  v->expect = expect;
  v->wire = malloc(CAPACITY);
  if (v->wire == NULL) fail("out of memory");
  memcpy(v->wire, source.wire, source.wire_len);
  return v;
}

/* A transfer of one input of key (suite, 0) to a receiver and change. */
static void
simple(struct build *b, const uint8_t suite, const uint32_t unit)
{
  start(b, 11188000);
  input(b, suite, 0, unit, 10 * COIN);
  unit_out(b, DEMOS_LEDGER_SUITE_ML_DSA_65, 1, 3 * COIN);
  unit_out(b, suite, 2, 10 * COIN - 3 * COIN - 11188000);
}

/* The vector as it stands must give code: the later fault of a pair,
 * checked alone before the earlier one is added. */
static void
alone(const struct vector *v, const int code)
{
  demos_ledger_result r;
  const int got = demos_ledger_check_move(
      &v->policy, v->n_auths ? v->auths : NULL, v->n_auths, v->wire,
      v->wire_len, v->now_ms, &r);

  if (got != code)
    fail("%s: its later fault alone gives %s, not %s", v->name, code_name(got),
         code_name(code));
}

/* The offset of a field of a vector whose wire decodes. */
static size_t
field_at(const struct vector *v, const char *what, const size_t o)
{
  demos_ledger_decoded d;

  if (demos_ledger_decode(v->wire, v->wire_len, &d) != 0 || o >= d.n_outputs)
    fail("%s does not decode", v->name);
  if (strcmp(what, "amount") == 0)
    return (size_t)(d.outputs[o].commitment - v->wire) + HASH;
  if (strcmp(what, "commitment") == 0)
    return (size_t)(d.outputs[o].commitment - v->wire);
  if (strcmp(what, "suite") == 0)
    return (size_t)(d.outputs[o].commitment - v->wire) - 1;
  if (strcmp(what, "unit 1") == 0)
    return (size_t)(d.inputs[1].unit_id - v->wire);
  if (strcmp(what, "signature 0") == 0)
    return (size_t)(d.inputs[0].signature - v->wire);
  fail("no field %s", what);
  return 0;
}

static void
set_u64(uint8_t *at, const uint64_t value)
{
  for (int i = 0; i < 8; i++)
    at[i] = (uint8_t)(value >> (56 - 8 * i));
}

static void
set_extra_len(struct vector *v, const unsigned int len)
{
  v->wire[54] = (uint8_t)(len >> 8);
  v->wire[55] = (uint8_t)len;
}

/* Moves with two faults at checks that are next to each other in the order
 * of include/demos_ledger.h. Each is first built with only its later fault,
 * which must give that fault's code (alone), and then given its earlier
 * fault; the vector expects the earlier code. */
static void
make_pairs(struct vector *ml_dsa, struct vector *ml_dsa_87,
           struct vector *zero_inputs, struct vector *zero_outputs,
           struct vector *non_canonical, struct vector *unknown_suite,
           struct vector *output_type, struct vector *zero_expiry,
           struct vector *too_far, struct vector *rule_one)
{
  const uint32_t issue = DEMOS_LEDGER_KIND_BIT(DEMOS_LEDGER_KIND_ISSUE);
  struct build b;
  struct vector *v;

  v = copy_of(ml_dsa, "reject-pair-policy-truncated",
              "two faults: a policy that enables suite 5, and a wire of 10 "
              "bytes; the policy is checked first",
              DEMOS_LEDGER_E_POLICY);
  v->wire_len = 10;
  alone(v, DEMOS_LEDGER_E_TRUNCATED);
  v->policy.spend_suites |= DEMOS_LEDGER_SUITE_BIT(5);

  v = copy_of(
      ml_dsa, "reject-pair-truncated-magic",
      "two faults: a wire of 10 bytes, and the magic 0x51; the header's "
      "length is checked first",
      DEMOS_LEDGER_E_TRUNCATED);
  v->wire[0] = 0x51;
  alone(v, DEMOS_LEDGER_E_MAGIC);
  v->wire_len = 10;

  v = copy_of(ml_dsa, "reject-pair-magic-version",
              "two faults: the magic 0x51, and version 3; the magic is "
              "checked first",
              DEMOS_LEDGER_E_MAGIC);
  v->wire[2] = 3;
  alone(v, DEMOS_LEDGER_E_VERSION);
  v->wire[0] = 0x51;

  v = copy_of(ml_dsa, "reject-pair-version-kind-unknown",
              "two faults: version 3, and kind 10; the version is checked "
              "first",
              DEMOS_LEDGER_E_VERSION);
  v->wire[3] = 10;
  alone(v, DEMOS_LEDGER_E_KIND_UNKNOWN);
  v->wire[2] = 3;

  v = copy_of(ml_dsa, "reject-pair-kind-unknown-too-many-inputs",
              "two faults: kind 10, and n_in 9 in the header; the kind is "
              "checked first",
              DEMOS_LEDGER_E_KIND_UNKNOWN);
  v->wire[52] = 9;
  alone(v, DEMOS_LEDGER_E_TOO_MANY_INPUTS);
  v->wire[3] = 10;

  v = copy_of(ml_dsa, "reject-pair-too-many-inputs-too-many-outputs",
              "two faults: n_in 9 and n_out 17 in the header; the input count "
              "is checked first",
              DEMOS_LEDGER_E_TOO_MANY_INPUTS);
  v->wire[53] = 17;
  alone(v, DEMOS_LEDGER_E_TOO_MANY_OUTPUTS);
  v->wire[52] = 9;

  v = copy_of(ml_dsa, "reject-pair-too-many-outputs-extra-too-long",
              "two faults: n_out 17, and extra_len 16,385; the output count "
              "is checked first",
              DEMOS_LEDGER_E_TOO_MANY_OUTPUTS);
  set_extra_len(v, DEMOS_LEDGER_MAX_EXTRA_BYTES + 1);
  alone(v, DEMOS_LEDGER_E_EXTRA_TOO_LONG);
  v->wire[53] = 17;

  v = copy_of(ml_dsa, "reject-pair-extra-too-long-kind-disabled",
              "two faults: extra_len 16,385, and kind ISSUE, which the "
              "policy does not enable; the counts and extra_len are checked "
              "before the policy's kinds",
              DEMOS_LEDGER_E_EXTRA_TOO_LONG);
  v->wire[3] = DEMOS_LEDGER_KIND_ISSUE;
  alone(v, DEMOS_LEDGER_E_KIND_DISABLED);
  set_extra_len(v, DEMOS_LEDGER_MAX_EXTRA_BYTES + 1);

  v = copy_of(ml_dsa, "reject-pair-kind-disabled-kind-unsupported",
              "two faults: kind ISSUE is not enabled, and this verifier "
              "does not check it; the policy's kinds are checked first",
              DEMOS_LEDGER_E_KIND_DISABLED);
  v->wire[3] = DEMOS_LEDGER_KIND_ISSUE;
  v->policy.kinds |= issue;
  alone(v, DEMOS_LEDGER_E_KIND_UNSUPPORTED);
  v->policy.kinds &= ~issue;

  v = copy_of(ml_dsa, "reject-pair-kind-unsupported-chain",
              "two faults: kind ISSUE, enabled but not checked here, and a "
              "policy for another chain; the kind is checked first",
              DEMOS_LEDGER_E_KIND_UNSUPPORTED);
  v->policy = fixture_policy(1, TESTNET2);
  alone(v, DEMOS_LEDGER_E_CHAIN);
  v->wire[3] = DEMOS_LEDGER_KIND_ISSUE;
  v->policy.kinds |= issue;

  v = copy_of(ml_dsa, "reject-pair-kind-disabled-chain",
              "two faults: kind ISSUE, which the policy does not enable, and "
              "a policy for another chain; the kind is checked first",
              DEMOS_LEDGER_E_KIND_DISABLED);
  v->policy = fixture_policy(1, TESTNET2);
  alone(v, DEMOS_LEDGER_E_CHAIN);
  v->wire[3] = DEMOS_LEDGER_KIND_ISSUE;

  v = copy_of(ml_dsa, "reject-pair-too-many-inputs-chain",
              "two faults: n_in 9 in the header, and a policy for another "
              "chain; the counts are checked before the chain",
              DEMOS_LEDGER_E_TOO_MANY_INPUTS);
  v->policy = fixture_policy(1, TESTNET2);
  alone(v, DEMOS_LEDGER_E_CHAIN);
  v->wire[52] = 9;

  v = copy_of(zero_inputs, "reject-pair-chain-no-inputs",
              "two faults: a policy for another chain, and no input; the chain "
              "is checked first",
              DEMOS_LEDGER_E_CHAIN);
  alone(v, DEMOS_LEDGER_E_NO_INPUTS);
  v->policy = fixture_policy(1, TESTNET2);

  v = copy_of(zero_outputs, "reject-pair-no-inputs-no-outputs",
              "two faults: n_in 0 and n_out 0; the inputs are counted first",
              DEMOS_LEDGER_E_NO_INPUTS);
  alone(v, DEMOS_LEDGER_E_NO_OUTPUTS);
  v->wire[52] = 0;

  v = copy_of(non_canonical, "reject-pair-no-outputs-extra",
              "two faults: n_out 0, and extra_len 1 in a TRANSFER; the outputs "
              "are counted first",
              DEMOS_LEDGER_E_NO_OUTPUTS);
  alone(v, DEMOS_LEDGER_E_EXTRA);
  v->wire[53] = 0;

  v = copy_of(
      unknown_suite, "reject-pair-extra-suite-unknown",
      "two faults: extra_len 1 in a TRANSFER, and an output to suite 6; "
      "the kind's extra rule is checked before the lists are decoded",
      DEMOS_LEDGER_E_EXTRA);
  alone(v, DEMOS_LEDGER_E_SUITE_UNKNOWN);
  set_extra_len(v, 1);

  v = copy_of(output_type, "reject-pair-suite-not-ledger-output-type",
              "two faults: the input's suite is 5, and the first output has "
              "type 3; the lists are decoded in wire order, the input first",
              DEMOS_LEDGER_E_SUITE_NOT_LEDGER);
  alone(v, DEMOS_LEDGER_E_OUTPUT_TYPE);
  v->wire[DEMOS_LEDGER_HEADER_BYTES + HASH] = DEMOS_LEDGER_SUITE_ML_DSA_44;

  v = copy_of(ml_dsa, "reject-pair-in-lists-suite-unknown-truncated",
              "two faults in the lists: output 0 to suite 6, and the wire "
              "ending inside output 1; the lists are decoded in wire order, "
              "so the earlier field's fault is reported",
              DEMOS_LEDGER_E_SUITE_UNKNOWN);
  {
    const size_t cut = field_at(ml_dsa, "commitment", 1) + 10;
    const size_t suite_0 = field_at(ml_dsa, "suite", 0);
    v->wire_len = cut;
    alone(v, DEMOS_LEDGER_E_TRUNCATED);
    v->wire[suite_0] = 6;
  }

  v = copy_of(unknown_suite, "reject-pair-suite-unknown-trailing",
              "two faults: an output to suite 6, and a byte after the last "
              "signature; the lists are decoded before trailing bytes count",
              DEMOS_LEDGER_E_SUITE_UNKNOWN);
  const size_t suite_at = field_at(ml_dsa, "suite", 0);
  v->wire[v->wire_len++] = 0;
  v->wire[suite_at] = DEMOS_LEDGER_SUITE_ML_DSA_65;
  alone(v, DEMOS_LEDGER_E_TRAILING);
  v->wire[suite_at] = 6;

  v = copy_of(ml_dsa_87, "reject-pair-trailing-spend-suite",
              "two faults: a byte after the last signature, and an input of "
              "suite 3 under the Testnet 2 policy; the wire is decoded before "
              "the policy's suites",
              DEMOS_LEDGER_E_TRAILING);
  v->policy = fixture_policy(0, TESTNET2);
  alone(v, DEMOS_LEDGER_E_SPEND_SUITE_DISABLED);
  v->wire[v->wire_len++] = 0;

  v = copy_of(ml_dsa_87, "reject-pair-spend-suite-receive-suite",
              "two faults: an input of suite 3, and a unit output of suite 3, "
              "both disabled; every input's suite is checked before any "
              "output's",
              DEMOS_LEDGER_E_SPEND_SUITE_DISABLED);
  v->policy = fixture_policy(0, TESTNET2);
  v->policy.spend_suites = ALL_SUITES;
  alone(v, DEMOS_LEDGER_E_RECEIVE_SUITE_DISABLED);
  v->policy.spend_suites = TESTNET2;

  start(&b, 0);
  input(&b, DEMOS_LEDGER_SUITE_ML_DSA_65, 0, 82, 2 * COIN);
  position_out(&b, DEMOS_LEDGER_SUITE_ML_DSA_65, 1, 69, COIN);
  unit_out(&b, DEMOS_LEDGER_SUITE_ML_DSA_87, 70, COIN);
  v = sign_as(&b,
              "reject-pair-in-outputs-position-spend-suite-unit-receive-suite",
              "two faults in the outputs: output 0 is a position whose return "
              "suite 3 Testnet 2 disables for spending, output 1 a unit of "
              "suite 3, disabled for receiving; the outputs are checked in "
              "order",
              DEMOS_LEDGER_E_SPEND_SUITE_DISABLED);
  alone(v, DEMOS_LEDGER_E_RECEIVE_SUITE_DISABLED);
  v->wire[field_at(v, "suite", 0)] = DEMOS_LEDGER_SUITE_ML_DSA_87;

  start(&b, 0);
  input(&b, DEMOS_LEDGER_SUITE_ML_DSA_65, 0, 83, 2 * COIN);
  unit_out(&b, DEMOS_LEDGER_SUITE_ML_DSA_65, 71, COIN);
  position_out(&b, DEMOS_LEDGER_SUITE_ML_DSA_87, 1, 72, COIN);
  v = sign_as(&b,
              "reject-pair-in-outputs-unit-receive-suite-position-spend-suite",
              "two faults in the outputs: output 0 is a unit of suite 3, which "
              "Testnet 2 disables for receiving, output 1 a position whose "
              "return suite 3 it disables for spending; the outputs are "
              "checked in order",
              DEMOS_LEDGER_E_RECEIVE_SUITE_DISABLED);
  alone(v, DEMOS_LEDGER_E_SPEND_SUITE_DISABLED);
  v->wire[field_at(v, "suite", 0)] = DEMOS_LEDGER_SUITE_ML_DSA_87;

  start(&b, 0);
  input(&b, DEMOS_LEDGER_SUITE_ML_DSA_65, 0, 73, COIN);
  unit_out(&b, DEMOS_LEDGER_SUITE_ML_DSA_65, 60, 0);
  unit_out(&b, DEMOS_LEDGER_SUITE_SLH_DSA_SHAKE_256S, 61, COIN);
  v = sign_as(&b, "reject-pair-receive-suite-amount",
              "two faults: output 1 to suite 4, which Testnet 2 disables, and "
              "output 0 of 0 base units; every output's suite is checked "
              "before any amount",
              DEMOS_LEDGER_E_RECEIVE_SUITE_DISABLED);
  v->policy.receive_suites = ALL_SUITES;
  alone(v, DEMOS_LEDGER_E_AMOUNT);
  v->policy.receive_suites = TESTNET2;

  start(&b, 0);
  input(&b, DEMOS_LEDGER_SUITE_ML_DSA_65, 0, 74, 3);
  unit_out(&b, DEMOS_LEDGER_SUITE_ML_DSA_65, 62, 3);
  unit_out(&b, DEMOS_LEDGER_SUITE_ML_DSA_65, 63, 0);
  v = sign_as(&b, "reject-pair-amount-rule-amount",
              "two faults: output 0 of 3 under the power-of-two rule, and "
              "output 1 of 0; each output's range and rule are checked before "
              "the next output's",
              DEMOS_LEDGER_E_AMOUNT_RULE);
  alone(v, DEMOS_LEDGER_E_AMOUNT);
  v->policy.amount_rule = DEMOS_LEDGER_AMOUNT_POWER_OF_TWO;

  v = copy_of(rule_one, "reject-pair-amount-amount-rule",
              "two faults in one output: 0 base units, which the rule ONE also "
              "forbids; the range is checked before the rule",
              DEMOS_LEDGER_E_AMOUNT);
  alone(v, DEMOS_LEDGER_E_AMOUNT_RULE);
  set_u64(&v->wire[field_at(rule_one, "amount", 0)], 0);

  start(&b, 0);
  input(&b, DEMOS_LEDGER_SUITE_ML_DSA_65, 0, 75, COIN);
  input(&b, DEMOS_LEDGER_SUITE_ML_DSA_65, 0, 75, COIN);
  unit_out(&b, DEMOS_LEDGER_SUITE_ML_DSA_65, 64, 2 * COIN);
  unit_out(&b, DEMOS_LEDGER_SUITE_ML_DSA_65, 64, 0);
  v = sign_as(&b, "reject-pair-amount-duplicate-input",
              "two faults: output 1 of 0 base units, and the same unit twice; "
              "the amounts are checked before duplicates",
              DEMOS_LEDGER_E_AMOUNT);
  const size_t amount_at = field_at(v, "amount", 1);
  set_u64(&v->wire[amount_at], 1);
  v->wire[field_at(v, "commitment", 1)] ^= 1;
  alone(v, DEMOS_LEDGER_E_DUPLICATE_INPUT);
  set_u64(&v->wire[amount_at], 0);

  start(&b, 0);
  input(&b, DEMOS_LEDGER_SUITE_ML_DSA_65, 0, 76, COIN);
  input(&b, DEMOS_LEDGER_SUITE_ML_DSA_65, 0, 76, COIN);
  unit_out(&b, DEMOS_LEDGER_SUITE_ML_DSA_65, 65, COIN);
  unit_out(&b, DEMOS_LEDGER_SUITE_ML_DSA_65, 65, COIN);
  v = sign_as(&b, "reject-pair-duplicate-input-duplicate-output",
              "two faults: the same unit twice, and two outputs to one "
              "commitment; inputs are compared first",
              DEMOS_LEDGER_E_DUPLICATE_INPUT);
  const size_t unit_at = field_at(v, "unit 1", 0);
  v->wire[unit_at] ^= 1;
  alone(v, DEMOS_LEDGER_E_DUPLICATE_OUTPUT);
  v->wire[unit_at] ^= 1;

  start(&b, 0);
  input(&b, DEMOS_LEDGER_SUITE_ML_DSA_65, 0, 77, 2 * COIN);
  unit_out(&b, DEMOS_LEDGER_SUITE_ML_DSA_65, 66, COIN);
  unit_out(&b, DEMOS_LEDGER_SUITE_ML_DSA_65, 66, COIN);
  b.body.expiry_ms = 0;
  v = sign_as(&b, "reject-pair-duplicate-output-expiry-zero",
              "two faults: two outputs to one commitment, and expiry_ms 0; "
              "duplicates are checked before the expiry",
              DEMOS_LEDGER_E_DUPLICATE_OUTPUT);
  const size_t commitment_at = field_at(v, "commitment", 1);
  v->wire[commitment_at] ^= 1;
  alone(v, DEMOS_LEDGER_E_EXPIRY_ZERO);
  v->wire[commitment_at] ^= 1;

  v = copy_of(zero_expiry, "reject-pair-expiry-zero-expired",
              "two faults: expiry_ms 0, which is also before the time of the "
              "check; 0 is checked first",
              DEMOS_LEDGER_E_EXPIRY_ZERO);
  set_u64(&v->wire[36], 1);
  alone(v, DEMOS_LEDGER_E_EXPIRED);
  set_u64(&v->wire[36], 0);

  v = copy_of(too_far, "reject-pair-expiry-too-far-auth-count",
              "two faults: expiry_ms more than 24 hours ahead, and no record; "
              "the expiry is checked before the records",
              DEMOS_LEDGER_E_EXPIRY_TOO_FAR);
  v->n_auths = 0;
  const uint64_t far = too_far->now_ms + DEMOS_LEDGER_MAX_EXPIRY_MS + 1;
  set_u64(&v->wire[36], too_far->now_ms + FIXTURE_HOUR_MS);
  alone(v, DEMOS_LEDGER_E_AUTH_COUNT);
  set_u64(&v->wire[36], far);

  v = copy_of(ml_dsa, "reject-pair-auth-count-auth-mismatch",
              "two faults: two records for one input, and a first record for "
              "another unit; the number of records is checked first",
              DEMOS_LEDGER_E_AUTH_COUNT);
  v->auths[0].id[0] ^= 1;
  alone(v, DEMOS_LEDGER_E_AUTH_MISMATCH);
  v->auths[1] = v->auths[0];
  v->n_auths = 2;

  v = copy_of(ml_dsa, "reject-pair-auth-mismatch-auth-amount",
              "two faults in one record: another unit, and amount 0; a record "
              "is matched to its input before its amount is checked",
              DEMOS_LEDGER_E_AUTH_MISMATCH);
  v->auths[0].amount = 0;
  alone(v, DEMOS_LEDGER_E_AUTH_AMOUNT);
  v->auths[0].id[0] ^= 1;

  start(&b, 0);
  input(&b, DEMOS_LEDGER_SUITE_ML_DSA_65, 0, 78, COIN);
  input(&b, DEMOS_LEDGER_SUITE_ML_DSA_65, 1, 79, COIN);
  unit_out(&b, DEMOS_LEDGER_SUITE_ML_DSA_65, 67, 2 * COIN);
  struct vector *two = sign_as(
      &b, "reject-pair-auth-amount-auth-mismatch",
      "two faults: record 0 has amount 0, and record 1 is for another unit; "
      "each record is checked whole before the next",
      DEMOS_LEDGER_E_AUTH_AMOUNT);
  two->auths[1].id[0] ^= 1;
  alone(two, DEMOS_LEDGER_E_AUTH_MISMATCH);
  two->auths[0].amount = 0;

  v = copy_of(ml_dsa, "reject-pair-auth-amount-conservation",
              "two faults: a record of amount 0, which also leaves the move "
              "unbalanced; the record's amount is checked first",
              DEMOS_LEDGER_E_AUTH_AMOUNT);
  v->auths[0].amount += 1;
  alone(v, DEMOS_LEDGER_E_CONSERVATION);
  v->auths[0].amount = 0;

  v = copy_of(ml_dsa, "reject-pair-conservation-opening",
              "two faults: the record's amount is one more than the outputs "
              "and the fee, and its commitment is not the key's; conservation "
              "is checked first",
              DEMOS_LEDGER_E_CONSERVATION);
  v->auths[0].commitment[0] ^= 1;
  alone(v, DEMOS_LEDGER_E_OPENING);
  v->auths[0].amount += 1;

  v = copy_of(ml_dsa, "reject-pair-conservation-signature",
              "two faults: the record's amount is one more than the outputs "
              "and the fee, and a signature bit is flipped; conservation is "
              "checked first",
              DEMOS_LEDGER_E_CONSERVATION);
  v->wire[v->wire_len - 1] ^= 1;
  alone(v, DEMOS_LEDGER_E_SIGNATURE);
  v->auths[0].amount += 1;

  v = copy_of(ml_dsa, "reject-pair-opening-signature",
              "two faults: the record's commitment is not the key's, and a "
              "signature bit is flipped; the opening is checked first",
              DEMOS_LEDGER_E_OPENING);
  v->wire[v->wire_len - 1] ^= 1;
  alone(v, DEMOS_LEDGER_E_SIGNATURE);
  v->auths[0].commitment[0] ^= 1;

  start(&b, 0);
  input(&b, DEMOS_LEDGER_SUITE_ML_DSA_65, 0, 80, COIN);
  input(&b, DEMOS_LEDGER_SUITE_SLH_DSA_SHA2_192S, 0, 81, COIN);
  unit_out(&b, DEMOS_LEDGER_SUITE_ML_DSA_65, 68, 2 * COIN);
  v = sign_as(&b, "reject-pair-opening-of-input-1-signature-of-input-0",
              "two faults: input 0's signature has a flipped bit, and input "
              "1's record commitment is not its key's; every opening is "
              "checked before any signature",
              DEMOS_LEDGER_E_OPENING);
  v->wire[field_at(v, "signature 0", 0)] ^= 1;
  alone(v, DEMOS_LEDGER_E_SIGNATURE);
  v->auths[1].commitment[0] ^= 1;
}

/* The kinds RECLAIM, VALIDATOR and EVIDENCE. */

#define KIND_FEE UINT64_C(25000000)

static const demos_ledger_test_key *
key(const uint8_t suite, const uint32_t index)
{
  return &keys[suite][index];
}

static void
name_key(char *out, const size_t size, const char *role,
         const demos_ledger_test_key *k)
{
  for (uint8_t s = 1; s <= DEMOS_LEDGER_SUITES; s++)
    for (uint32_t i = 0; i < FIXTURE_KEYS_PER_SUITE; i++)
      if (&keys[s][i] == k)
      {
        snprintf(out, size, "%s%s/%u", role, suite_names[s], (unsigned)i);
        return;
      }
  snprintf(out, size, "%s?", role);
}

static void
put_be(uint8_t *at, const size_t n, uint64_t value)
{
  for (size_t i = n; i-- > 0;)
  {
    at[i] = (uint8_t)value;
    value >>= 8;
  }
}

static size_t
encode_evidence(struct build *b)
{
  static uint8_t headers[2][DEMOS_LEDGER_MAX_EXTRA_BYTES];
  size_t lens[2];

  for (size_t i = 0; i < 2; i++)
  {
    demos_ledger_test_header *h = &b->evidence.headers[i];

    h->parents = b->evidence.parents[i];
    size_t len
        = demos_ledger_test_encode_header(h, headers[i], sizeof headers[i]);
    if (len == 0) fail("a header does not fit");
    if (!b->evidence.unsigned_header[i])
    {
      const size_t sig = demos_ledger_test_sign_header(
          b->evidence.signers[i], b->evidence.contexts[i], headers[i], len,
          &headers[i][len], sizeof headers[i] - len);
      if (sig == 0) fail("a header was not signed");
      len += sig;
    }
    lens[i] = len;
  }
  const size_t len = demos_ledger_test_encode_evidence(
      b->evidence.kind, headers[0], lens[0], headers[1], lens[1], b->extra,
      sizeof b->extra);
  if (len == 0) return 0;
  /* Lengths that say other than the headers' bytes. */
  put_be(&b->extra[1], 4,
         (uint64_t)((int64_t)lens[0] + b->evidence.length_adjust[0]));
  put_be(&b->extra[5 + lens[0]], 4,
         (uint64_t)((int64_t)lens[1] + b->evidence.length_adjust[1]));
  return len;
}

static void
encode_extra(struct build *b)
{
  size_t len = 0;

  switch (b->extra_from)
  {
  case EXTRA_AS_SET:
    return;
  case EXTRA_RECLAIM:
    len = demos_ledger_test_encode_reclaim(&b->reclaim, b->extra,
                                           sizeof b->extra);
    break;
  case EXTRA_VALIDATOR:
    len = demos_ledger_test_encode_validator(&b->validator, b->extra,
                                             sizeof b->extra);
    break;
  case EXTRA_EVIDENCE:
    len = encode_evidence(b);
    break;
  }
  if (len == 0) fail("the extra data does not fit");
  if (b->extra_adjust > 0)
  {
    memset(&b->extra[len], 0, (size_t)b->extra_adjust);
    len += (size_t)b->extra_adjust;
  }
  else if (b->extra_adjust < 0)
    len -= (size_t)-b->extra_adjust;
  b->body.extra = b->extra;
  b->body.extra_len = len;
}

/* RECLAIM of position p, owned by owner on chain `chain`, to the commitment
 * fixture_bytes("receiver", receiver) of dest_suite. The position's owner
 * nonce is fixture_bytes("position nonce", p), its ID fixture_bytes(
 * "position", p), its amount 5 P2PARTY. */
static void
reclaim(struct build *b, const uint32_t chain,
        const demos_ledger_test_key *owner, const uint32_t p,
        const uint8_t dest_suite, const uint32_t receiver)
{
  demos_ledger_test_reclaim *x = &b->reclaim;
  uint8_t nonce[32], commitment[HASH];

  start(b, UINT64_C(1000000));
  fixture_chain(chain, b->body.chain_id);
  b->body.kind = DEMOS_LEDGER_KIND_RECLAIM;
  b->extra_from = EXTRA_RECLAIM;
  fixture_bytes("position", p, x->position_id, HASH);
  fixture_bytes("position nonce", p, nonce, sizeof nonce);
  demos_ledger_test_sha512(nonce, sizeof nonce, x->owner_nonce_hash);
  x->owner_suite = owner->suite;
  x->owner_public_key = owner->public_key;
  x->owner_public_key_len = owner->public_key_len;
  x->dest_suite = dest_suite;
  fixture_bytes("receiver", receiver, x->dest_commitment, HASH);
  demos_ledger_test_commitment(DEMOS_LEDGER_TAG_OWNER, b->body.chain_id,
                               owner->suite, x->owner_nonce_hash,
                               owner->public_key, owner->public_key_len,
                               commitment);

  fixture_position_record(&b->kind_record, x->position_id, owner->suite,
                          commitment, 5 * COIN);
  b->has_kind_record = 1;
  name_key(b->kind_record_key, sizeof b->kind_record_key, "", owner);
  b->kind_record_unit = p;

  b->has_authorizer = 1;
  b->authorizer.key = owner;
  b->authorizer.suite = owner->suite;
  memcpy(b->authorizer.current, commitment, HASH);
  memcpy(b->authorizer.previous, x->position_id, HASH);
}

static void
set_endpoint_bytes(struct build *b, const void *bytes, const size_t len)
{
  if (len > sizeof b->endpoint) fail("endpoint too long");
  memcpy(b->endpoint, bytes, len);
  b->validator.endpoint = b->endpoint;
  b->validator.endpoint_len = len;
}

static void
set_endpoint(struct build *b, const char *text)
{
  set_endpoint_bytes(b, text, strlen(text));
}

/* Who signs a rotate: role 0 the record's consensus key with the rotate
 * context, role 1 the operator key with the move context. */
static void
rotate_role(struct build *b, const uint8_t role)
{
  b->validator.signer_role = role;
  if (role == DEMOS_LEDGER_SIGNER_CONSENSUS_KEY)
  {
    b->authorizer.key = b->consensus_key;
    b->authorizer.context = DEMOS_LEDGER_CONTEXT_ROTATE;
  }
  else
  {
    b->authorizer.key = b->operator_key;
    b->authorizer.context = NULL;
  }
  b->authorizer.suite = b->authorizer.key->suite;
}

/* A VALIDATOR move on chain `chain` of the validator with this operator
 * key and current consensus key. A register or an endpoint action spends
 * unit `unit` of ML-DSA-65 key 0, 10 P2PARTY, to change and KIND_FEE; a
 * register registers the consensus key, a rotate rotates to next (signed
 * by the consensus key, role 0). */
static void
validator(struct build *b, const uint32_t chain, const uint8_t action,
          const demos_ledger_test_key *operator_key,
          const demos_ledger_test_key *consensus_key,
          const demos_ledger_test_key *next, const uint32_t unit)
{
  demos_ledger_test_validator *x = &b->validator;
  uint8_t id[HASH];
  const int pays = action == DEMOS_LEDGER_ACTION_REGISTER
                   || action == DEMOS_LEDGER_ACTION_ENDPOINT;

  start(b, pays ? KIND_FEE : 0);
  fixture_chain(chain, b->body.chain_id);
  b->body.kind = DEMOS_LEDGER_KIND_VALIDATOR;
  b->extra_from = EXTRA_VALIDATOR;
  b->operator_key = operator_key;
  b->consensus_key = consensus_key;
  demos_ledger_test_validator_id(b->body.chain_id, operator_key->suite,
                                 operator_key->public_key,
                                 operator_key->public_key_len, id);
  if (pays)
  {
    input(b, DEMOS_LEDGER_SUITE_ML_DSA_65, FIXTURE_OWNER, unit, 10 * COIN);
    unit_out(b, DEMOS_LEDGER_SUITE_ML_DSA_65, 300 + unit, 10 * COIN - KIND_FEE);
  }

  x->action = action;
  memcpy(x->validator_id, id, HASH);
  b->has_authorizer = 1;
  memcpy(b->authorizer.current, id, HASH);
  memcpy(b->authorizer.previous, id, HASH);
  b->authorizer.key = operator_key;
  b->authorizer.suite = operator_key->suite;
  if (action == DEMOS_LEDGER_ACTION_REGISTER)
  {
    x->operator_suite = operator_key->suite;
    x->operator_public_key = operator_key->public_key;
    x->operator_public_key_len = operator_key->public_key_len;
    x->for_epoch = 6;
    x->consensus_suite = consensus_key->suite;
    x->consensus_public_key = consensus_key->public_key;
    x->consensus_public_key_len = consensus_key->public_key_len;
    set_endpoint(b, "https://validator-1.p2party.example");
    x->commission_bps = 0;
    memset(b->authorizer.previous, 0, HASH);
    return;
  }

  fixture_validator_record(&b->kind_record, b->body.chain_id, operator_key,
                           consensus_key);
  b->has_kind_record = 1;
  {
    char op[24], cons[24];
    name_key(op, sizeof op, "", operator_key);
    name_key(cons, sizeof cons, "", consensus_key);
    snprintf(b->kind_record_key, sizeof b->kind_record_key, "%s+%s", op, cons);
  }
  if (action == DEMOS_LEDGER_ACTION_ROTATE)
  {
    x->for_epoch = 7;
    x->consensus_suite = next->suite;
    x->consensus_public_key = next->public_key;
    x->consensus_public_key_len = next->public_key_len;
    rotate_role(b, DEMOS_LEDGER_SIGNER_CONSENSUS_KEY);
  }
  else if (action == DEMOS_LEDGER_ACTION_ENDPOINT)
    set_endpoint(b, "https://validator-2.p2party.example:8443/consensus");
}

/* The validator of the vectors: ML-DSA-65 operator key 2, consensus key 3,
 * rotating to ML-DSA-65 key 1. */
static void
our_validator(struct build *b, const uint8_t action, const uint32_t unit)
{
  validator(b, 0, action, key(DEMOS_LEDGER_SUITE_ML_DSA_65, FIXTURE_OPERATOR),
            key(DEMOS_LEDGER_SUITE_ML_DSA_65, FIXTURE_CONSENSUS),
            key(DEMOS_LEDGER_SUITE_ML_DSA_65, FIXTURE_OTHER), unit);
}

static void
set_parent(uint8_t *at, const uint16_t author, const uint32_t round,
           const uint32_t digest)
{
  put_be(at, 2, author);
  put_be(&at[2], 4, round);
  fixture_bytes("block", digest, &at[6], HASH);
}

/* exec: commit index, height, then the state, log and next-committee roots
 * fixture_bytes("state root", state), ("log root", state), zero. */
static void
set_exec(uint8_t *exec, const uint64_t commit_index, const uint64_t height,
         const uint32_t state)
{
  memset(exec, 0, DEMOS_LEDGER_EXEC_BYTES);
  put_be(exec, 8, commit_index);
  put_be(&exec[8], 8, height);
  fixture_bytes("state root", state, &exec[16], HASH);
  fixture_bytes("log root", state, &exec[16 + HASH], HASH);
}

/* A header of the vectors' evidence: epoch 5, round 40, author 2, three
 * parents of round 39, a payload of 4,096 bytes and 3 moves, attesting
 * commit 100. */
static void
evidence_header(struct build *b, const size_t i,
                const demos_ledger_test_key *author)
{
  demos_ledger_test_header *h = &b->evidence.headers[i];
  uint8_t *parents = b->evidence.parents[i];

  memset(h, 0, sizeof *h);
  h->version = DEMOS_LEDGER_BLOCK_VERSION;
  memcpy(h->chain_id, b->body.chain_id, DEMOS_LEDGER_CHAIN_ID_BYTES);
  h->epoch = 5;
  h->round = 40;
  h->author = 2;
  h->suite = author->suite;
  h->time_ms = FIXTURE_NOW_MS - 60000;
  h->n_parents = 3;
  set_parent(parents, 0, 39, 0);
  set_parent(&parents[DEMOS_LEDGER_BLOCK_PARENT_BYTES], 1, 39, 1);
  set_parent(&parents[2 * DEMOS_LEDGER_BLOCK_PARENT_BYTES], 3, 39, 3);
  h->payload_length = 4096;
  fixture_bytes("payload", 1, h->payload_digest, HASH);
  h->move_count = 3;
  set_exec(h->exec, 100, 1000, 100);
  fixture_bytes("fresh root", 1, h->fresh_root, HASH);
  h->fresh_count = 2;
  b->evidence.signers[i] = author;
  b->evidence.contexts[i] = NULL;
}

/* EVIDENCE on chain `chain` of the author whose consensus key this is. An
 * equivocation's header b announces another payload in the same round; an
 * execution conflict's is of round 41 and attests another state root for
 * the same commit index. */
static void
evidence(struct build *b, const uint32_t chain, const uint8_t kind,
         const demos_ledger_test_key *author)
{
  start(b, 0);
  fixture_chain(chain, b->body.chain_id);
  b->body.kind = DEMOS_LEDGER_KIND_EVIDENCE;
  b->extra_from = EXTRA_EVIDENCE;
  b->evidence.kind = kind;
  evidence_header(b, 0, author);
  evidence_header(b, 1, author);
  if (kind == DEMOS_LEDGER_EVIDENCE_EQUIVOCATION)
    fixture_bytes("payload", 2, b->evidence.headers[1].payload_digest, HASH);
  else
  {
    b->evidence.headers[1].round = 41;
    set_exec(b->evidence.headers[1].exec, 100, 1000, 101);
  }
  fixture_author_record(&b->kind_record, author);
  b->has_kind_record = 1;
  name_key(b->kind_record_key, sizeof b->kind_record_key, "", author);
}

static void
our_evidence(struct build *b, const uint8_t kind)
{
  evidence(b, 0, kind, key(DEMOS_LEDGER_SUITE_ML_DSA_65, FIXTURE_CONSENSUS));
}

/* The offset in a vector's wire of its extra data, and of its last
 * signature. */
static size_t
extra_at(const struct vector *v)
{
  demos_ledger_decoded d;

  if (demos_ledger_decode(v->wire, v->wire_len, &d) != 0)
    fail("%s does not decode", v->name);
  return (size_t)(d.extra - v->wire);
}

static void
make_kind_vectors(void)
{
  struct build b;
  struct vector *v;
  const demos_ledger_test_key *ml_owner
      = key(DEMOS_LEDGER_SUITE_ML_DSA_65, FIXTURE_OWNER);
  const demos_ledger_test_key *ml_other
      = key(DEMOS_LEDGER_SUITE_ML_DSA_65, FIXTURE_OTHER);
  const demos_ledger_test_key *operator_key
      = key(DEMOS_LEDGER_SUITE_ML_DSA_65, FIXTURE_OPERATOR);
  const demos_ledger_test_key *consensus_key
      = key(DEMOS_LEDGER_SUITE_ML_DSA_65, FIXTURE_CONSENSUS);

  /* RECLAIM. */
  reclaim(&b, 0, ml_owner, 1, DEMOS_LEDGER_SUITE_ML_DSA_65, 400);
  struct vector *accept_reclaim
      = sign_as(&b, "accept-reclaim",
                "the ML-DSA-65 owner of position 1 reclaims it to a fresh "
                "ML-DSA-65 destination commitment",
                DEMOS_LEDGER_OK);

  reclaim(&b, 0, key(DEMOS_LEDGER_SUITE_SLH_DSA_SHA2_192S, FIXTURE_OWNER), 2,
          DEMOS_LEDGER_SUITE_SLH_DSA_SHA2_192S, 401);
  sign_as(&b, "accept-reclaim-slh-dsa-owner",
          "an SLH-DSA-SHA2-192s owner reclaims position 2 to an "
          "SLH-DSA-SHA2-192s destination",
          DEMOS_LEDGER_OK);

  reclaim(&b, 1, ml_owner, 3, DEMOS_LEDGER_SUITE_ML_DSA_65, 402);
  sign_as(&b, "reject-reclaim-another-chain",
          "a RECLAIM signed, with its position's commitment, for another "
          "chain ID",
          DEMOS_LEDGER_E_CHAIN);

  reclaim(&b, 0, ml_owner, 4, DEMOS_LEDGER_SUITE_ML_DSA_65, 403);
  {
    uint8_t other[HASH];
    demos_ledger_test_commitment(
        DEMOS_LEDGER_TAG_OWNER, b.body.chain_id, DEMOS_LEDGER_SUITE_ML_DSA_65,
        b.reclaim.owner_nonce_hash, ml_other->public_key,
        ml_other->public_key_len, other);
    memcpy(b.kind_record.commitment, other, HASH);
    memcpy(b.authorizer.current, other, HASH);
  }
  sign_as(&b, "reject-reclaim-wrong-opening",
          "the position's return commitment is ml-dsa-65/1's; the move "
          "reveals ml-dsa-65/0 and is correctly signed by it",
          DEMOS_LEDGER_E_OPENING);

  reclaim(&b, 0, ml_owner, 5, DEMOS_LEDGER_SUITE_ML_DSA_65, 404);
  b.reclaim.owner_nonce_hash[0] ^= 1;
  sign_as(&b, "reject-reclaim-opening-another-nonce",
          "the move reveals the owner key with another nonce hash than the "
          "return commitment's",
          DEMOS_LEDGER_E_OPENING);

  reclaim(&b, 0, ml_owner, 6, DEMOS_LEDGER_SUITE_ML_DSA_65, 405);
  memcpy(b.authorizer.previous, b.kind_record.commitment, HASH);
  sign_as(&b, "reject-reclaim-previous-not-the-position",
          "the owner signs a statement whose previous is the return "
          "commitment, not the position ID",
          DEMOS_LEDGER_E_SIGNATURE);

  reclaim(&b, 0, ml_owner, 7, DEMOS_LEDGER_SUITE_ML_DSA_65, 406);
  memcpy(b.authorizer.current, b.reclaim.position_id, HASH);
  sign_as(&b, "reject-reclaim-current-not-the-return-commitment",
          "the owner signs a statement whose current is the position ID, "
          "not the return commitment",
          DEMOS_LEDGER_E_SIGNATURE);

  reclaim(&b, 0, ml_owner, 8, DEMOS_LEDGER_SUITE_ML_DSA_65, 407);
  b.authorizer.context = DEMOS_LEDGER_CONTEXT_ROTATE;
  sign_as(&b, "reject-reclaim-rotate-context",
          "the owner signs the right statement with the context string "
          "p2party/consensus/v2/rotate",
          DEMOS_LEDGER_E_SIGNATURE);

  v = copy_of(accept_reclaim, "reject-reclaim-record-for-another-position",
              "accept-reclaim with a POSITION record for another position",
              DEMOS_LEDGER_E_AUTH_MISMATCH);
  v->auths[0].id[0] ^= 1;

  v = copy_of(accept_reclaim, "reject-reclaim-record-of-another-suite",
              "accept-reclaim with a POSITION record of return suite 2",
              DEMOS_LEDGER_E_AUTH_MISMATCH);
  v->auths[0].suite = DEMOS_LEDGER_SUITE_SLH_DSA_SHA2_192S;

  v = copy_of(accept_reclaim, "reject-reclaim-unit-record",
              "accept-reclaim with a UNIT record where the POSITION record "
              "goes",
              DEMOS_LEDGER_E_AUTH_MISMATCH);
  v->auths[0].kind = DEMOS_LEDGER_AUTH_UNIT;

  v = copy_of(accept_reclaim, "reject-reclaim-record-with-a-key",
              "accept-reclaim whose POSITION record also carries the owner's "
              "public key",
              DEMOS_LEDGER_E_AUTH_MISMATCH);
  v->auths[0].public_key = ml_owner->public_key;
  v->auths[0].public_key_len = ml_owner->public_key_len;

  v = copy_of(accept_reclaim, "reject-reclaim-record-amount-zero",
              "accept-reclaim with a POSITION record of amount 0",
              DEMOS_LEDGER_E_AUTH_AMOUNT);
  v->auths[0].amount = 0;

  v = copy_of(accept_reclaim, "reject-reclaim-missing-record",
              "accept-reclaim with no record", DEMOS_LEDGER_E_AUTH_COUNT);
  v->n_auths = 0;

  reclaim(&b, 0, ml_owner, 9, DEMOS_LEDGER_SUITE_ML_DSA_65, 408);
  input(&b, DEMOS_LEDGER_SUITE_ML_DSA_65, FIXTURE_OWNER, 500, COIN);
  sign_as(&b, "reject-reclaim-with-an-input",
          "a RECLAIM that also spends a unit, signed, with a record for each",
          DEMOS_LEDGER_E_KIND_INPUTS);

  reclaim(&b, 0, ml_owner, 10, DEMOS_LEDGER_SUITE_ML_DSA_65, 409);
  unit_out(&b, DEMOS_LEDGER_SUITE_ML_DSA_65, 410, COIN);
  sign_as(&b, "reject-reclaim-with-an-output",
          "a RECLAIM with a unit output, signed", DEMOS_LEDGER_E_KIND_OUTPUTS);

  v = copy_of(accept_reclaim, "reject-reclaim-extra-too-long",
              "accept-reclaim with extra_len 2,787, one more than a RECLAIM "
              "can hold",
              DEMOS_LEDGER_E_EXTRA);
  set_extra_len(v, 2787);

  reclaim(&b, 0, ml_owner, 11, DEMOS_LEDGER_SUITE_ML_DSA_65, 411);
  b.extra_adjust = 1;
  sign_as(&b, "reject-reclaim-extra-trailing-byte",
          "a signed RECLAIM whose extra data has one byte after the "
          "destination commitment",
          DEMOS_LEDGER_E_EXTRA_LENGTH);

  reclaim(&b, 0, ml_owner, 12, DEMOS_LEDGER_SUITE_ML_DSA_65, 412);
  b.extra_adjust = -1;
  sign_as(&b, "reject-reclaim-extra-cut-short",
          "a signed RECLAIM whose extra data ends one byte before the end of "
          "the destination commitment",
          DEMOS_LEDGER_E_EXTRA_LENGTH);

  reclaim(&b, 0, key(DEMOS_LEDGER_SUITE_ML_DSA_87, FIXTURE_OWNER), 13,
          DEMOS_LEDGER_SUITE_ML_DSA_65, 413);
  sign_as(&b, "reject-reclaim-owner-suite-disabled",
          "an ML-DSA-87 owner (suite 3) reclaims, under the Testnet 2 policy",
          DEMOS_LEDGER_E_SPEND_SUITE_DISABLED);

  reclaim(&b, 0, ml_owner, 14, DEMOS_LEDGER_SUITE_SLH_DSA_SHAKE_256S, 414);
  sign_as(&b, "reject-reclaim-dest-suite-disabled",
          "a RECLAIM to a destination of suite 4, under the Testnet 2 policy",
          DEMOS_LEDGER_E_RECEIVE_SUITE_DISABLED);

  v = copy_of(accept_reclaim, "reject-reclaim-owner-suite-5",
              "accept-reclaim with owner suite 5",
              DEMOS_LEDGER_E_SUITE_NOT_LEDGER);
  v->wire[extra_at(accept_reclaim) + HASH] = DEMOS_LEDGER_SUITE_ML_DSA_44;

  v = copy_of(accept_reclaim, "reject-reclaim-dest-suite-unknown",
              "accept-reclaim with destination suite 6",
              DEMOS_LEDGER_E_SUITE_UNKNOWN);
  v->wire[extra_at(accept_reclaim) + HASH + 1 + HASH
          + DEMOS_LEDGER_ML_DSA_65_PUBLIC_KEY_BYTES] = 6;

  v = copy_of(accept_reclaim, "reject-reclaim-truncated",
              "accept-reclaim without its last byte", DEMOS_LEDGER_E_TRUNCATED);
  v->wire_len--;

  v = copy_of(accept_reclaim, "reject-reclaim-trailing-byte",
              "accept-reclaim with one byte after its signature",
              DEMOS_LEDGER_E_TRAILING);
  v->wire[v->wire_len++] = 0;

  v = copy_of(accept_reclaim, "reject-reclaim-signature-bit-flipped",
              "accept-reclaim with bit 0 of its last byte flipped",
              DEMOS_LEDGER_E_SIGNATURE);
  v->wire[v->wire_len - 1] ^= 1;

  /* VALIDATOR register. */
  our_validator(&b, DEMOS_LEDGER_ACTION_REGISTER, 501);
  struct vector *accept_register = sign_as(
      &b, "accept-validator-register",
      "a validator registers with ML-DSA-65 operator key 2 and consensus key "
      "3, paying the fee from a unit, with commission 0",
      DEMOS_LEDGER_OK);

  validator(&b, 0, DEMOS_LEDGER_ACTION_REGISTER,
            key(DEMOS_LEDGER_SUITE_SLH_DSA_SHA2_192S, FIXTURE_OPERATOR),
            consensus_key, NULL, 502);
  set_endpoint(&b, "https://203.0.113.7:8443/p2party/v2?region=eu");
  b.validator.commission_bps = DEMOS_LEDGER_MAX_COMMISSION_BPS;
  sign_as(&b, "accept-validator-register-slh-dsa-operator",
          "a validator registers with an SLH-DSA-SHA2-192s operator key, an "
          "endpoint with a port, a path and a query, and commission 10,000 "
          "(the most the verifier allows; whether a network requires 0 is "
          "the state layer's rule)",
          DEMOS_LEDGER_OK);

  validator(&b, 1, DEMOS_LEDGER_ACTION_REGISTER, operator_key, consensus_key,
            NULL, 503);
  sign_as(&b, "reject-register-another-chain",
          "a register signed, with its unit's commitment and validator ID, "
          "for another chain ID",
          DEMOS_LEDGER_E_CHAIN);

  our_validator(&b, DEMOS_LEDGER_ACTION_REGISTER, 504);
  memcpy(b.authorizer.previous, b.authorizer.current, HASH);
  sign_as(&b, "reject-register-non-zero-previous",
          "the operator signs a register's statement whose previous is the "
          "validator ID instead of 64 zero bytes",
          DEMOS_LEDGER_E_SIGNATURE);

  our_validator(&b, DEMOS_LEDGER_ACTION_REGISTER, 505);
  b.authorizer.current[0] ^= 1;
  sign_as(&b, "reject-register-statement-for-another-validator",
          "the operator signs a statement whose current is another "
          "validator ID",
          DEMOS_LEDGER_E_SIGNATURE);

  our_validator(&b, DEMOS_LEDGER_ACTION_REGISTER, 506);
  b.authorizer.key = ml_other;
  sign_as(&b, "reject-register-signed-by-another-key",
          "the register reveals operator key ml-dsa-65/2 and is signed by "
          "ml-dsa-65/1",
          DEMOS_LEDGER_E_SIGNATURE);

  our_validator(&b, DEMOS_LEDGER_ACTION_REGISTER, 507);
  b.authorizer.context = DEMOS_LEDGER_CONTEXT_ROTATE;
  sign_as(&b, "reject-register-rotate-context",
          "the operator signs the right statement with the context string "
          "p2party/consensus/v2/rotate",
          DEMOS_LEDGER_E_SIGNATURE);

  our_validator(&b, DEMOS_LEDGER_ACTION_REGISTER, 508);
  b.body.n_inputs = 0;
  b.body.n_outputs = 0;
  sign_as(&b, "reject-register-no-inputs",
          "a signed register that spends nothing", DEMOS_LEDGER_E_NO_INPUTS);

  validator(&b, 0, DEMOS_LEDGER_ACTION_REGISTER,
            key(DEMOS_LEDGER_SUITE_ML_DSA_87, FIXTURE_OPERATOR), consensus_key,
            NULL, 509);
  sign_as(&b, "reject-register-operator-suite-disabled",
          "a register whose operator key is ML-DSA-87 (suite 3), under the "
          "Testnet 2 policy",
          DEMOS_LEDGER_E_SPEND_SUITE_DISABLED);

  validator(&b, 0, DEMOS_LEDGER_ACTION_REGISTER, operator_key,
            key(DEMOS_LEDGER_SUITE_SLH_DSA_SHA2_192S, FIXTURE_CONSENSUS), NULL,
            510);
  sign_as(&b, "reject-register-consensus-suite-disabled",
          "a register whose consensus key is SLH-DSA-SHA2-192s (suite 2), "
          "which Testnet 2 does not enable for consensus",
          DEMOS_LEDGER_E_CONSENSUS_SUITE_DISABLED);

  validator(&b, 0, DEMOS_LEDGER_ACTION_REGISTER, operator_key,
            key(DEMOS_LEDGER_SUITE_ML_DSA_44, FIXTURE_CONSENSUS), NULL, 511);
  sign_as(&b, "reject-register-consensus-suite-5",
          "a register whose consensus key is ML-DSA-44 (suite 5), signed",
          DEMOS_LEDGER_E_SUITE_NOT_LEDGER);

  our_validator(&b, DEMOS_LEDGER_ACTION_REGISTER, 512);
  b.validator.commission_bps = DEMOS_LEDGER_MAX_COMMISSION_BPS + 1;
  sign_as(&b, "reject-register-commission-above-10000",
          "a signed register with commission_bps 10,001",
          DEMOS_LEDGER_E_COMMISSION);

  our_validator(&b, DEMOS_LEDGER_ACTION_REGISTER, 513);
  b.extra_adjust = 1;
  sign_as(&b, "reject-register-extra-trailing-byte",
          "a signed register with one byte after its commission",
          DEMOS_LEDGER_E_EXTRA_LENGTH);

  our_validator(&b, DEMOS_LEDGER_ACTION_REGISTER, 514);
  b.body.outputs[0].amount += 1;
  sign_as(&b, "reject-register-conservation-off-by-one",
          "a signed register whose change and fee exceed its input by one "
          "base unit",
          DEMOS_LEDGER_E_CONSERVATION);

  v = copy_of(accept_register, "reject-register-with-a-validator-record",
              "accept-validator-register with a VALIDATOR record after its "
              "unit record: a register takes none",
              DEMOS_LEDGER_E_AUTH_COUNT);
  fixture_validator_record(&v->auths[1], v->policy.chain_id, operator_key,
                           consensus_key);
  v->n_auths = 2;

  our_validator(&b, DEMOS_LEDGER_ACTION_REGISTER, 515);
  {
    char long_endpoint[202];
    memset(long_endpoint, 'a', sizeof long_endpoint);
    memcpy(long_endpoint, "https://", 8);
    set_endpoint_bytes(&b, long_endpoint, 201);
  }
  sign_as(&b, "reject-register-endpoint-201-bytes",
          "a signed register whose endpoint is https:// and 193 letters, 201 "
          "bytes",
          DEMOS_LEDGER_E_ENDPOINT);

  our_validator(&b, DEMOS_LEDGER_ACTION_REGISTER, 516);
  set_endpoint(&b, "http://validator-1.p2party.example");
  sign_as(&b, "reject-register-endpoint-http",
          "a signed register whose endpoint is an http:// URL",
          DEMOS_LEDGER_E_ENDPOINT);

  /* The endpoint action, and each endpoint rule. */
  our_validator(&b, DEMOS_LEDGER_ACTION_ENDPOINT, 520);
  struct vector *accept_endpoint
      = sign_as(&b, "accept-validator-endpoint",
                "the operator key changes the validator's endpoint, paying "
                "the fee from a unit",
                DEMOS_LEDGER_OK);

  our_validator(&b, DEMOS_LEDGER_ACTION_ENDPOINT, 521);
  {
    char endpoint[201];
    memset(endpoint, 'b', sizeof endpoint);
    memcpy(endpoint, "https://v.example/", 18);
    endpoint[198] = '?';
    endpoint[199] = 'q';
    set_endpoint_bytes(&b, endpoint, 200);
  }
  sign_as(&b, "accept-endpoint-200-bytes",
          "an endpoint of exactly 200 bytes: https://v.example/, a path of "
          "180 letters, then ?q",
          DEMOS_LEDGER_OK);

  static const struct
  {
    const char *name, *description, *endpoint;
    size_t len;
  } bad[] = {
    { "reject-endpoint-empty", "an endpoint of no bytes", "", 0 },
    { "reject-endpoint-http", "the scheme http://",
      "http://validator-2.p2party.example", 0 },
    { "reject-endpoint-uppercase-scheme", "the scheme HTTPS://",
      "HTTPS://validator-2.p2party.example", 0 },
    { "reject-endpoint-wss-scheme", "the scheme wss://",
      "wss://validator-2.p2party.example", 0 },
    { "reject-endpoint-space", "a space in the path",
      "https://validator-2.p2party.example/a b", 0 },
    { "reject-endpoint-control-byte", "a line feed (0x0a) at the end",
      "https://validator-2.p2party.example\n", 0 },
    { "reject-endpoint-delete-byte", "the byte 0x7f in the host",
      "https://validator-2\x7f.p2party.example", 0 },
    { "reject-endpoint-non-ascii", "the UTF-8 bytes 0xc3 0xa9 in the host",
      "https://valid\xc3\xa9.p2party.example", 0 },
    { "reject-endpoint-fragment", "a fragment, #consensus",
      "https://validator-2.p2party.example/#consensus", 0 },
    { "reject-endpoint-no-host", "https:// and nothing else", "https://", 0 },
    { "reject-endpoint-path-without-host", "https:///v2: a path, no host",
      "https:///v2", 0 },
    { "reject-endpoint-query-without-host", "https://?q: a query, no host",
      "https://?q", 0 },
    { "reject-endpoint-port-without-host", "https://:443: a port, no host",
      "https://:443", 0 },
    { "reject-endpoint-user-information", "user information, operator@",
      "https://operator@validator-2.p2party.example", 0 },
    { "reject-endpoint-nul-byte", "a NUL byte (0x00) in the host",
      "https://validator\0.p2party.example", 34 },
  };
  for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++)
  {
    our_validator(&b, DEMOS_LEDGER_ACTION_ENDPOINT, 522 + (uint32_t)i);
    set_endpoint_bytes(&b, bad[i].endpoint,
                       bad[i].len ? bad[i].len : strlen(bad[i].endpoint));
    sign_as(&b, bad[i].name, bad[i].description, DEMOS_LEDGER_E_ENDPOINT);
  }

  validator(&b, 1, DEMOS_LEDGER_ACTION_ENDPOINT, operator_key, consensus_key,
            NULL, 540);
  sign_as(&b, "reject-endpoint-another-chain",
          "an endpoint action signed, with its records, for another chain ID",
          DEMOS_LEDGER_E_CHAIN);

  our_validator(&b, DEMOS_LEDGER_ACTION_ENDPOINT, 541);
  b.body.n_inputs = 0;
  b.body.n_outputs = 0;
  sign_as(&b, "reject-endpoint-no-inputs",
          "a signed endpoint action that spends nothing",
          DEMOS_LEDGER_E_NO_INPUTS);

  v = copy_of(accept_endpoint, "reject-endpoint-missing-validator-record",
              "accept-validator-endpoint with its unit record only",
              DEMOS_LEDGER_E_AUTH_COUNT);
  v->n_auths = 1;

  our_validator(&b, DEMOS_LEDGER_ACTION_ENDPOINT, 542);
  b.authorizer.key = consensus_key;
  sign_as(&b, "reject-endpoint-signed-by-consensus-key",
          "an endpoint action signed by the validator's consensus key with "
          "the move context",
          DEMOS_LEDGER_E_SIGNATURE);

  /* rotate. */
  our_validator(&b, DEMOS_LEDGER_ACTION_ROTATE, 0);
  struct vector *rotate_by_key = sign_as(
      &b, "accept-validator-rotate-by-consensus-key",
      "signer_role 0: the current consensus key ml-dsa-65/3 registers "
      "ml-dsa-65/1 for epoch 7 with the rotate context",
      DEMOS_LEDGER_OK);

  our_validator(&b, DEMOS_LEDGER_ACTION_ROTATE, 0);
  rotate_role(&b, DEMOS_LEDGER_SIGNER_OPERATOR_KEY);
  sign_as(&b, "accept-validator-rotate-by-operator-key",
          "signer_role 1: the operator key registers the next consensus key "
          "with the move context",
          DEMOS_LEDGER_OK);

  validator(&b, 1, DEMOS_LEDGER_ACTION_ROTATE, operator_key, consensus_key,
            ml_other, 0);
  sign_as(&b, "reject-rotate-another-chain",
          "a rotate signed, with its validator ID, for another chain ID",
          DEMOS_LEDGER_E_CHAIN);

  our_validator(&b, DEMOS_LEDGER_ACTION_ROTATE, 0);
  b.authorizer.key = operator_key;
  sign_as(&b, "reject-rotate-role-0-signed-by-operator-key",
          "signer_role 0, but the operator key signs, with the rotate "
          "context",
          DEMOS_LEDGER_E_SIGNATURE);

  our_validator(&b, DEMOS_LEDGER_ACTION_ROTATE, 0);
  b.authorizer.context = NULL;
  sign_as(&b, "reject-rotate-role-0-move-context",
          "signer_role 0: the consensus key signs with the move context",
          DEMOS_LEDGER_E_SIGNATURE);

  our_validator(&b, DEMOS_LEDGER_ACTION_ROTATE, 0);
  rotate_role(&b, DEMOS_LEDGER_SIGNER_OPERATOR_KEY);
  b.authorizer.context = DEMOS_LEDGER_CONTEXT_ROTATE;
  sign_as(&b, "reject-rotate-role-1-rotate-context",
          "signer_role 1: the operator key signs with the rotate context",
          DEMOS_LEDGER_E_SIGNATURE);

  our_validator(&b, DEMOS_LEDGER_ACTION_ROTATE, 0);
  rotate_role(&b, DEMOS_LEDGER_SIGNER_OPERATOR_KEY);
  b.authorizer.key = consensus_key;
  sign_as(&b, "reject-rotate-role-1-signed-by-consensus-key",
          "signer_role 1, but the consensus key signs, with the move context",
          DEMOS_LEDGER_E_SIGNATURE);

  our_validator(&b, DEMOS_LEDGER_ACTION_ROTATE, 0);
  memset(b.authorizer.previous, 0, HASH);
  sign_as(&b, "reject-rotate-previous-zero",
          "the consensus key signs a statement whose previous is 64 zero "
          "bytes, as a register's is",
          DEMOS_LEDGER_E_SIGNATURE);

  v = copy_of(rotate_by_key, "reject-rotate-unknown-role",
              "accept-validator-rotate-by-consensus-key with signer_role 2",
              DEMOS_LEDGER_E_SIGNER_ROLE);
  v->wire[extra_at(rotate_by_key) + 1 + HASH] = 2;

  validator(&b, 0, DEMOS_LEDGER_ACTION_ROTATE, operator_key, consensus_key,
            key(DEMOS_LEDGER_SUITE_SLH_DSA_SHA2_192S, FIXTURE_CONSENSUS), 0);
  sign_as(&b, "reject-rotate-consensus-suite-disabled",
          "a rotate to an SLH-DSA-SHA2-192s consensus key (suite 2), which "
          "Testnet 2 does not enable for consensus",
          DEMOS_LEDGER_E_CONSENSUS_SUITE_DISABLED);

  our_validator(&b, DEMOS_LEDGER_ACTION_ROTATE, 0);
  input(&b, DEMOS_LEDGER_SUITE_ML_DSA_65, FIXTURE_OWNER, 543, COIN);
  sign_as(&b, "reject-rotate-with-an-input",
          "a rotate that also spends a unit, signed, with its records",
          DEMOS_LEDGER_E_KIND_INPUTS);

  our_validator(&b, DEMOS_LEDGER_ACTION_ROTATE, 0);
  unit_out(&b, DEMOS_LEDGER_SUITE_ML_DSA_65, 544, COIN);
  sign_as(&b, "reject-rotate-with-an-output",
          "a rotate with a unit output, signed", DEMOS_LEDGER_E_KIND_OUTPUTS);

  v = copy_of(rotate_by_key, "reject-rotate-record-for-another-validator",
              "accept-validator-rotate-by-consensus-key with a record whose "
              "validator ID is another",
              DEMOS_LEDGER_E_AUTH_MISMATCH);
  v->auths[0].id[0] ^= 1;

  v = copy_of(rotate_by_key, "reject-rotate-record-without-consensus-key",
              "accept-validator-rotate-by-consensus-key with a record that "
              "lacks the consensus key",
              DEMOS_LEDGER_E_AUTH_MISMATCH);
  v->auths[0].consensus_public_key = NULL;
  v->auths[0].consensus_public_key_len = 0;

  v = copy_of(rotate_by_key, "reject-rotate-record-without-operator-key",
              "accept-validator-rotate-by-consensus-key with a record that "
              "lacks the operator key",
              DEMOS_LEDGER_E_AUTH_MISMATCH);
  v->auths[0].public_key = NULL;
  v->auths[0].public_key_len = 0;

  v = copy_of(rotate_by_key, "reject-rotate-record-with-an-amount",
              "accept-validator-rotate-by-consensus-key with a record of "
              "amount 1",
              DEMOS_LEDGER_E_AUTH_MISMATCH);
  v->auths[0].amount = 1;

  v = copy_of(rotate_by_key, "reject-rotate-record-key-of-another-length",
              "the record says consensus suite 2, but its key is ML-DSA-65's",
              DEMOS_LEDGER_E_AUTH_MISMATCH);
  v->auths[0].consensus_suite = DEMOS_LEDGER_SUITE_SLH_DSA_SHA2_192S;

  v = copy_of(rotate_by_key, "reject-rotate-record-key-hash-not-the-key",
              "the record's operator key hash is not SHA-512 of its operator "
              "key",
              DEMOS_LEDGER_E_OPENING);
  v->auths[0].commitment[0] ^= 1;

  validator(&b, 0, DEMOS_LEDGER_ACTION_ROTATE, operator_key, consensus_key,
            ml_other, 0);
  {
    uint8_t other_chain[DEMOS_LEDGER_CHAIN_ID_BYTES];
    fixture_chain(1, other_chain);
    demos_ledger_test_validator_id(
        other_chain, operator_key->suite, operator_key->public_key,
        operator_key->public_key_len, b.validator.validator_id);
    memcpy(b.kind_record.id, b.validator.validator_id, HASH);
    memcpy(b.authorizer.current, b.validator.validator_id, HASH);
    memcpy(b.authorizer.previous, b.validator.validator_id, HASH);
  }
  sign_as(&b, "reject-rotate-validator-of-another-chain",
          "the move names the validator ID of this operator key on another "
          "chain; the record agrees, but the operator key does not give that "
          "ID here",
          DEMOS_LEDGER_E_OPENING);

  v = copy_of(rotate_by_key, "reject-rotate-truncated",
              "accept-validator-rotate-by-consensus-key without its last byte",
              DEMOS_LEDGER_E_TRUNCATED);
  v->wire_len--;

  v = copy_of(rotate_by_key, "reject-rotate-trailing-byte",
              "accept-validator-rotate-by-consensus-key with one byte after "
              "its signature",
              DEMOS_LEDGER_E_TRAILING);
  v->wire[v->wire_len++] = 0;

  v = copy_of(rotate_by_key, "reject-rotate-missing-record",
              "accept-validator-rotate-by-consensus-key with no record",
              DEMOS_LEDGER_E_AUTH_COUNT);
  v->n_auths = 0;

  /* retire. */
  our_validator(&b, DEMOS_LEDGER_ACTION_RETIRE, 0);
  struct vector *accept_retire
      = sign_as(&b, "accept-validator-retire",
                "the operator key retires the validator", DEMOS_LEDGER_OK);

  validator(&b, 1, DEMOS_LEDGER_ACTION_RETIRE, operator_key, consensus_key,
            NULL, 0);
  sign_as(&b, "reject-retire-another-chain",
          "a retire signed, with its validator ID, for another chain ID",
          DEMOS_LEDGER_E_CHAIN);

  our_validator(&b, DEMOS_LEDGER_ACTION_RETIRE, 0);
  b.extra_adjust = 1;
  sign_as(&b, "reject-retire-extra-trailing-byte",
          "a signed retire with one byte after the validator ID",
          DEMOS_LEDGER_E_EXTRA_LENGTH);

  our_validator(&b, DEMOS_LEDGER_ACTION_RETIRE, 0);
  b.extra_adjust = -1;
  sign_as(&b, "reject-retire-extra-cut-short",
          "a signed retire whose validator ID is one byte short",
          DEMOS_LEDGER_E_EXTRA_LENGTH);

  our_validator(&b, DEMOS_LEDGER_ACTION_RETIRE, 0);
  b.authorizer.key = consensus_key;
  sign_as(&b, "reject-retire-signed-by-consensus-key",
          "a retire signed by the consensus key with the move context",
          DEMOS_LEDGER_E_SIGNATURE);

  our_validator(&b, DEMOS_LEDGER_ACTION_RETIRE, 0);
  b.authorizer.key = ml_other;
  b.kind_record.public_key = ml_other->public_key;
  b.kind_record.public_key_len = ml_other->public_key_len;
  sign_as(&b, "reject-retire-record-operator-key-not-its-hash",
          "the record names the validator's ID and operator key hash, but "
          "carries the key ml-dsa-65/1, which signs: that key does not hash "
          "to the key hash",
          DEMOS_LEDGER_E_OPENING);

  v = copy_of(accept_retire, "reject-retire-truncated",
              "accept-validator-retire without its last byte",
              DEMOS_LEDGER_E_TRUNCATED);
  v->wire_len--;

  v = copy_of(accept_retire, "reject-retire-signature-bit-flipped",
              "accept-validator-retire with bit 0 of its last byte flipped",
              DEMOS_LEDGER_E_SIGNATURE);
  v->wire[v->wire_len - 1] ^= 1;

  /* Unknown actions. */
  v = copy_of(accept_retire, "reject-validator-unknown-action",
              "accept-validator-retire with action 5",
              DEMOS_LEDGER_E_VALIDATOR_ACTION);
  v->wire[extra_at(accept_retire)] = 5;

  v = copy_of(accept_retire, "reject-validator-action-zero",
              "accept-validator-retire with action 0",
              DEMOS_LEDGER_E_VALIDATOR_ACTION);
  v->wire[extra_at(accept_retire)] = 0;

  our_validator(&b, DEMOS_LEDGER_ACTION_RETIRE, 0);
  b.extra_from = EXTRA_AS_SET;
  b.body.extra = NULL;
  b.body.extra_len = 0;
  sign_as(&b, "reject-validator-no-extra",
          "a signed VALIDATOR move with no extra data, so no action",
          DEMOS_LEDGER_E_EXTRA_LENGTH);

  /* EVIDENCE. */
  our_evidence(&b, DEMOS_LEDGER_EVIDENCE_EQUIVOCATION);
  struct vector *equivocation
      = sign_as(&b, "accept-evidence-equivocation",
                "two headers of author 2 for epoch 5 and round 40, announcing "
                "two payloads, both signed by its consensus key",
                DEMOS_LEDGER_OK);

  our_evidence(&b, DEMOS_LEDGER_EVIDENCE_EXECUTION_CONFLICT);
  struct vector *conflict = sign_as(
      &b, "accept-evidence-execution-conflict",
      "two headers of author 2 in epoch 5, rounds 40 and 41, attesting two "
      "state roots for commit 100",
      DEMOS_LEDGER_OK);

  evidence(&b, 1, DEMOS_LEDGER_EVIDENCE_EQUIVOCATION, consensus_key);
  sign_as(&b, "reject-evidence-another-chain",
          "an equivocation of another chain, in a move for that chain",
          DEMOS_LEDGER_E_CHAIN);

  our_evidence(&b, DEMOS_LEDGER_EVIDENCE_EQUIVOCATION);
  fixture_chain(1, b.evidence.headers[1].chain_id);
  sign_as(&b, "reject-evidence-header-of-another-chain",
          "header b is of another chain", DEMOS_LEDGER_E_EVIDENCE_CHAIN);

  our_evidence(&b, DEMOS_LEDGER_EVIDENCE_EQUIVOCATION);
  b.evidence.headers[1] = b.evidence.headers[0];
  sign_as(&b, "reject-evidence-equal-digests",
          "an equivocation whose two headers are the same header: equal "
          "digests",
          DEMOS_LEDGER_E_EVIDENCE_SAME_HEADER);

  our_evidence(&b, DEMOS_LEDGER_EVIDENCE_EQUIVOCATION);
  b.evidence.headers[1].round = 41;
  sign_as(&b, "reject-evidence-different-rounds",
          "an equivocation whose headers are of rounds 40 and 41",
          DEMOS_LEDGER_E_EVIDENCE_ROUND);

  our_evidence(&b, DEMOS_LEDGER_EVIDENCE_EQUIVOCATION);
  b.evidence.headers[1].author = 3;
  sign_as(&b, "reject-evidence-different-authors",
          "headers of authors 2 and 3, both signed by one key",
          DEMOS_LEDGER_E_EVIDENCE_AUTHOR);

  our_evidence(&b, DEMOS_LEDGER_EVIDENCE_EQUIVOCATION);
  b.evidence.headers[1].epoch = 6;
  sign_as(&b, "reject-evidence-different-epochs", "headers of epochs 5 and 6",
          DEMOS_LEDGER_E_EVIDENCE_AUTHOR);

  our_evidence(&b, DEMOS_LEDGER_EVIDENCE_EXECUTION_CONFLICT);
  memcpy(b.evidence.headers[1].exec, b.evidence.headers[0].exec,
         DEMOS_LEDGER_EXEC_BYTES);
  sign_as(&b, "reject-evidence-execution-equal-exec",
          "an execution conflict whose headers (rounds 40 and 41) attest the "
          "same exec fields",
          DEMOS_LEDGER_E_EVIDENCE_SAME_EXEC);

  our_evidence(&b, DEMOS_LEDGER_EVIDENCE_EXECUTION_CONFLICT);
  put_be(b.evidence.headers[1].exec, 8, 101);
  sign_as(&b, "reject-evidence-execution-another-commit-index",
          "an execution conflict whose headers attest commits 100 and 101",
          DEMOS_LEDGER_E_EVIDENCE_COMMIT_INDEX);

  our_evidence(&b, DEMOS_LEDGER_EVIDENCE_EQUIVOCATION);
  b.evidence.headers[1].payload_digest[0] ^= 1;
  b.evidence.unsigned_header[1] = 1;
  sign_as(&b, "reject-evidence-unsigned-header",
          "header b is its body alone: its length leaves no signature",
          DEMOS_LEDGER_E_EVIDENCE_HEADER);

  our_evidence(&b, DEMOS_LEDGER_EVIDENCE_EQUIVOCATION);
  b.evidence.signers[1] = ml_other;
  sign_as(&b, "reject-evidence-header-signed-by-another-key",
          "header b is signed by ml-dsa-65/1, not the author's key",
          DEMOS_LEDGER_E_SIGNATURE);

  our_evidence(&b, DEMOS_LEDGER_EVIDENCE_EQUIVOCATION);
  b.evidence.contexts[0] = DEMOS_LEDGER_CONTEXT_MOVE;
  sign_as(&b, "reject-evidence-header-move-context",
          "header a is signed with the context string p2party/ledger/v2/move",
          DEMOS_LEDGER_E_SIGNATURE);

  v = copy_of(equivocation, "reject-evidence-second-signature-bit-flipped",
              "accept-evidence-equivocation with bit 0 of header b's last "
              "signature byte flipped",
              DEMOS_LEDGER_E_SIGNATURE);
  v->wire[v->wire_len - 1] ^= 1;

  our_evidence(&b, DEMOS_LEDGER_EVIDENCE_EQUIVOCATION);
  b.evidence.length_adjust[1] = 1;
  sign_as(&b, "reject-evidence-header-length-past-the-extra",
          "len_b is one more than header b's bytes, so it runs past the "
          "extra data and the wire",
          DEMOS_LEDGER_E_EXTRA_LENGTH);

  our_evidence(&b, DEMOS_LEDGER_EVIDENCE_EQUIVOCATION);
  b.evidence.length_adjust[0] = 0x7fffffff;
  sign_as(&b, "reject-evidence-header-length-huge",
          "len_a is 2^31 - 1 more than header a's bytes",
          DEMOS_LEDGER_E_EXTRA_LENGTH);

  our_evidence(&b, DEMOS_LEDGER_EVIDENCE_EQUIVOCATION);
  b.evidence.length_adjust[0] = -1;
  sign_as(&b, "reject-evidence-header-length-short",
          "len_a is one less than header a's bytes: its signature is one "
          "byte short",
          DEMOS_LEDGER_E_EVIDENCE_HEADER);

  v = copy_of(equivocation, "reject-evidence-unknown-kind",
              "accept-evidence-equivocation with evidence kind 3",
              DEMOS_LEDGER_E_EVIDENCE_KIND);
  v->wire[extra_at(equivocation)] = 3;

  our_evidence(&b, DEMOS_LEDGER_EVIDENCE_EQUIVOCATION);
  b.evidence.headers[0].version = 1;
  sign_as(&b, "reject-evidence-header-version",
          "header a is of block version 1", DEMOS_LEDGER_E_EVIDENCE_HEADER);

  our_evidence(&b, DEMOS_LEDGER_EVIDENCE_EQUIVOCATION);
  set_parent(&b.evidence.parents[1][DEMOS_LEDGER_BLOCK_PARENT_BYTES], 4, 39, 1);
  sign_as(&b, "reject-evidence-parents-unsorted",
          "header b's parents are of authors 0, 4, 3 in round 39",
          DEMOS_LEDGER_E_EVIDENCE_HEADER);

  our_evidence(&b, DEMOS_LEDGER_EVIDENCE_EQUIVOCATION);
  set_parent(&b.evidence.parents[1][DEMOS_LEDGER_BLOCK_PARENT_BYTES], 0, 39, 1);
  sign_as(&b, "reject-evidence-parents-repeated",
          "header b names author 0 of round 39 twice as a parent",
          DEMOS_LEDGER_E_EVIDENCE_HEADER);

  our_evidence(&b, DEMOS_LEDGER_EVIDENCE_EQUIVOCATION);
  b.evidence.headers[1].payload_length = DEMOS_LEDGER_MAX_PAYLOAD_BYTES + 1;
  sign_as(&b, "reject-evidence-payload-too-long",
          "header b announces a payload of 1,048,577 bytes",
          DEMOS_LEDGER_E_EVIDENCE_HEADER);

  our_evidence(&b, DEMOS_LEDGER_EVIDENCE_EQUIVOCATION);
  b.evidence.headers[1].move_count = DEMOS_LEDGER_MAX_BLOCK_MOVES + 1;
  sign_as(&b, "reject-evidence-too-many-moves", "header b announces 513 moves",
          DEMOS_LEDGER_E_EVIDENCE_HEADER);

  evidence(&b, 0, DEMOS_LEDGER_EVIDENCE_EQUIVOCATION,
           key(DEMOS_LEDGER_SUITE_ML_DSA_87, FIXTURE_CONSENSUS));
  sign_as(&b, "reject-evidence-header-suite-disabled",
          "an equivocation of ML-DSA-87 headers (suite 3), which Testnet 2 "
          "does not enable for consensus",
          DEMOS_LEDGER_E_CONSENSUS_SUITE_DISABLED);

  v = copy_of(equivocation, "reject-evidence-header-suite-unknown",
              "accept-evidence-equivocation with header a's suite 6",
              DEMOS_LEDGER_E_SUITE_UNKNOWN);
  v->wire[extra_at(equivocation) + 1 + 4 + 43] = 6;

  v = copy_of(equivocation, "reject-evidence-record-of-another-suite",
              "accept-evidence-equivocation with an AUTHOR record of "
              "suite 2",
              DEMOS_LEDGER_E_AUTH_MISMATCH);
  v->auths[0].consensus_suite = DEMOS_LEDGER_SUITE_SLH_DSA_SHA2_192S;

  v = copy_of(equivocation, "reject-evidence-record-with-an-id",
              "accept-evidence-equivocation with an AUTHOR record that names "
              "an ID",
              DEMOS_LEDGER_E_AUTH_MISMATCH);
  v->auths[0].id[63] = 1;

  v = copy_of(equivocation, "reject-evidence-validator-record",
              "accept-evidence-equivocation with the author's VALIDATOR "
              "record in place of an AUTHOR record",
              DEMOS_LEDGER_E_AUTH_MISMATCH);
  fixture_validator_record(&v->auths[0], v->policy.chain_id, operator_key,
                           consensus_key);

  v = copy_of(equivocation, "reject-evidence-record-of-kind-validator",
              "accept-evidence-equivocation whose AUTHOR record says kind 3",
              DEMOS_LEDGER_E_AUTH_MISMATCH);
  v->auths[0].kind = DEMOS_LEDGER_AUTH_VALIDATOR;

  v = copy_of(equivocation, "reject-evidence-record-with-a-suite",
              "accept-evidence-equivocation with an AUTHOR record of suite 1",
              DEMOS_LEDGER_E_AUTH_MISMATCH);
  v->auths[0].suite = DEMOS_LEDGER_SUITE_ML_DSA_65;

  v = copy_of(equivocation, "reject-evidence-record-with-a-commitment",
              "accept-evidence-equivocation with an AUTHOR record that names "
              "a commitment",
              DEMOS_LEDGER_E_AUTH_MISMATCH);
  v->auths[0].commitment[0] = 1;

  v = copy_of(equivocation, "reject-evidence-record-with-an-amount",
              "accept-evidence-equivocation with an AUTHOR record of amount 1",
              DEMOS_LEDGER_E_AUTH_MISMATCH);
  v->auths[0].amount = 1;

  v = copy_of(equivocation, "reject-evidence-record-with-an-operator-key",
              "accept-evidence-equivocation with an AUTHOR record that also "
              "carries a public key",
              DEMOS_LEDGER_E_AUTH_MISMATCH);
  v->auths[0].public_key = operator_key->public_key;
  v->auths[0].public_key_len = operator_key->public_key_len;

  our_evidence(&b, DEMOS_LEDGER_EVIDENCE_EQUIVOCATION);
  b.evidence.headers[1].suite = DEMOS_LEDGER_SUITE_ML_DSA_87;
  b.evidence.signers[1] = key(DEMOS_LEDGER_SUITE_ML_DSA_87, FIXTURE_CONSENSUS);
  b.policy.consensus_suites
      |= DEMOS_LEDGER_SUITE_BIT(DEMOS_LEDGER_SUITE_ML_DSA_87);
  sign_as(&b, "reject-evidence-headers-of-two-suites",
          "header a is of suite 1 and header b, signed by an ML-DSA-87 key, "
          "of suite 3, under a policy that enables both for consensus; the "
          "AUTHOR record is of suite 1",
          DEMOS_LEDGER_E_AUTH_MISMATCH);

  our_evidence(&b, DEMOS_LEDGER_EVIDENCE_EQUIVOCATION);
  b.extra_adjust = 1;
  sign_as(&b, "reject-evidence-extra-trailing-byte",
          "an equivocation with one byte after header b",
          DEMOS_LEDGER_E_EXTRA_LENGTH);

  v = copy_of(equivocation, "reject-evidence-missing-record",
              "accept-evidence-equivocation with no record",
              DEMOS_LEDGER_E_AUTH_COUNT);
  v->n_auths = 0;

  our_evidence(&b, DEMOS_LEDGER_EVIDENCE_EQUIVOCATION);
  input(&b, DEMOS_LEDGER_SUITE_ML_DSA_65, FIXTURE_OWNER, 550, COIN);
  sign_as(&b, "reject-evidence-with-an-input",
          "an EVIDENCE that also spends a unit, signed, with its records",
          DEMOS_LEDGER_E_KIND_INPUTS);

  v = copy_of(conflict, "reject-evidence-signed-by-another-author",
              "accept-evidence-execution-conflict with the AUTHOR record of "
              "another key",
              DEMOS_LEDGER_E_SIGNATURE);
  fixture_author_record(&v->auths[0], ml_other);
}

/* The later fault of a pair, alone in the move b builds now: signed and
 * checked, it must give code. The move is not kept. */
static void
alone_build(struct build *b, const char *name, const int code)
{
  static struct vector temp;

  memset(&temp, 0, sizeof temp);
  snprintf(temp.name, sizeof temp.name, "%s", name);
  sign_into(b, &temp);
  alone(&temp, code);
  free(temp.wire);
}

/* Pairs of faults at the new steps and inside them, as make_pairs builds
 * them: the later fault alone first, then the earlier one added. */
static void
make_kind_pairs(void)
{
  struct build b;
  struct vector *v;
  const demos_ledger_test_key *ml_owner
      = key(DEMOS_LEDGER_SUITE_ML_DSA_65, FIXTURE_OWNER);
  const demos_ledger_test_key *operator_key
      = key(DEMOS_LEDGER_SUITE_ML_DSA_65, FIXTURE_OPERATOR);
  const demos_ledger_test_key *slh_consensus
      = key(DEMOS_LEDGER_SUITE_SLH_DSA_SHA2_192S, FIXTURE_CONSENSUS);

  reclaim(&b, 0, ml_owner, 30, DEMOS_LEDGER_SUITE_ML_DSA_65, 430);
  input(&b, DEMOS_LEDGER_SUITE_ML_DSA_65, FIXTURE_OWNER, 600, COIN);
  v = sign_as(&b, "reject-pair-chain-kind-inputs",
              "two faults: a policy for another chain, and a RECLAIM with an "
              "input; the chain is checked before the kind's counts",
              DEMOS_LEDGER_E_CHAIN);
  alone(v, DEMOS_LEDGER_E_KIND_INPUTS);
  v->policy = fixture_policy(1, TESTNET2);

  reclaim(&b, 0, ml_owner, 31, DEMOS_LEDGER_SUITE_ML_DSA_65, 431);
  unit_out(&b, DEMOS_LEDGER_SUITE_ML_DSA_65, 432, COIN);
  alone_build(&b, "reject-pair-kind-inputs-kind-outputs",
              DEMOS_LEDGER_E_KIND_OUTPUTS);
  input(&b, DEMOS_LEDGER_SUITE_ML_DSA_65, FIXTURE_OWNER, 601, COIN);
  sign_as(&b, "reject-pair-kind-inputs-kind-outputs",
          "two faults: a RECLAIM with an input and an output; the inputs are "
          "counted first",
          DEMOS_LEDGER_E_KIND_INPUTS);

  reclaim(&b, 0, ml_owner, 32, DEMOS_LEDGER_SUITE_ML_DSA_65, 433);
  {
    static struct vector temp;
    memset(&temp, 0, sizeof temp);
    snprintf(temp.name, sizeof temp.name, "%s",
             "reject-pair-kind-outputs-extra");
    sign_into(&b, &temp);
    set_extra_len(&temp, 2787);
    alone(&temp, DEMOS_LEDGER_E_EXTRA);
    free(temp.wire);
  }
  unit_out(&b, DEMOS_LEDGER_SUITE_ML_DSA_65, 434, COIN);
  v = sign_as(&b, "reject-pair-kind-outputs-extra",
              "two faults: a RECLAIM with an output, and extra_len 2,787; the "
              "outputs are counted before the extra data's length",
              DEMOS_LEDGER_E_KIND_OUTPUTS);
  set_extra_len(v, 2787);

  our_validator(&b, DEMOS_LEDGER_ACTION_REGISTER, 602);
  b.body.outputs[0].suite = 6;
  v = sign_as(&b, "reject-pair-extra-validator-suite-unknown",
              "two faults: a register with extra_len 5,450, one more than a "
              "VALIDATOR can hold, and an output to suite 6; the kind's "
              "extra_len is checked before the lists",
              DEMOS_LEDGER_E_EXTRA);
  alone(v, DEMOS_LEDGER_E_SUITE_UNKNOWN);
  set_extra_len(v, 5450);

  our_validator(&b, DEMOS_LEDGER_ACTION_REGISTER, 603);
  v = sign_as(&b, "reject-pair-suite-unknown-validator-action",
              "two faults: the register's output is to suite 6, and its "
              "action byte is 9; the lists come before the extra data",
              DEMOS_LEDGER_E_SUITE_UNKNOWN);
  {
    const size_t suite_at = field_at(v, "suite", 0);
    v->wire[extra_at(v)] = 9;
    alone(v, DEMOS_LEDGER_E_VALIDATOR_ACTION);
    v->wire[suite_at] = 6;
  }

  our_validator(&b, DEMOS_LEDGER_ACTION_REGISTER, 604);
  v = sign_as(&b, "reject-pair-validator-action-truncated",
              "two faults: the register's action byte is 9, and the wire "
              "ends one byte before its operator signature does; the extra "
              "data is decoded before the signatures",
              DEMOS_LEDGER_E_VALIDATOR_ACTION);
  {
    const size_t action_at = extra_at(v);
    v->wire_len--;
    alone(v, DEMOS_LEDGER_E_TRUNCATED);
    v->wire[action_at] = 9;
  }

  validator(&b, 0, DEMOS_LEDGER_ACTION_REGISTER, operator_key, slh_consensus,
            NULL, 605);
  v = sign_as(&b, "reject-pair-receive-suite-consensus-suite",
              "two faults: the register's change goes to suite 3, which "
              "Testnet 2 disables for receiving, and its consensus key is of "
              "suite 2; the outputs' suites come before the extra data's",
              DEMOS_LEDGER_E_RECEIVE_SUITE_DISABLED);
  alone(v, DEMOS_LEDGER_E_CONSENSUS_SUITE_DISABLED);
  v->wire[field_at(v, "suite", 0)] = DEMOS_LEDGER_SUITE_ML_DSA_87;

  our_validator(&b, DEMOS_LEDGER_ACTION_REGISTER, 606);
  b.body.outputs[0].amount = 0;
  alone_build(&b, "reject-pair-consensus-suite-amount", DEMOS_LEDGER_E_AMOUNT);
  validator(&b, 0, DEMOS_LEDGER_ACTION_REGISTER, operator_key, slh_consensus,
            NULL, 606);
  b.body.outputs[0].amount = 0;
  sign_as(&b, "reject-pair-consensus-suite-amount",
          "two faults: the register's consensus key is of suite 2, and its "
          "change is 0 base units; the extra data's suites come before the "
          "amounts",
          DEMOS_LEDGER_E_CONSENSUS_SUITE_DISABLED);

  our_validator(&b, DEMOS_LEDGER_ACTION_ENDPOINT, 607);
  set_endpoint(&b, "http://validator-2.p2party.example");
  alone_build(&b, "reject-pair-expiry-too-far-endpoint",
              DEMOS_LEDGER_E_ENDPOINT);
  b.body.expiry_ms = FIXTURE_NOW_MS + DEMOS_LEDGER_MAX_EXPIRY_MS + 1;
  sign_as(&b, "reject-pair-expiry-too-far-endpoint",
          "two faults: the endpoint action expires 24 hours and 1 ms ahead, "
          "and its endpoint is http://; the expiry comes before the kind's "
          "own rules",
          DEMOS_LEDGER_E_EXPIRY_TOO_FAR);

  our_evidence(&b, DEMOS_LEDGER_EVIDENCE_EQUIVOCATION);
  b.has_kind_record = 0;
  alone_build(&b, "reject-pair-evidence-round-auth-count",
              DEMOS_LEDGER_E_AUTH_COUNT);
  b.evidence.headers[1].round = 41;
  sign_as(&b, "reject-pair-evidence-round-auth-count",
          "two faults: an equivocation over rounds 40 and 41, with no "
          "record; the kind's own rules come before the records",
          DEMOS_LEDGER_E_EVIDENCE_ROUND);

  our_validator(&b, DEMOS_LEDGER_ACTION_RETIRE, 0);
  v = sign_as(&b, "reject-pair-auth-mismatch-record-signature-truncated",
              "two faults: a retire whose record is for another validator, "
              "and whose signature is one byte short; the records come "
              "before the length of a signature a record's suite gives",
              DEMOS_LEDGER_E_AUTH_MISMATCH);
  v->wire_len--;
  alone(v, DEMOS_LEDGER_E_TRUNCATED);
  v->auths[0].id[0] ^= 1;

  our_validator(&b, DEMOS_LEDGER_ACTION_ENDPOINT, 608);
  v = sign_as(&b, "reject-pair-record-signature-truncated-conservation",
              "two faults: the endpoint action's operator signature is one "
              "byte short, and its unit record's amount one more than its "
              "change and fee; the signature's length comes before "
              "conservation",
              DEMOS_LEDGER_E_TRUNCATED);
  v->auths[0].amount += 1;
  alone(v, DEMOS_LEDGER_E_CONSERVATION);
  v->wire_len--;

  our_validator(&b, DEMOS_LEDGER_ACTION_RETIRE, 0);
  v = sign_as(&b, "reject-pair-validator-opening-signature",
              "two faults: the retire's record has a key hash that is not its "
              "operator key's, and its signature a flipped bit; the opening "
              "comes first",
              DEMOS_LEDGER_E_OPENING);
  v->wire[v->wire_len - 1] ^= 1;
  alone(v, DEMOS_LEDGER_E_SIGNATURE);
  v->auths[0].commitment[0] ^= 1;

  our_validator(&b, DEMOS_LEDGER_ACTION_ROTATE, 0);
  b.validator.signer_role = 2;
  alone_build(&b, "reject-pair-in-extra-kind-inputs-signer-role",
              DEMOS_LEDGER_E_SIGNER_ROLE);
  input(&b, DEMOS_LEDGER_SUITE_ML_DSA_65, FIXTURE_OWNER, 609, COIN);
  sign_as(&b, "reject-pair-in-extra-kind-inputs-signer-role",
          "two faults in the extra data's step: a rotate with an input, and "
          "signer_role 2; the action's counts come before its fields",
          DEMOS_LEDGER_E_KIND_INPUTS);

  reclaim(&b, 0, ml_owner, 33, DEMOS_LEDGER_SUITE_ML_DSA_65, 435);
  b.extra_adjust = 1;
  v = sign_as(&b, "reject-pair-in-extra-suite-unknown-extra-length",
              "two faults in the extra data's step: the owner suite is 6, and "
              "a byte follows the destination commitment; the fields are "
              "read in order",
              DEMOS_LEDGER_E_SUITE_UNKNOWN);
  alone(v, DEMOS_LEDGER_E_EXTRA_LENGTH);
  v->wire[DEMOS_LEDGER_HEADER_BYTES + HASH] = 6;

  our_evidence(&b, DEMOS_LEDGER_EVIDENCE_EQUIVOCATION);
  b.evidence.headers[0].version = 1;
  alone_build(&b, "reject-pair-in-extra-evidence-kind-header",
              DEMOS_LEDGER_E_EVIDENCE_HEADER);
  b.evidence.kind = 3;
  sign_as(&b, "reject-pair-in-extra-evidence-kind-header",
          "two faults in the extra data's step: evidence kind 3, and header "
          "a of version 1; the kind is read first",
          DEMOS_LEDGER_E_EVIDENCE_KIND);

  validator(&b, 0, DEMOS_LEDGER_ACTION_REGISTER, operator_key, slh_consensus,
            NULL, 610);
  alone_build(&b, "reject-pair-in-suites-operator-consensus",
              DEMOS_LEDGER_E_CONSENSUS_SUITE_DISABLED);
  validator(&b, 0, DEMOS_LEDGER_ACTION_REGISTER,
            key(DEMOS_LEDGER_SUITE_ML_DSA_87, FIXTURE_OPERATOR), slh_consensus,
            NULL, 610);
  sign_as(&b, "reject-pair-in-suites-operator-consensus",
          "two faults in the extra data's suites: a register's operator key "
          "of suite 3 and its consensus key of suite 2; the operator suite "
          "comes first",
          DEMOS_LEDGER_E_SPEND_SUITE_DISABLED);

  reclaim(&b, 0, ml_owner, 34, DEMOS_LEDGER_SUITE_SLH_DSA_SHAKE_256S, 436);
  alone_build(&b, "reject-pair-in-suites-owner-destination",
              DEMOS_LEDGER_E_RECEIVE_SUITE_DISABLED);
  reclaim(&b, 0, key(DEMOS_LEDGER_SUITE_ML_DSA_87, FIXTURE_OWNER), 34,
          DEMOS_LEDGER_SUITE_SLH_DSA_SHAKE_256S, 436);
  sign_as(&b, "reject-pair-in-suites-owner-destination",
          "two faults in the extra data's suites: a RECLAIM's owner of suite "
          "3 and its destination of suite 4; the owner comes first",
          DEMOS_LEDGER_E_SPEND_SUITE_DISABLED);

  our_validator(&b, DEMOS_LEDGER_ACTION_REGISTER, 611);
  b.validator.commission_bps = DEMOS_LEDGER_MAX_COMMISSION_BPS + 1;
  alone_build(&b, "reject-pair-in-rules-endpoint-commission",
              DEMOS_LEDGER_E_COMMISSION);
  set_endpoint(&b, "https://");
  sign_as(&b, "reject-pair-in-rules-endpoint-commission",
          "two faults in the kind's rules: a register's endpoint has no "
          "host, and its commission is 10,001; the endpoint comes first",
          DEMOS_LEDGER_E_ENDPOINT);

  our_evidence(&b, DEMOS_LEDGER_EVIDENCE_EQUIVOCATION);
  b.evidence.headers[1].author = 3;
  alone_build(&b, "reject-pair-in-rules-evidence-chain-author",
              DEMOS_LEDGER_E_EVIDENCE_AUTHOR);
  fixture_chain(1, b.evidence.headers[1].chain_id);
  sign_as(&b, "reject-pair-in-rules-evidence-chain-author",
          "two faults in the kind's rules: header b is of another chain and "
          "another author; the chains come first",
          DEMOS_LEDGER_E_EVIDENCE_CHAIN);

  our_evidence(&b, DEMOS_LEDGER_EVIDENCE_EQUIVOCATION);
  b.evidence.headers[1].round = 41;
  alone_build(&b, "reject-pair-in-rules-evidence-author-round",
              DEMOS_LEDGER_E_EVIDENCE_ROUND);
  b.evidence.headers[1].author = 3;
  sign_as(&b, "reject-pair-in-rules-evidence-author-round",
          "two faults in the kind's rules: header b is of another author and "
          "another round; the author comes first",
          DEMOS_LEDGER_E_EVIDENCE_AUTHOR);

  our_evidence(&b, DEMOS_LEDGER_EVIDENCE_EXECUTION_CONFLICT);
  memcpy(b.evidence.headers[1].exec, b.evidence.headers[0].exec,
         DEMOS_LEDGER_EXEC_BYTES);
  alone_build(&b, "reject-pair-in-rules-commit-index-same-exec",
              DEMOS_LEDGER_E_EVIDENCE_SAME_EXEC);
  put_be(b.evidence.headers[1].exec, 8, 101);
  sign_as(&b, "reject-pair-in-rules-commit-index-same-exec",
          "two faults in the kind's rules: an execution conflict over "
          "commits 100 and 101 whose other exec fields are equal; the commit "
          "index comes first",
          DEMOS_LEDGER_E_EVIDENCE_COMMIT_INDEX);
}

static void
make_vectors(void)
{
  struct build b;
  struct vector *v;

  /* Accepted moves. */
  simple(&b, DEMOS_LEDGER_SUITE_ML_DSA_65, 1);
  struct vector *ml_dsa = sign_as(
      &b, "accept-ml-dsa-65",
      "ML-DSA-65 spends 10 P2PARTY to a receiver and to its own change, fee "
      "11,188,000 base units, under the Testnet 2 policy",
      DEMOS_LEDGER_OK);

  simple(&b, DEMOS_LEDGER_SUITE_SLH_DSA_SHA2_192S, 2);
  struct vector *slh_dsa
      = sign_as(&b, "accept-slh-dsa-sha2-192s",
                "SLH-DSA-SHA2-192s spends to an ML-DSA-65 receiver and to "
                "its own change, under the Testnet 2 policy",
                DEMOS_LEDGER_OK);

  simple(&b, DEMOS_LEDGER_SUITE_ML_DSA_87, 3);
  b.policy = fixture_policy(0, ALL_SUITES);
  struct vector *ml_dsa_87
      = sign_as(&b, "accept-ml-dsa-87",
                "ML-DSA-87 spends, under a policy that enables suites 1 to 4",
                DEMOS_LEDGER_OK);

  simple(&b, DEMOS_LEDGER_SUITE_SLH_DSA_SHAKE_256S, 4);
  b.policy = fixture_policy(0, ALL_SUITES);
  struct vector *shake = sign_as(
      &b, "accept-slh-dsa-shake-256s",
      "SLH-DSA-SHAKE-256s spends, under a policy that enables suites 1 to 4",
      DEMOS_LEDGER_OK);

  start(&b, 20000000);
  input(&b, DEMOS_LEDGER_SUITE_ML_DSA_65, 0, 5, 20 * COIN);
  unit_out(&b, DEMOS_LEDGER_SUITE_ML_DSA_65, 3, 5 * COIN);
  position_out(&b, DEMOS_LEDGER_SUITE_SLH_DSA_SHA2_192S, 1, 4,
               15 * COIN - 20000000);
  sign_as(&b, "accept-position-output",
          "a unit output and a position output that bonds to a "
          "validator with an SLH-DSA-SHA2-192s return commitment",
          DEMOS_LEDGER_OK);

  start(&b, 0);
  for (uint32_t i = 0; i < 6; i++)
    input(&b, DEMOS_LEDGER_SUITE_ML_DSA_65, i % 2, 10 + i, COIN + 4 * i);
  input(&b, DEMOS_LEDGER_SUITE_SLH_DSA_SHA2_192S, 0, 16, 2 * COIN);
  input(&b, DEMOS_LEDGER_SUITE_SLH_DSA_SHA2_192S, 1, 17, 2 * COIN);
  for (uint32_t o = 0; o < 12; o++)
    unit_out(&b, (uint8_t)(1 + o % 2), 100 + o, COIN / 2);
  for (uint32_t o = 0; o < 4; o++)
    position_out(&b, (uint8_t)(1 + o % 2), 2 + o, 200 + o,
                 (6 * COIN + 60 + 4 * COIN - 12 * (COIN / 2)) / 4);
  sign_as(&b, "accept-most-inputs-and-outputs",
          "8 inputs (six ML-DSA-65, two SLH-DSA-SHA2-192s) and 16 outputs "
          "(12 units, 4 positions), the limits, with no fee",
          DEMOS_LEDGER_OK);

  simple(&b, DEMOS_LEDGER_SUITE_ML_DSA_65, 6);
  b.body.expiry_ms = FIXTURE_NOW_MS;
  sign_as(&b, "accept-expiry-now", "expiry_ms equal to the time of the check",
          DEMOS_LEDGER_OK);

  simple(&b, DEMOS_LEDGER_SUITE_ML_DSA_65, 7);
  b.body.expiry_ms = FIXTURE_NOW_MS + DEMOS_LEDGER_MAX_EXPIRY_MS;
  sign_as(&b, "accept-expiry-24-hours-ahead",
          "expiry_ms exactly 86,400,000 ms after the time of the check",
          DEMOS_LEDGER_OK);

  start(&b, 0);
  input(&b, DEMOS_LEDGER_SUITE_ML_DSA_65, 0, 8, DEMOS_LEDGER_MAX_AMOUNT);
  unit_out(&b, DEMOS_LEDGER_SUITE_ML_DSA_65, 5, DEMOS_LEDGER_MAX_AMOUNT);
  sign_as(&b, "accept-largest-amount",
          "an input and an output of 2^62 base units, the largest amount",
          DEMOS_LEDGER_OK);

  start(&b, 0);
  input(&b, DEMOS_LEDGER_SUITE_ML_DSA_65, 0, 9,
        (UINT64_C(1) << 20) + (UINT64_C(1) << 21));
  unit_out(&b, DEMOS_LEDGER_SUITE_ML_DSA_65, 6, UINT64_C(1) << 20);
  unit_out(&b, DEMOS_LEDGER_SUITE_ML_DSA_65, 7, UINT64_C(1) << 21);
  b.policy.amount_rule = DEMOS_LEDGER_AMOUNT_POWER_OF_TWO;
  sign_as(&b, "accept-amount-rule-power-of-two",
          "outputs of 2^20 and 2^21 under the power-of-two amount rule",
          DEMOS_LEDGER_OK);

  /* The network. */
  simple(&b, DEMOS_LEDGER_SUITE_ML_DSA_65, 20);
  fixture_chain(1, b.body.chain_id);
  for (size_t i = 0; i < b.body.n_inputs; i++)
    fixture_input(&b.body, i, b.signers[i], 20, 10 * COIN, b.commitments[i],
                  &b.auths[i]);
  sign_as(&b, "reject-another-chain-id",
          "a move signed, with its commitment, for another chain ID",
          DEMOS_LEDGER_E_CHAIN);

  simple(&b, DEMOS_LEDGER_SUITE_ML_DSA_65, 21);
  {
    uint8_t other[DEMOS_LEDGER_CHAIN_ID_BYTES];
    fixture_chain(1, other);
    demos_ledger_test_commitment(
        DEMOS_LEDGER_TAG_OWNER, other, DEMOS_LEDGER_SUITE_ML_DSA_65,
        b.body.inputs[0].nonce_hash, b.body.inputs[0].public_key,
        b.body.inputs[0].public_key_len, b.commitments[0]);
    memcpy(b.auths[0].commitment, b.commitments[0], HASH);
  }
  sign_as(&b, "reject-commitment-for-another-chain",
          "the unit's owner commitment was made for another chain ID, so the "
          "key and nonce hash do not open it on this one",
          DEMOS_LEDGER_E_OPENING);

  simple(&b, DEMOS_LEDGER_SUITE_ML_DSA_65, 22);
  {
    static uint8_t other[DEMOS_LEDGER_CHAIN_ID_BYTES];
    fixture_chain(1, other);
    b.options.domain = other;
  }
  sign_as(&b, "reject-statement-for-another-chain",
          "the authorization statement names another chain ID as its domain",
          DEMOS_LEDGER_E_SIGNATURE);

  /* Tags. */
  simple(&b, DEMOS_LEDGER_SUITE_ML_DSA_65, 23);
  b.options.move_id_tag = "p2party/ledger/v2/move-iD";
  sign_as(&b, "reject-flipped-move-id-tag-byte",
          "the signer computed the move ID with one tag byte flipped "
          "(p2party/ledger/v2/move-iD), so the statement names another move",
          DEMOS_LEDGER_E_SIGNATURE);

  simple(&b, DEMOS_LEDGER_SUITE_ML_DSA_65, 24);
  demos_ledger_test_commitment(
      "p2party/ledger/v2/owneR", b.body.chain_id, DEMOS_LEDGER_SUITE_ML_DSA_65,
      b.body.inputs[0].nonce_hash, b.body.inputs[0].public_key,
      b.body.inputs[0].public_key_len, b.commitments[0]);
  memcpy(b.auths[0].commitment, b.commitments[0], HASH);
  sign_as(&b, "reject-flipped-owner-tag-byte",
          "the owner commitment was made with one tag byte flipped "
          "(p2party/ledger/v2/owneR)",
          DEMOS_LEDGER_E_OPENING);

  /* Expiry. */
  simple(&b, DEMOS_LEDGER_SUITE_ML_DSA_65, 25);
  b.body.expiry_ms = 0;
  struct vector *zero_expiry = sign_as(&b, "reject-zero-expiry", "expiry_ms 0",
                                       DEMOS_LEDGER_E_EXPIRY_ZERO);

  simple(&b, DEMOS_LEDGER_SUITE_ML_DSA_65, 26);
  b.body.expiry_ms = FIXTURE_NOW_MS - 1;
  sign_as(&b, "reject-expired", "expiry_ms 1 ms before the time of the check",
          DEMOS_LEDGER_E_EXPIRED);

  simple(&b, DEMOS_LEDGER_SUITE_ML_DSA_65, 27);
  b.body.expiry_ms = FIXTURE_NOW_MS + DEMOS_LEDGER_MAX_EXPIRY_MS + 1;
  struct vector *too_far
      = sign_as(&b, "reject-expiry-more-than-24-hours-ahead",
                "expiry_ms 86,400,001 ms after the time of the check",
                DEMOS_LEDGER_E_EXPIRY_TOO_FAR);

  /* Conservation. */
  simple(&b, DEMOS_LEDGER_SUITE_ML_DSA_65, 28);
  b.body.outputs[1].amount += 1;
  sign_as(&b, "reject-conservation-off-by-one",
          "the outputs and the fee exceed the input by one base unit",
          DEMOS_LEDGER_E_CONSERVATION);

  simple(&b, DEMOS_LEDGER_SUITE_ML_DSA_65, 29);
  b.body.fee -= 1;
  sign_as(&b, "reject-conservation-off-by-one-below",
          "the outputs and the fee fall one base unit short of the input",
          DEMOS_LEDGER_E_CONSERVATION);

  start(&b, 0);
  input(&b, DEMOS_LEDGER_SUITE_ML_DSA_65, 0, 30, DEMOS_LEDGER_MAX_AMOUNT);
  for (uint32_t o = 0; o < 5; o++)
    unit_out(&b, DEMOS_LEDGER_SUITE_ML_DSA_65, 10 + o, DEMOS_LEDGER_MAX_AMOUNT);
  sign_as(&b, "reject-amount-sum-overflows-64-bits",
          "five outputs of 2^62 sum to 2^64 + 2^62; modulo 2^64 that is the "
          "input of 2^62, so only a sum that wraps would balance",
          DEMOS_LEDGER_E_CONSERVATION);

  /* Encoding. */
  v = copy_of(ml_dsa, "reject-trailing-byte",
              "accept-ml-dsa-65 with one byte 0x00 after the last signature",
              DEMOS_LEDGER_E_TRAILING);
  v->wire[v->wire_len++] = 0;

  simple(&b, DEMOS_LEDGER_SUITE_ML_DSA_65, 31);
  {
    static const uint8_t extra[1] = { 0 };
    b.body.extra = extra;
    b.body.extra_len = 1;
  }
  struct vector *non_canonical = sign_as(
      &b, "reject-non-canonical-count",
      "a signed TRANSFER whose extra_len is 1, with one extra byte: a "
      "count the kind fixes at 0",
      DEMOS_LEDGER_E_EXTRA);

  v = copy_of(ml_dsa, "reject-truncated",
              "accept-ml-dsa-65 without its last byte",
              DEMOS_LEDGER_E_TRUNCATED);
  v->wire_len--;

  v = copy_of(ml_dsa, "reject-magic", "the first byte of the magic is 0x51",
              DEMOS_LEDGER_E_MAGIC);
  v->wire[0] = 0x51;

  v = copy_of(ml_dsa, "reject-version", "format version 3",
              DEMOS_LEDGER_E_VERSION);
  v->wire[2] = 3;

  v = copy_of(ml_dsa, "reject-unknown-kind", "kind 10",
              DEMOS_LEDGER_E_KIND_UNKNOWN);
  v->wire[3] = 10;

  v = copy_of(ml_dsa, "reject-disabled-kind",
              "kind ISSUE, which the policy does not enable",
              DEMOS_LEDGER_E_KIND_DISABLED);
  v->wire[3] = DEMOS_LEDGER_KIND_ISSUE;

  v = copy_of(ml_dsa, "reject-unsupported-kind",
              "kind ISSUE under a policy that enables it: this verifier "
              "checks kinds 1 to 4",
              DEMOS_LEDGER_E_KIND_UNSUPPORTED);
  v->wire[3] = DEMOS_LEDGER_KIND_ISSUE;
  v->policy.kinds |= DEMOS_LEDGER_KIND_BIT(DEMOS_LEDGER_KIND_ISSUE);

  v = copy_of(ml_dsa, "reject-extra-too-long", "extra_len 16,385",
              DEMOS_LEDGER_E_EXTRA_TOO_LONG);
  v->wire[54] = (uint8_t)((DEMOS_LEDGER_MAX_EXTRA_BYTES + 1) >> 8);
  v->wire[55] = (uint8_t)(DEMOS_LEDGER_MAX_EXTRA_BYTES + 1);

  struct vector *output_type
      = copy_of(ml_dsa, "reject-output-type", "an output of type 3",
                DEMOS_LEDGER_E_OUTPUT_TYPE);
  output_type->wire[DEMOS_LEDGER_HEADER_BYTES + DEMOS_LEDGER_INPUT_FIXED_BYTES
                    + DEMOS_LEDGER_ML_DSA_65_PUBLIC_KEY_BYTES] = 3;

  /* Signed, so that only a decoder that masks the type's bits accepts it. */
  simple(&b, DEMOS_LEDGER_SUITE_ML_DSA_65, 62);
  b.body.outputs[0].type = DEMOS_LEDGER_OUTPUT_UNIT | 0x80;
  sign_as(&b, "reject-output-type-high-bit",
          "a signed TRANSFER whose first output has type 0x81, a unit's type "
          "with the high bit set",
          DEMOS_LEDGER_E_OUTPUT_TYPE);

  /* Duplicates and counts. */
  start(&b, 0);
  input(&b, DEMOS_LEDGER_SUITE_ML_DSA_65, 0, 32, COIN);
  input(&b, DEMOS_LEDGER_SUITE_ML_DSA_65, 0, 32, COIN);
  unit_out(&b, DEMOS_LEDGER_SUITE_ML_DSA_65, 20, 2 * COIN);
  sign_as(&b, "reject-duplicate-input",
          "the same unit twice, signed twice, with a record for each",
          DEMOS_LEDGER_E_DUPLICATE_INPUT);

  start(&b, 0);
  input(&b, DEMOS_LEDGER_SUITE_ML_DSA_65, 0, 33, 2 * COIN);
  unit_out(&b, DEMOS_LEDGER_SUITE_ML_DSA_65, 21, COIN);
  unit_out(&b, DEMOS_LEDGER_SUITE_ML_DSA_65, 21, COIN);
  sign_as(&b, "reject-duplicate-output-commitment",
          "two outputs to one commitment", DEMOS_LEDGER_E_DUPLICATE_OUTPUT);

  start(&b, 0);
  unit_out(&b, DEMOS_LEDGER_SUITE_ML_DSA_65, 22, COIN);
  struct vector *zero_inputs
      = sign_as(&b, "reject-zero-inputs", "a TRANSFER with no input",
                DEMOS_LEDGER_E_NO_INPUTS);

  start(&b, COIN);
  input(&b, DEMOS_LEDGER_SUITE_ML_DSA_65, 0, 34, COIN);
  struct vector *zero_outputs = sign_as(
      &b, "reject-zero-outputs",
      "a signed TRANSFER with no output whose input pays exactly the fee",
      DEMOS_LEDGER_E_NO_OUTPUTS);

  start(&b, 0);
  for (uint32_t i = 0; i < DEMOS_LEDGER_MAX_INPUTS + 1; i++)
    input(&b, DEMOS_LEDGER_SUITE_ML_DSA_65, 0, 40 + i, COIN);
  unit_out(&b, DEMOS_LEDGER_SUITE_ML_DSA_65, 23, 9 * COIN);
  sign_as(&b, "reject-more-than-8-inputs",
          "9 inputs, each signed and each with a record",
          DEMOS_LEDGER_E_TOO_MANY_INPUTS);

  start(&b, 0);
  input(&b, DEMOS_LEDGER_SUITE_ML_DSA_65, 0, 35, 17 * COIN);
  for (uint32_t o = 0; o < DEMOS_LEDGER_MAX_OUTPUTS + 1; o++)
    unit_out(&b, DEMOS_LEDGER_SUITE_ML_DSA_65, 30 + o, COIN);
  sign_as(&b, "reject-more-than-16-outputs", "17 outputs, signed",
          DEMOS_LEDGER_E_TOO_MANY_OUTPUTS);

  /* Suites. */
  v = copy_of(ml_dsa_87, "reject-disabled-spend-suite",
              "accept-ml-dsa-87 under the Testnet 2 policy, which disables "
              "suite 3",
              DEMOS_LEDGER_E_SPEND_SUITE_DISABLED);
  v->policy = fixture_policy(0, TESTNET2);

  v = copy_of(shake, "reject-disabled-spend-suite-4",
              "accept-slh-dsa-shake-256s under the Testnet 2 policy, which "
              "disables suite 4",
              DEMOS_LEDGER_E_SPEND_SUITE_DISABLED);
  v->policy = fixture_policy(0, TESTNET2);

  start(&b, 0);
  input(&b, DEMOS_LEDGER_SUITE_ML_DSA_65, 0, 36, COIN);
  unit_out(&b, DEMOS_LEDGER_SUITE_SLH_DSA_SHAKE_256S, 24, COIN);
  sign_as(&b, "reject-disabled-receive-suite",
          "an output to suite 4 under the Testnet 2 policy",
          DEMOS_LEDGER_E_RECEIVE_SUITE_DISABLED);

  start(&b, 0);
  input(&b, DEMOS_LEDGER_SUITE_ML_DSA_65, 0, 37, COIN);
  position_out(&b, DEMOS_LEDGER_SUITE_ML_DSA_87, 1, 25, COIN);
  sign_as(&b, "reject-disabled-return-suite",
          "a position whose return suite is 3, under the Testnet 2 policy",
          DEMOS_LEDGER_E_SPEND_SUITE_DISABLED);

  start(&b, 0);
  input(&b, DEMOS_LEDGER_SUITE_ML_DSA_44, 0, 38, COIN);
  unit_out(&b, DEMOS_LEDGER_SUITE_ML_DSA_65, 26, COIN);
  b.policy = fixture_policy(0, ALL_SUITES);
  sign_as(&b, "reject-suite-5-input",
          "an ML-DSA-44 (suite 5) input, signed: suite 5 is never valid in a "
          "move",
          DEMOS_LEDGER_E_SUITE_NOT_LEDGER);

  start(&b, 0);
  input(&b, DEMOS_LEDGER_SUITE_ML_DSA_65, 0, 39, COIN);
  unit_out(&b, DEMOS_LEDGER_SUITE_ML_DSA_44, 27, COIN);
  sign_as(&b, "reject-suite-5-output", "an output to suite 5",
          DEMOS_LEDGER_E_SUITE_NOT_LEDGER);

  start(&b, 0);
  input(&b, DEMOS_LEDGER_SUITE_ML_DSA_65, 0, 50, COIN);
  unit_out(&b, 6, 28, COIN);
  struct vector *unknown_suite
      = sign_as(&b, "reject-unknown-suite", "an output to suite 6",
                DEMOS_LEDGER_E_SUITE_UNKNOWN);

  /* Amounts. */
  start(&b, COIN);
  input(&b, DEMOS_LEDGER_SUITE_ML_DSA_65, 0, 51, COIN);
  unit_out(&b, DEMOS_LEDGER_SUITE_ML_DSA_65, 29, 0);
  sign_as(&b, "reject-zero-amount", "an output of 0 base units",
          DEMOS_LEDGER_E_AMOUNT);

  start(&b, 0);
  input(&b, DEMOS_LEDGER_SUITE_ML_DSA_65, 0, 52, DEMOS_LEDGER_MAX_AMOUNT);
  input(&b, DEMOS_LEDGER_SUITE_ML_DSA_65, 0, 53, 1);
  unit_out(&b, DEMOS_LEDGER_SUITE_ML_DSA_65, 30, DEMOS_LEDGER_MAX_AMOUNT + 1);
  sign_as(&b, "reject-amount-above-2-to-62",
          "an output of 2^62 + 1 base units from inputs that cover it",
          DEMOS_LEDGER_E_AMOUNT);

  start(&b, 0);
  input(&b, DEMOS_LEDGER_SUITE_ML_DSA_65, 0, 54, 2);
  unit_out(&b, DEMOS_LEDGER_SUITE_ML_DSA_65, 31, 2);
  b.policy.amount_rule = DEMOS_LEDGER_AMOUNT_ONE;
  struct vector *rule_one
      = sign_as(&b, "reject-amount-rule-one",
                "an output of 2 under the amount rule ONE (a voting ledger)",
                DEMOS_LEDGER_E_AMOUNT_RULE);

  start(&b, 0);
  input(&b, DEMOS_LEDGER_SUITE_ML_DSA_65, 0, 55, (UINT64_C(1) << 20) + 1);
  unit_out(&b, DEMOS_LEDGER_SUITE_ML_DSA_65, 32, (UINT64_C(1) << 20) + 1);
  b.policy.amount_rule = DEMOS_LEDGER_AMOUNT_POWER_OF_TWO;
  sign_as(&b, "reject-amount-rule-power-of-two",
          "an output of 2^20 + 1 under the power-of-two amount rule",
          DEMOS_LEDGER_E_AMOUNT_RULE);

  /* Records, openings and signatures. */
  v = copy_of(ml_dsa, "reject-record-for-another-unit",
              "accept-ml-dsa-65 with a record whose unit ID is another",
              DEMOS_LEDGER_E_AUTH_MISMATCH);
  v->auths[0].id[0] ^= 1;

  v = copy_of(ml_dsa, "reject-record-with-another-suite",
              "accept-ml-dsa-65 with a record of suite 2",
              DEMOS_LEDGER_E_AUTH_MISMATCH);
  v->auths[0].suite = DEMOS_LEDGER_SUITE_SLH_DSA_SHA2_192S;

  v = copy_of(ml_dsa, "reject-missing-record",
              "accept-ml-dsa-65 with no record", DEMOS_LEDGER_E_AUTH_COUNT);
  v->n_auths = 0;

  v = copy_of(ml_dsa, "reject-record-amount-zero",
              "accept-ml-dsa-65 with a record of amount 0",
              DEMOS_LEDGER_E_AUTH_AMOUNT);
  v->auths[0].amount = 0;

  v = copy_of(ml_dsa, "reject-unit-record-with-a-key",
              "accept-ml-dsa-65 whose unit record also carries the spender's "
              "public key: a unit's key comes from the wire",
              DEMOS_LEDGER_E_AUTH_MISMATCH);
  v->auths[0].public_key = keys[DEMOS_LEDGER_SUITE_ML_DSA_65][0].public_key;
  v->auths[0].public_key_len
      = keys[DEMOS_LEDGER_SUITE_ML_DSA_65][0].public_key_len;

  simple(&b, DEMOS_LEDGER_SUITE_ML_DSA_65, 56);
  {
    static uint8_t other[HASH];
    demos_ledger_decoded d;
    if (demos_ledger_decode(ml_dsa->wire, ml_dsa->wire_len, &d) != 0)
      fail("accept-ml-dsa-65 does not decode");
    const demos_ledger_part body = { ml_dsa->wire, d.body_len };
    demos_ledger_tagged_hash(DEMOS_LEDGER_TAG_MOVE_ID, &body, 1, other);
    b.options.action = other;
  }
  sign_as(&b, "reject-statement-for-another-move",
          "the signature is over the statement of another move "
          "(accept-ml-dsa-65's move ID as the action)",
          DEMOS_LEDGER_E_SIGNATURE);

  simple(&b, DEMOS_LEDGER_SUITE_SLH_DSA_SHA2_192S, 57);
  {
    static uint8_t other[HASH];
    demos_ledger_decoded d;
    if (demos_ledger_decode(slh_dsa->wire, slh_dsa->wire_len, &d) != 0)
      fail("accept-slh-dsa-sha2-192s does not decode");
    const demos_ledger_part body = { slh_dsa->wire, d.body_len };
    demos_ledger_tagged_hash(DEMOS_LEDGER_TAG_MOVE_ID, &body, 1, other);
    b.options.action = other;
  }
  sign_as(&b, "reject-slh-dsa-statement-for-another-move",
          "SLH-DSA-SHA2-192s over the statement of another move",
          DEMOS_LEDGER_E_SIGNATURE);

  simple(&b, DEMOS_LEDGER_SUITE_ML_DSA_65, 58);
  b.signers[0] = &keys[DEMOS_LEDGER_SUITE_ML_DSA_65][0];
  demos_ledger_test_commitment(
      DEMOS_LEDGER_TAG_OWNER, b.body.chain_id, DEMOS_LEDGER_SUITE_ML_DSA_65,
      b.body.inputs[0].nonce_hash,
      keys[DEMOS_LEDGER_SUITE_ML_DSA_65][1].public_key,
      keys[DEMOS_LEDGER_SUITE_ML_DSA_65][1].public_key_len, b.commitments[0]);
  memcpy(b.auths[0].commitment, b.commitments[0], HASH);
  snprintf(b.auth_keys[0], sizeof b.auth_keys[0], "%s/1",
           suite_names[DEMOS_LEDGER_SUITE_ML_DSA_65]);
  sign_as(&b, "reject-commitment-opens-to-another-key",
          "the unit belongs to key ml-dsa-65/1; the move reveals key "
          "ml-dsa-65/0 and is correctly signed by it",
          DEMOS_LEDGER_E_OPENING);

  simple(&b, DEMOS_LEDGER_SUITE_ML_DSA_65, 59);
  b.options.context = "p2party/consensus/v2/block";
  sign_as(&b, "reject-wrong-context-string",
          "the right statement and key, signed with the context string "
          "p2party/consensus/v2/block",
          DEMOS_LEDGER_E_SIGNATURE);

  simple(&b, DEMOS_LEDGER_SUITE_ML_DSA_65, 60);
  b.options.context = "";
  sign_as(&b, "reject-empty-context-string",
          "the right statement and key, signed with an empty context string",
          DEMOS_LEDGER_E_SIGNATURE);

  simple(&b, DEMOS_LEDGER_SUITE_SLH_DSA_SHA2_192S, 61);
  b.options.context = "p2party/consensus/v2/block";
  sign_as(&b, "reject-slh-dsa-wrong-context-string",
          "SLH-DSA-SHA2-192s: the right statement and key, signed with the "
          "context string p2party/consensus/v2/block",
          DEMOS_LEDGER_E_SIGNATURE);

  v = copy_of(ml_dsa, "reject-signature-bit-flipped",
              "accept-ml-dsa-65 with bit 0 of its last signature byte flipped",
              DEMOS_LEDGER_E_SIGNATURE);
  v->wire[v->wire_len - 1] ^= 1;

  v = copy_of(ml_dsa, "reject-public-key-bit-flipped",
              "accept-ml-dsa-65 with bit 0 of its first public key byte "
              "flipped",
              DEMOS_LEDGER_E_OPENING);
  v->wire[DEMOS_LEDGER_HEADER_BYTES + DEMOS_LEDGER_INPUT_FIXED_BYTES] ^= 1;

  /* The policy. */
  v = copy_of(ml_dsa, "reject-invalid-policy",
              "accept-ml-dsa-65 under a policy that enables suite 5",
              DEMOS_LEDGER_E_POLICY);
  v->policy.spend_suites
      |= DEMOS_LEDGER_SUITE_BIT(DEMOS_LEDGER_SUITE_ML_DSA_44);

  make_pairs(ml_dsa, ml_dsa_87, zero_inputs, zero_outputs, non_canonical,
             unknown_suite, output_type, zero_expiry, too_far, rule_one);
  make_kind_vectors();
  make_kind_pairs();
}

/* Runs every vector through the verifier, with an exact-size copy of its
 * wire, and keeps the result. */
static void
check_vectors(void)
{
  for (size_t i = 0; i < n_vectors; i++)
  {
    struct vector *v = &vectors[i];
    uint8_t *copy = malloc(v->wire_len ? v->wire_len : 1);

    if (copy == NULL) fail("out of memory");
    memcpy(copy, v->wire, v->wire_len);
    const int got = demos_ledger_check_move(
        &v->policy, v->n_auths ? v->auths : NULL, v->n_auths, copy, v->wire_len,
        v->now_ms, &v->result);
    free(copy);
    if (got != v->expect)
      fail("%s: expected %s, the verifier says %s", v->name,
           code_name(v->expect), code_name(got));
  }
}

/* The text of the file, built in memory. */
struct text
{
  char *bytes;
  size_t len, capacity;
};

static struct text out;

static void
emit(const char *format, ...)
{
  va_list args;

  for (;;)
  {
    va_start(args, format);
    const int n
        = vsnprintf(out.bytes ? &out.bytes[out.len] : NULL,
                    out.bytes ? out.capacity - out.len : 0, format, args);
    va_end(args);
    if (n < 0) fail("formatting failed");
    if (out.bytes != NULL && (size_t)n < out.capacity - out.len)
    {
      out.len += (size_t)n;
      return;
    }
    const size_t capacity = (out.capacity + (size_t)n + 1) * 2;
    char *grown = realloc(out.bytes, capacity);
    if (grown == NULL) fail("out of memory");
    out.bytes = grown;
    out.capacity = capacity;
  }
}

static void
emit_hex(const uint8_t *bytes, const size_t len)
{
  emit("\"");
  for (size_t i = 0; i < len; i++)
    emit("%02x", bytes[i]);
  emit("\"");
}

static void
emit_u64(const uint64_t value)
{
  emit("\"%llu\"", (unsigned long long)value);
}

static void
emit_vector(const struct vector *v, const int last)
{
  emit("    {\n      \"name\": \"%s\",\n", v->name);
  emit("      \"description\": \"%s\",\n", v->description);
  emit("      \"policy\": {\"chain_id\": ");
  emit_hex(v->policy.chain_id, sizeof v->policy.chain_id);
  emit(", \"spend_suites\": %u, \"receive_suites\": %u, "
       "\"consensus_suites\": %u, \"kinds\": %u, \"amount_rule\": %u, "
       "\"max_expiry_ms\": ",
       (unsigned)v->policy.spend_suites, (unsigned)v->policy.receive_suites,
       (unsigned)v->policy.consensus_suites, (unsigned)v->policy.kinds,
       (unsigned)v->policy.amount_rule);
  emit_u64(v->policy.max_expiry_ms);
  emit("},\n      \"now_ms\": ");
  emit_u64(v->now_ms);
  emit(",\n      \"auths\": [");
  for (size_t i = 0; i < v->n_auths; i++)
  {
    const demos_ledger_auth *a = &v->auths[i];
    emit("%s\n        {\"kind\": %u, \"id\": ", i ? "," : "",
         (unsigned)a->kind);
    emit_hex(a->id, HASH);
    emit(", \"amount\": ");
    emit_u64(a->amount);
    emit(", \"suite\": %u, \"commitment\": ", (unsigned)a->suite);
    emit_hex(a->commitment, HASH);
    emit(", \"public_key\": ");
    emit_hex(a->public_key, a->public_key_len);
    emit(", \"consensus_suite\": %u, \"consensus_public_key\": ",
         (unsigned)a->consensus_suite);
    emit_hex(a->consensus_public_key, a->consensus_public_key_len);
    emit(", \"key\": \"%s\", \"unit\": %u}", v->auth_keys[i],
         (unsigned)v->auth_units[i]);
  }
  emit("%s],\n      \"wire\": ", v->n_auths ? "\n      " : "");
  emit_hex(v->wire, v->wire_len);
  emit(",\n      \"expect\": \"%s\",\n      \"code\": %d",
       v->expect == 0 ? "accept" : code_name(v->expect), v->expect);
  if (v->expect == 0)
  {
    const demos_ledger_result *r = &v->result;
    emit(",\n      \"result\": {\"kind\": %u, \"move_id\": ",
         (unsigned)r->kind);
    emit_hex(r->move_id, HASH);
    emit(", \"witness_hash\": ");
    emit_hex(r->witness_hash, HASH);
    emit(", \"expiry_ms\": ");
    emit_u64(r->expiry_ms);
    emit(", \"fee\": ");
    emit_u64(r->fee);
    emit(", \"body_len\": %zu, \"input_ids\": [", r->body_len);
    for (size_t i = 0; i < r->n_inputs; i++)
    {
      emit(i ? ", " : "");
      emit_hex(r->input_ids[i], HASH);
    }
    emit("], \"outputs\": [");
    for (size_t o = 0; o < r->n_outputs; o++)
    {
      const demos_ledger_output *x = &r->outputs[o];
      emit("%s\n        {\"type\": %u, \"suite\": %u, \"commitment\": ",
           o ? "," : "", (unsigned)x->type, (unsigned)x->suite);
      emit_hex(x->commitment, HASH);
      emit(", \"target\": ");
      emit_hex(x->target, HASH);
      emit(", \"amount\": ");
      emit_u64(x->amount);
      emit(", \"id\": ");
      emit_hex(x->id, HASH);
      emit("}");
    }
    emit("]}");
  }
  emit("\n    }%s\n", last ? "" : ",");
}

static void
emit_file(void)
{
  uint8_t chain[DEMOS_LEDGER_CHAIN_ID_BYTES];

  emit("{\n  \"format\": \"P2PARTY ledger move format v2: known-answer "
       "vectors written by ledger/vectors/generate.c\",\n");
  emit("  \"derivation\": \"fixture_bytes(label, i) has byte j equal to byte "
       "j mod 64 of SHA-512(ASCII label || u32 i || u32 floor(j / 64)). Key "
       "seeds are fixture_bytes(key, 16 * suite + index); unit IDs "
       "fixture_bytes(unit, u); nonces fixture_bytes(nonce, u), 32 bytes, "
       "and each input reveals SHA-512(nonce); receiver commitments "
       "fixture_bytes(receiver, r); validator targets fixture_bytes("
       "validator, v); chain IDs fixture_bytes(chain, c), 32 bytes. A "
       "position p has the ID fixture_bytes(position, p) and the owner "
       "nonce fixture_bytes(position nonce, p), 32 bytes. Key index 0 of a "
       "suite owns units and positions, 1 is another owner, 2 a "
       "validator's operator key and 3 its consensus key. Block headers "
       "take their parent digests from fixture_bytes(block, i), payload "
       "digests from fixture_bytes(payload, i), state and log roots from "
       "fixture_bytes(state root, s) and fixture_bytes(log root, s), fresh "
       "roots from fixture_bytes(fresh root, i). Signing is deterministic: "
       "ML-DSA with rnd = 0^32, SLH-DSA with opt_rand = PK.seed, in pure "
       "mode with the context string p2party/ledger/v2/move, or "
       "p2party/consensus/v2/rotate for a rotate of signer_role 0, or "
       "p2party/consensus/v2/block over TH(p2party/consensus/v2/block, "
       "header body) for a block header.\",\n");
  emit("  \"chains\": [");
  for (uint32_t c = 0; c < 2; c++)
  {
    fixture_chain(c, chain);
    emit(c ? ", " : "");
    emit_hex(chain, sizeof chain);
  }
  emit("],\n  \"keys\": [");
  for (uint8_t s = 1; s <= DEMOS_LEDGER_SUITES; s++)
    for (uint32_t k = 0; k < FIXTURE_KEYS_PER_SUITE; k++)
    {
      emit("%s\n    {\"name\": \"%s/%u\", \"suite\": %u, \"seed\": ",
           s == 1 && k == 0 ? "" : ",", suite_names[s], (unsigned)k,
           (unsigned)s);
      emit_hex(seeds[s][k], demos_ledger_test_seed_bytes(s));
      emit(", \"public_key\": ");
      emit_hex(keys[s][k].public_key, keys[s][k].public_key_len);
      emit("}");
    }
  emit("\n  ],\n  \"vectors\": [\n");
  for (size_t i = 0; i < n_vectors; i++)
    emit_vector(&vectors[i], i + 1 == n_vectors);
  emit("  ]\n}\n");
}

int
main(int argc, char **argv)
{
  if (!(argc == 1 || (argc == 3 && strcmp(argv[1], "--check") == 0)))
  {
    fprintf(stderr, "usage: %s [--check FILE]\n", argv[0]);
    return 2;
  }

  for (uint8_t s = 1; s <= DEMOS_LEDGER_SUITES; s++)
    for (uint32_t k = 0; k < FIXTURE_KEYS_PER_SUITE; k++)
      if (!fixture_key(s, k, &keys[s][k], seeds[s][k]))
        fail("cannot make key %s/%u", suite_names[s], (unsigned)k);

  make_vectors();
  check_vectors();
  emit_file();

  int status = 0;
  if (argc == 1)
    status = fwrite(out.bytes, 1, out.len, stdout) == out.len ? 0 : 1;
  else
  {
    size_t len = 0;
    char *committed = test_read_file(argv[2], &len);
    if (committed == NULL || len != out.len
        || memcmp(committed, out.bytes, len) != 0)
    {
      fprintf(stderr,
              "FAIL: %s is not what the signer and the verifier produce "
              "now (%zu bytes there, %zu generated)\n",
              argv[2], len, out.len);
      status = 1;
    }
    else
      printf("PASS: %s is reproduced byte for byte: %zu vectors, %zu bytes\n",
             argv[2], n_vectors, out.len);
    free(committed);
  }

  for (size_t i = 0; i < n_vectors; i++)
    free(vectors[i].wire);
  for (uint8_t s = 1; s <= DEMOS_LEDGER_SUITES; s++)
    for (uint32_t k = 0; k < FIXTURE_KEYS_PER_SUITE; k++)
      demos_ledger_test_key_free(&keys[s][k]);
  free(out.bytes);
  return status;
}
