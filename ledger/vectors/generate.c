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

struct vector
{
  char name[64];
  const char *description;
  demos_ledger_policy policy;
  uint64_t now_ms;
  size_t n_auths;
  demos_ledger_auth auths[DEMOS_LEDGER_TEST_MAX_INPUTS];
  char auth_keys[DEMOS_LEDGER_TEST_MAX_INPUTS][32];
  uint32_t auth_units[DEMOS_LEDGER_TEST_MAX_INPUTS];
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

/* A move under construction. */
struct build
{
  demos_ledger_test_body body;
  const demos_ledger_test_key *signers[DEMOS_LEDGER_TEST_MAX_INPUTS];
  uint8_t commitments[DEMOS_LEDGER_TEST_MAX_INPUTS][HASH];
  demos_ledger_auth auths[DEMOS_LEDGER_TEST_MAX_INPUTS];
  char auth_keys[DEMOS_LEDGER_TEST_MAX_INPUTS][32];
  uint32_t auth_units[DEMOS_LEDGER_TEST_MAX_INPUTS];
  demos_ledger_test_sign_options options;
  demos_ledger_policy policy;
  uint64_t now_ms;
};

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

/* Signs the move and records it as a vector. */
static struct vector *
sign_as(struct build *b, const char *name, const char *description,
        const int expect)
{
  struct vector *v = next_vector(name, description, expect);
  uint8_t *wire = malloc(CAPACITY);

  if (wire == NULL) fail("out of memory");
  const size_t len = demos_ledger_test_sign_move(
      &b->body, b->signers, (const uint8_t (*)[HASH])b->commitments,
      &b->options, wire, CAPACITY);
  if (len == 0) fail("%s: the signer failed", name);

  v->wire = wire;
  v->wire_len = len;
  v->policy = b->policy;
  v->now_ms = b->now_ms;
  v->n_auths = b->body.n_inputs;
  memcpy(v->auths, b->auths, sizeof v->auths);
  memcpy(v->auth_keys, b->auth_keys, sizeof v->auth_keys);
  memcpy(v->auth_units, b->auth_units, sizeof v->auth_units);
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
  const uint32_t reclaim = DEMOS_LEDGER_KIND_BIT(DEMOS_LEDGER_KIND_RECLAIM);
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
              "two faults: extra_len 16,385, and kind RECLAIM, which the "
              "policy does not enable; the counts and extra_len are checked "
              "before the policy's kinds",
              DEMOS_LEDGER_E_EXTRA_TOO_LONG);
  v->wire[3] = DEMOS_LEDGER_KIND_RECLAIM;
  alone(v, DEMOS_LEDGER_E_KIND_DISABLED);
  set_extra_len(v, DEMOS_LEDGER_MAX_EXTRA_BYTES + 1);

  v = copy_of(ml_dsa, "reject-pair-kind-disabled-kind-unsupported",
              "two faults: kind RECLAIM is not enabled, and this verifier "
              "does not check it; the policy's kinds are checked first",
              DEMOS_LEDGER_E_KIND_DISABLED);
  v->wire[3] = DEMOS_LEDGER_KIND_RECLAIM;
  v->policy.kinds |= reclaim;
  alone(v, DEMOS_LEDGER_E_KIND_UNSUPPORTED);
  v->policy.kinds &= ~reclaim;

  v = copy_of(ml_dsa, "reject-pair-kind-unsupported-chain",
              "two faults: kind RECLAIM, enabled but not checked here, and a "
              "policy for another chain; the kind is checked first",
              DEMOS_LEDGER_E_KIND_UNSUPPORTED);
  v->policy = fixture_policy(1, TESTNET2);
  alone(v, DEMOS_LEDGER_E_CHAIN);
  v->wire[3] = DEMOS_LEDGER_KIND_RECLAIM;
  v->policy.kinds |= reclaim;

  v = copy_of(ml_dsa, "reject-pair-kind-disabled-chain",
              "two faults: kind RECLAIM, which the policy does not enable, and "
              "a policy for another chain; the kind is checked first",
              DEMOS_LEDGER_E_KIND_DISABLED);
  v->policy = fixture_policy(1, TESTNET2);
  alone(v, DEMOS_LEDGER_E_CHAIN);
  v->wire[3] = DEMOS_LEDGER_KIND_RECLAIM;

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
              "kind RECLAIM, which the policy does not enable",
              DEMOS_LEDGER_E_KIND_DISABLED);
  v->wire[3] = DEMOS_LEDGER_KIND_RECLAIM;

  v = copy_of(ml_dsa, "reject-unsupported-kind",
              "kind RECLAIM under a policy that enables it: this verifier "
              "checks TRANSFER only",
              DEMOS_LEDGER_E_KIND_UNSUPPORTED);
  v->wire[3] = DEMOS_LEDGER_KIND_RECLAIM;
  v->policy.kinds |= DEMOS_LEDGER_KIND_BIT(DEMOS_LEDGER_KIND_RECLAIM);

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
  emit(", \"spend_suites\": %u, \"receive_suites\": %u, \"kinds\": %u, "
       "\"amount_rule\": %u, \"max_expiry_ms\": ",
       (unsigned)v->policy.spend_suites, (unsigned)v->policy.receive_suites,
       (unsigned)v->policy.kinds, (unsigned)v->policy.amount_rule);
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
       "validator, v); chain IDs fixture_bytes(chain, c), 32 bytes. Signing "
       "is deterministic: ML-DSA with rnd = 0^32, SLH-DSA with opt_rand = "
       "PK.seed, in pure mode with the context string "
       "p2party/ledger/v2/move.\",\n");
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
