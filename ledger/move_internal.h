#ifndef DEMOS_LEDGER_MOVE_INTERNAL_H
#define DEMOS_LEDGER_MOVE_INTERNAL_H

/* Helpers of the verifier (move.c and the kind_*.c files) for each other
 * and for the test signer, the tests and the fuzz harness, which link the
 * static verifier library. They have hidden visibility, so the shared
 * library does not export them. */

#include "../include/demos_ledger.h"

/* One row of the suite registry (Appendix C). */
typedef struct
{
  const char *algorithm;
  uint16_t public_key_bytes;
  uint16_t signature_bytes;
  uint8_t in_moves; /* 1 if a move may use it */
} demos_ledger_suite_info;

/* The suite's row, or NULL for an unknown suite. */
const demos_ledger_suite_info *demos_ledger_suite(uint8_t suite);

/* 0 if a move may use the suite, else DEMOS_LEDGER_E_SUITE_UNKNOWN or
 * DEMOS_LEDGER_E_SUITE_NOT_LEDGER. */
int demos_ledger_suite_in_moves(uint8_t suite);

/* 1 if a policy's suite mask holds the suite. */
int demos_ledger_suite_allowed(uint32_t mask, uint8_t suite);

/* The input and output counts a VALIDATOR action allows, or NULL for an
 * unknown action. */
typedef struct
{
  uint8_t min_inputs, max_inputs, min_outputs, max_outputs;
} demos_ledger_action_rule;

const demos_ledger_action_rule *demos_ledger_action(uint8_t action);

/* A move decoded without a policy; every pointer points into the wire. */
typedef struct
{
  const uint8_t *unit_id;
  uint8_t suite;
  const uint8_t *nonce_hash;
  const uint8_t *public_key;
  size_t public_key_len;
  const uint8_t *signature;
  size_t signature_len;
} demos_ledger_decoded_input;

typedef struct
{
  uint8_t type;
  uint8_t suite;
  const uint8_t *commitment;
  const uint8_t *target; /* NULL for a unit */
  uint64_t amount;
} demos_ledger_decoded_output;

/* RECLAIM's extra data. */
typedef struct
{
  const uint8_t *position_id;
  uint8_t owner_suite;
  const uint8_t *owner_nonce_hash;
  const uint8_t *owner_public_key;
  size_t owner_public_key_len;
  uint8_t dest_suite;
  const uint8_t *dest_commitment;
} demos_ledger_decoded_reclaim;

/* A VALIDATOR move's extra data; the fields its action does not have are
 * zero and NULL. */
typedef struct
{
  uint8_t action;
  const uint8_t *validator_id; /* rotate, endpoint, retire */
  uint8_t operator_suite;      /* register */
  const uint8_t *operator_public_key;
  size_t operator_public_key_len;
  uint32_t for_epoch;      /* register, rotate */
  uint8_t consensus_suite; /* register, rotate */
  const uint8_t *consensus_public_key;
  size_t consensus_public_key_len;
  const uint8_t *endpoint; /* register, endpoint */
  size_t endpoint_len;
  uint16_t commission_bps; /* register */
  uint8_t signer_role;     /* rotate */
} demos_ledger_decoded_validator;

/* The exec attestation of a block header: commit index 8 || height 8 ||
 * state root 64 || log root 64 || next committee 64. */
#define DEMOS_LEDGER_EXEC_BYTES (8 + 8 + 3 * DEMOS_LEDGER_HASH_BYTES)

/* A block header of an EVIDENCE move. */
typedef struct
{
  const uint8_t *body;
  size_t body_len;
  const uint8_t *signature;
  size_t signature_len;
  const uint8_t *chain_id;
  uint32_t epoch;
  uint32_t round;
  uint16_t author;
  uint8_t suite;
  uint64_t time_ms;
  size_t n_parents;
  const uint8_t *parents; /* n_parents * DEMOS_LEDGER_BLOCK_PARENT_BYTES */
  uint32_t payload_length;
  const uint8_t *payload_digest;
  uint16_t move_count;
  const uint8_t *exec; /* DEMOS_LEDGER_EXEC_BYTES */
  uint64_t commit_index;
  const uint8_t *fresh_root;
  uint16_t fresh_count;
} demos_ledger_decoded_header;

typedef struct
{
  uint8_t kind;
  demos_ledger_decoded_header headers[2];
} demos_ledger_decoded_evidence;

typedef struct
{
  uint8_t kind;
  const uint8_t *chain_id;
  uint64_t expiry_ms;
  uint64_t fee;
  size_t n_inputs;
  size_t n_outputs;
  size_t extra_len;
  demos_ledger_decoded_input inputs[DEMOS_LEDGER_MAX_INPUTS];
  demos_ledger_decoded_output outputs[DEMOS_LEDGER_MAX_OUTPUTS];
  const uint8_t *extra;
  demos_ledger_decoded_reclaim reclaim;
  demos_ledger_decoded_validator validator;
  demos_ledger_decoded_evidence evidence;
  /* The kind's own authorizer, after the inputs: has_authorizer is 1 for
   * RECLAIM and every VALIDATOR action. Its suite is in the wire for
   * RECLAIM and a register (authorizer_suite); for a rotate, an endpoint
   * and a retire it is in the record, authorizer_suite is 0, and the
   * signature is the rest of the wire, whatever its length. */
  int has_authorizer;
  uint8_t authorizer_suite;
  const uint8_t *authorizer_signature;
  size_t authorizer_signature_len;
  size_t body_len;
  const uint8_t *witness;
  size_t witness_len;
} demos_ledger_decoded;

/* Decodes a wire of at most DEMOS_LEDGER_MAX_WIRE_BYTES as
 * demos_ledger_check_move does before it looks at the policy: the header,
 * the kind's count and extra rules, the lists, the kind's extra data and
 * the witness, then trailing bytes. Returns 0 or the first DEMOS_LEDGER_E_*
 * code. */
int demos_ledger_decode(const uint8_t *wire, size_t len,
                        demos_ledger_decoded *out);

/* TH(tag, parts[0] || ... || parts[n - 1]) with libdemos's tagged hash. */
typedef struct
{
  const uint8_t *data;
  size_t len;
} demos_ledger_part;

void demos_ledger_tagged_hash(const char *tag, const demos_ledger_part *parts,
                              size_t n, uint8_t out[DEMOS_LEDGER_HASH_BYTES]);

/* SHA-512 of a public value, with the verifier's libsodium. */
void demos_ledger_sha512(const uint8_t *data, size_t len,
                         uint8_t out[DEMOS_LEDGER_HASH_BYTES]);

/* An authorizer's statement (see demos_ledger.h), built by libdemos's
 * ownership-proof statement function. */
void demos_ledger_statement(const uint8_t chain_id[DEMOS_LEDGER_CHAIN_ID_BYTES],
                            uint8_t suite,
                            const uint8_t current[DEMOS_LEDGER_HASH_BYTES],
                            const uint8_t previous[DEMOS_LEDGER_HASH_BYTES],
                            const uint8_t action[DEMOS_LEDGER_HASH_BYTES],
                            uint64_t expiry_ms,
                            uint8_t out[DEMOS_LEDGER_HASH_BYTES]);

/* TH("p2party/ledger/v2/validator-id", chain ID || u8 suite || key hash). */
void
demos_ledger_validator_id(const uint8_t chain_id[DEMOS_LEDGER_CHAIN_ID_BYTES],
                          uint8_t suite,
                          const uint8_t key_hash[DEMOS_LEDGER_HASH_BYTES],
                          uint8_t out[DEMOS_LEDGER_HASH_BYTES]);

/* Verifies a signature over a 64-byte message in the pure mode of FIPS 204
 * or 205 with a context string: 0, DEMOS_LEDGER_E_SIGNATURE, or
 * DEMOS_LEDGER_E_PROVIDER for a local fault. The suite is one a move may
 * use and the key its length. The thread's OpenSSL error queue is left as
 * it was. */
int demos_ledger_verify(uint8_t suite, const uint8_t *public_key,
                        size_t public_key_len, const char *context,
                        const uint8_t message[DEMOS_LEDGER_HASH_BYTES],
                        const uint8_t *signature, size_t signature_len);

/* Generic verification also accepts FIPS context octets containing zero. */
int demos_ledger_verify_context(uint8_t suite, const uint8_t *public_key,
                                size_t public_key_len, const uint8_t *context,
                                size_t context_len,
                                const uint8_t message[DEMOS_LEDGER_HASH_BYTES],
                                const uint8_t *signature, size_t signature_len);

/* The wire, or a part of it, consumed from the front. demos_ledger_take
 * returns the next n bytes, or NULL and consumes nothing when fewer than n
 * are left. */
typedef struct
{
  const uint8_t *next;
  size_t left;
} demos_ledger_reader;

static inline const uint8_t *
demos_ledger_take(demos_ledger_reader *r, const size_t n)
{
  if (n > r->left) return NULL;

  const uint8_t *bytes = r->next;
  r->next += n;
  r->left -= n;
  return bytes;
}

/* An n-byte big-endian number, n at most 8. */
static inline uint64_t
demos_ledger_load(const uint8_t *in, const size_t n)
{
  uint64_t value = 0;
  for (size_t i = 0; i < n; i++)
    value = (value << 8) | in[i];

  return value;
}

/* 1 if the n bytes are all zero. */
static inline int
demos_ledger_all_zero(const uint8_t *bytes, const size_t n)
{
  uint8_t any = 0;
  for (size_t i = 0; i < n; i++)
    any |= bytes[i];
  return any == 0;
}

/* The record helpers every kind shares (step 32). demos_ledger_no_keys: 1
 * if the record holds neither key. demos_ledger_key_of_suite: 1 if a key is
 * present and of the suite's length, for a suite a move may use. */
int demos_ledger_no_keys(const demos_ledger_auth *auth);
int demos_ledger_key_of_suite(uint8_t suite, const uint8_t *key, size_t len);

/* The kinds' own code, one file each (kind_reclaim.c, kind_validator.c,
 * kind_evidence.c), called by move.c at the steps of the check order:
 *
 *   decode     step 18: the extra data (d->extra, d->extra_len) into d,
 *              and the kind's authorizer;
 *   suites     step 23: the extra data's suites against the policy;
 *   rules      step 30: the kind's own rules;
 *   record     step 32: the kind's record, the last one;
 *   signer     step 33: the suite, key and context string of the signer
 *              a record gives;
 *   opening    step 35: the kind's record against the wire;
 *   signature  step 36: the kind's own signatures.
 *
 * Each returns 0 or the step's DEMOS_LEDGER_E_* code. */
int demos_ledger_reclaim_decode(demos_ledger_decoded *d);
int demos_ledger_reclaim_suites(const demos_ledger_policy *p,
                                const demos_ledger_decoded *d);
int demos_ledger_reclaim_record(const demos_ledger_decoded *d,
                                const demos_ledger_auth *auth);
int demos_ledger_reclaim_opening(const demos_ledger_decoded *d,
                                 const demos_ledger_auth *auth);
int
demos_ledger_reclaim_signature(const demos_ledger_decoded *d,
                               const demos_ledger_auth *auth,
                               const uint8_t move_id[DEMOS_LEDGER_HASH_BYTES]);

int demos_ledger_validator_decode(demos_ledger_decoded *d);
int demos_ledger_validator_suites(const demos_ledger_policy *p,
                                  const demos_ledger_decoded *d);
int demos_ledger_validator_rules(const demos_ledger_decoded *d);
/* 1 if the action takes a validator record: rotate, endpoint, retire. */
int demos_ledger_validator_takes_record(const demos_ledger_decoded *d);
int demos_ledger_validator_record(const demos_ledger_decoded *d,
                                  const demos_ledger_auth *auth);
void demos_ledger_validator_signer(const demos_ledger_decoded *d,
                                   const demos_ledger_auth *auth,
                                   uint8_t *suite, const uint8_t **public_key,
                                   size_t *public_key_len,
                                   const char **context);
int demos_ledger_validator_opening(const demos_ledger_decoded *d,
                                   const demos_ledger_auth *auth);
int demos_ledger_validator_signature(
    const demos_ledger_decoded *d, const demos_ledger_auth *auth,
    const uint8_t move_id[DEMOS_LEDGER_HASH_BYTES]);
/* 1 if an endpoint follows the byte rules of demos_ledger.h. */
int demos_ledger_endpoint_valid(const uint8_t *endpoint, size_t len);

int demos_ledger_evidence_decode(demos_ledger_decoded *d);
int demos_ledger_evidence_suites(const demos_ledger_policy *p,
                                 const demos_ledger_decoded *d);
int demos_ledger_evidence_rules(const demos_ledger_decoded *d);
int demos_ledger_evidence_record(const demos_ledger_decoded *d,
                                 const demos_ledger_auth *auth);
int demos_ledger_evidence_signature(const demos_ledger_decoded *d,
                                    const demos_ledger_auth *auth);

#endif
