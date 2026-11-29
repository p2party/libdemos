#ifndef DEMOS_LEDGER_H
#define DEMOS_LEDGER_H

/* The P2PARTY ledger's move format, version 2, and its stateless verifier.
 *
 * demos_ledger_check_move decides everything that follows from a move's
 * bytes and the records the caller supplies for its authorizers: the
 * encoding, the network, the kind, the suites, the amounts, conservation,
 * the expiry bound, each authorizer's opening and each signature. It checks
 * the kinds TRANSFER, RECLAIM, VALIDATOR and EVIDENCE. Everything that
 * needs ledger state stays with the caller: whether the inputs, the
 * position, the validator or the epoch exist and are current, whether a
 * commitment was used before, bonds, the evidence window and whether the
 * evidence's author was a committee member, "once per validator per
 * epoch", and every fee rule.
 *
 * All integers on the wire are unsigned and big-endian. TH(tag, m) is
 * SHA-512(u8 len(tag) || tag || m), the tagged hash of libdemos.
 *
 * Body (DEMOS_LEDGER_HEADER_BYTES = 56 bytes, then the lists):
 *
 *   offset  size  field
 *        0     2  magic 0x50 0x4c ("PL")
 *        2     1  format version, 2
 *        3     1  kind (DEMOS_LEDGER_KIND_*)
 *        4    32  chain ID
 *       36     8  expiry_ms: consensus time in milliseconds
 *       44     8  fee in base units
 *       52     1  n_in, 0 to 8
 *       53     1  n_out, 0 to 16
 *       54     2  extra_len, 0 to 16,384
 *       56        n_in inputs:  unit ID 64 || suite 1 || SHA-512(nonce) 64
 *                               || public key (the suite's length)
 *                 n_out outputs: unit     0x01 || suite 1 || commitment 64
 *                                                || amount 8          (74)
 *                                position 0x02 || target 64 || return suite
 *                                         1 || return commitment 64
 *                                         || amount 8                 (138)
 *                 extra_len bytes of kind-specific data, below
 *
 * Witness: one signature per authorizer, each its suite's length, with no
 * length prefix: the inputs' in input order, then the kind's own
 * authorizer's, if it has one. The wire is body || witness, at most
 * DEMOS_LEDGER_MAX_WIRE_BYTES. Nothing may follow the witness.
 *
 * Kinds, each with its inputs and outputs, its extra data and the
 * authorizer that signs after the inputs (pk(s) is suite s's public key
 * length):
 *
 *   TRANSFER   1 to 8 inputs, 1 to 16 outputs, no extra data, no other
 *              authorizer. The inputs' amounts equal the outputs' plus the
 *              fee.
 *   RECLAIM    no input or output. extra: position ID 64 || owner suite 1
 *              || SHA-512(owner nonce) 64 || owner public key pk(owner
 *              suite) || destination suite 1 || destination commitment 64.
 *              Authorizer: the position's owner, whose key opens the
 *              position's return commitment.
 *   VALIDATOR  extra: action 1, then the action's fields:
 *              1 register  1 to 8 inputs, 0 to 16 outputs. operator suite 1
 *                          || operator public key pk(operator suite) ||
 *                          for_epoch 4 || consensus suite 1 || consensus
 *                          public key pk(consensus suite) || endpoint_len 1
 *                          || endpoint || commission_bps 2. Authorizer: the
 *                          operator key, revealed here.
 *              2 rotate    no input or output. validator ID 64 ||
 *                          signer_role 1 || for_epoch 4 || consensus suite
 *                          1 || consensus public key. Authorizer: role 0
 *                          the validator's current consensus key, role 1
 *                          its operator key, both from its record.
 *              3 endpoint  1 to 8 inputs, 0 to 16 outputs. validator ID 64
 *                          || endpoint_len 1 || endpoint. Authorizer: the
 *                          operator key, from the validator's record.
 *              4 retire    no input or output. validator ID 64.
 *                          Authorizer: the operator key, from the record.
 *              A register's or endpoint action's inputs' amounts equal its
 *              outputs' plus the fee.
 *   EVIDENCE   no input or output, no authorizer. extra: evidence kind 1 (1
 *              equivocation, 2 execution conflict) || len_a 4 || header a
 *              || len_b 4 || header b, each header its body and then its
 *              signature, exactly len bytes.
 *   ISSUE, VOTE, OPEN, COMMIT, REVEAL (5 to 9) are not checked here.
 *
 * A block header body (Appendix A.2 of the ledger design; 398 bytes and 70
 * per parent):
 *
 *   version 1 (2) || chain ID 32 || epoch 4 || round 4 || author 2 || suite
 *   1 || time_ms 8 || n_parents 2 || n_parents * (author 2 || round 4 ||
 *   digest 64), sorted by (round, author) with no two equal || payload
 *   length 4 (at most 1,048,576) || payload digest 64 || move count 2 (at
 *   most 512) || exec: commit index 8 || height 8 || state root 64 || log
 *   root 64 || next committee 64 || fresh root 64 || fresh count 2
 *
 * Its signature is Sign(consensus key, TH("p2party/consensus/v2/block",
 * body)) with the context string "p2party/consensus/v2/block"; its
 * digest TH("p2party/consensus/v2/block-id", body) covers the body only,
 * so two headers have different digests exactly when their bodies differ.
 * Evidence is an equivocation when both headers are of this chain, one
 * author in one epoch and one round, with different digests; an execution
 * conflict when both are of this chain, one author in one epoch, with
 * equal exec commit indexes and another exec field different.
 *
 * An endpoint (DEMOS_LEDGER_MAX_ENDPOINT_BYTES at most) is exactly what
 * these byte rules allow: every byte is printable ASCII other than the
 * space (0x21 to 0x7e); it starts with the eight bytes "https://"; it
 * holds no '#' (no fragment); and its authority, the bytes after "https://"
 * up to the first '/', '?' or its end, holds no '@' (no user
 * information), is not empty and does not start with ':', so a host is
 * present. A commission is at most DEMOS_LEDGER_MAX_COMMISSION_BPS; whether
 * a network requires another value (Testnet 2: 0) is the state layer's
 * rule.
 *
 * Identifiers:
 *   move ID        TH("p2party/ledger/v2/move-id", body)
 *   witness hash   TH("p2party/ledger/v2/witness", witness)
 *   output ID      TH("p2party/ledger/v2/output-id", move ID || u16 index),
 *                  one index space for units and positions
 *   owner          TH("p2party/ledger/v2/owner", chain ID || u8 suite
 *                     || SHA-512(nonce) || SHA-512(public key))
 *   validator ID   TH("p2party/ledger/v2/validator-id", chain ID || u8
 *                     operator suite || SHA-512(operator public key))
 *
 * Authorization statement of each authorizer: libdemos's ownership-proof
 * statement, built by the same function as generate_proof's,
 *
 *   TH("demos/proof/v2", u8 2 || chain ID || u8 suite || current
 *      || previous || u64 1 || move ID || u64 expiry_ms)
 *
 * (version 2, domain = chain ID, one identity, action = the move ID,
 * expiry = expiry_ms), where suite is the signing key's suite and:
 *
 *   authorizer                current                  previous
 *   an input                  the unit's owner         the unit ID
 *                             commitment (its record)
 *   RECLAIM's owner           the position's return    the position ID
 *                             commitment (its record)
 *   register's operator       the validator ID, from   64 zero bytes
 *                             the extra data
 *   rotate, endpoint, retire  the validator ID         the validator ID
 *
 * Each signature is Sign(key, statement) in the pure signing mode of FIPS
 * 204 or 205 with the context string "p2party/ledger/v2/move", except a
 * rotate's of signer_role 0, which the consensus key makes with the
 * context string "p2party/consensus/v2/rotate", so that a consensus key
 * never signs the move context. */

#ifndef DEMOS_LEDGER_PUBLIC
#if defined _WIN32 || defined __CYGWIN__
#if defined DEMOS_LEDGER_STATIC
#define DEMOS_LEDGER_PUBLIC
#elif defined DEMOS_LEDGER_BUILDING
#define DEMOS_LEDGER_PUBLIC __declspec(dllexport)
#else
#define DEMOS_LEDGER_PUBLIC __declspec(dllimport)
#endif
#elif defined __GNUC__ || defined __clang__
#define DEMOS_LEDGER_PUBLIC __attribute__((visibility("default")))
#else
#define DEMOS_LEDGER_PUBLIC
#endif
#endif

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C"
{
#endif

/* Format. */
#define DEMOS_LEDGER_MAGIC_0 0x50
#define DEMOS_LEDGER_MAGIC_1 0x4c
#define DEMOS_LEDGER_FORMAT_VERSION 2
#define DEMOS_LEDGER_CHAIN_ID_BYTES 32
#define DEMOS_LEDGER_HASH_BYTES 64
#define DEMOS_LEDGER_HEADER_BYTES 56
#define DEMOS_LEDGER_INPUT_FIXED_BYTES 129
#define DEMOS_LEDGER_UNIT_OUTPUT_BYTES 74
#define DEMOS_LEDGER_POSITION_OUTPUT_BYTES 138

/* Limits (decision D-10 and Appendix A.1 of the ledger design). */
#define DEMOS_LEDGER_MAX_INPUTS 8
#define DEMOS_LEDGER_MAX_OUTPUTS 16
#define DEMOS_LEDGER_MAX_EXTRA_BYTES 16384
#define DEMOS_LEDGER_MAX_WIRE_BYTES 131072
/* Every amount is 1 to 2^62 base units; sums are exact (no wrap-around). */
#define DEMOS_LEDGER_MAX_AMOUNT (UINT64_C(1) << 62)
/* A move expires at most 24 hours after the time it is checked at. */
#define DEMOS_LEDGER_MAX_EXPIRY_MS UINT64_C(86400000)
/* A validator's endpoint, its commission (basis points), and a block
 * header (Appendix A.2): its version, its fixed bytes, the bytes of each
 * parent, and the largest payload and move count it may announce. */
#define DEMOS_LEDGER_MAX_ENDPOINT_BYTES 200
#define DEMOS_LEDGER_MAX_COMMISSION_BPS 10000
#define DEMOS_LEDGER_BLOCK_VERSION 2
#define DEMOS_LEDGER_BLOCK_HEADER_FIXED_BYTES 398
#define DEMOS_LEDGER_BLOCK_PARENT_BYTES 70
#define DEMOS_LEDGER_MAX_PAYLOAD_BYTES 1048576
#define DEMOS_LEDGER_MAX_BLOCK_MOVES 512

/* Output types. */
#define DEMOS_LEDGER_OUTPUT_UNIT 1
#define DEMOS_LEDGER_OUTPUT_POSITION 2

/* Kinds (Appendix B). This verifier checks kinds 1 to 4. */
#define DEMOS_LEDGER_KIND_TRANSFER 1
#define DEMOS_LEDGER_KIND_RECLAIM 2
#define DEMOS_LEDGER_KIND_VALIDATOR 3
#define DEMOS_LEDGER_KIND_EVIDENCE 4
#define DEMOS_LEDGER_KIND_ISSUE 5
#define DEMOS_LEDGER_KIND_VOTE 6
#define DEMOS_LEDGER_KIND_OPEN 7
#define DEMOS_LEDGER_KIND_COMMIT 8
#define DEMOS_LEDGER_KIND_REVEAL 9
#define DEMOS_LEDGER_KINDS 9
#define DEMOS_LEDGER_KIND_BIT(kind) (UINT32_C(1) << ((kind) - 1))

/* A VALIDATOR move's action, its first extra byte; a rotate's signer_role;
 * an EVIDENCE move's evidence kind. */
#define DEMOS_LEDGER_ACTION_REGISTER 1
#define DEMOS_LEDGER_ACTION_ROTATE 2
#define DEMOS_LEDGER_ACTION_ENDPOINT 3
#define DEMOS_LEDGER_ACTION_RETIRE 4
#define DEMOS_LEDGER_ACTIONS 4
#define DEMOS_LEDGER_SIGNER_CONSENSUS_KEY 0
#define DEMOS_LEDGER_SIGNER_OPERATOR_KEY 1
#define DEMOS_LEDGER_EVIDENCE_EQUIVOCATION 1
#define DEMOS_LEDGER_EVIDENCE_EXECUTION_CONFLICT 2

/* Signature suites (Appendix C): FIPS 204 ML-DSA and FIPS 205 SLH-DSA, with
 * their public key and signature lengths. Suites 1 to 4 may appear in a
 * move; a policy enables them for spending, for receiving and for
 * consensus keys. Suite 5 is for relay quotes and evidence only and is
 * never valid in a move. */
#define DEMOS_LEDGER_SUITE_ML_DSA_65 1
#define DEMOS_LEDGER_SUITE_SLH_DSA_SHA2_192S 2
#define DEMOS_LEDGER_SUITE_ML_DSA_87 3
#define DEMOS_LEDGER_SUITE_SLH_DSA_SHAKE_256S 4
#define DEMOS_LEDGER_SUITE_ML_DSA_44 5
#define DEMOS_LEDGER_SUITES 5
#define DEMOS_LEDGER_SUITE_BIT(suite) (UINT32_C(1) << ((suite) - 1))

#define DEMOS_LEDGER_ML_DSA_65_PUBLIC_KEY_BYTES 1952
#define DEMOS_LEDGER_ML_DSA_65_SIGNATURE_BYTES 3309
#define DEMOS_LEDGER_SLH_DSA_SHA2_192S_PUBLIC_KEY_BYTES 48
#define DEMOS_LEDGER_SLH_DSA_SHA2_192S_SIGNATURE_BYTES 16224
#define DEMOS_LEDGER_ML_DSA_87_PUBLIC_KEY_BYTES 2592
#define DEMOS_LEDGER_ML_DSA_87_SIGNATURE_BYTES 4627
#define DEMOS_LEDGER_SLH_DSA_SHAKE_256S_PUBLIC_KEY_BYTES 64
#define DEMOS_LEDGER_SLH_DSA_SHAKE_256S_SIGNATURE_BYTES 29792
#define DEMOS_LEDGER_ML_DSA_44_PUBLIC_KEY_BYTES 1312
#define DEMOS_LEDGER_ML_DSA_44_SIGNATURE_BYTES 2420
/* Their algorithm names in OpenSSL 3.5 and later. */
#define DEMOS_LEDGER_ML_DSA_65_ALGORITHM "ML-DSA-65"
#define DEMOS_LEDGER_SLH_DSA_SHA2_192S_ALGORITHM "SLH-DSA-SHA2-192s"
#define DEMOS_LEDGER_ML_DSA_87_ALGORITHM "ML-DSA-87"
#define DEMOS_LEDGER_SLH_DSA_SHAKE_256S_ALGORITHM "SLH-DSA-SHAKE-256s"
#define DEMOS_LEDGER_ML_DSA_44_ALGORITHM "ML-DSA-44"
#define DEMOS_LEDGER_MAX_PUBLIC_KEY_BYTES 2592
#define DEMOS_LEDGER_MAX_SIGNATURE_BYTES 29792

/* The suites a policy may enable (1 to 4), and Testnet 2's policy: suites 1
 * and 2 for spending and receiving, suite 1 for consensus keys, 3 and 4
 * known and disabled, and the kinds TRANSFER, RECLAIM, VALIDATOR and
 * EVIDENCE. */
#define DEMOS_LEDGER_MOVE_SUITES                                               \
  (DEMOS_LEDGER_SUITE_BIT(1) | DEMOS_LEDGER_SUITE_BIT(2)                       \
   | DEMOS_LEDGER_SUITE_BIT(3) | DEMOS_LEDGER_SUITE_BIT(4))
#define DEMOS_LEDGER_TESTNET2_SPEND_SUITES                                     \
  (DEMOS_LEDGER_SUITE_BIT(DEMOS_LEDGER_SUITE_ML_DSA_65)                        \
   | DEMOS_LEDGER_SUITE_BIT(DEMOS_LEDGER_SUITE_SLH_DSA_SHA2_192S))
#define DEMOS_LEDGER_TESTNET2_RECEIVE_SUITES DEMOS_LEDGER_TESTNET2_SPEND_SUITES
#define DEMOS_LEDGER_TESTNET2_CONSENSUS_SUITES                                 \
  DEMOS_LEDGER_SUITE_BIT(DEMOS_LEDGER_SUITE_ML_DSA_65)
#define DEMOS_LEDGER_TESTNET2_KINDS                                            \
  (DEMOS_LEDGER_KIND_BIT(DEMOS_LEDGER_KIND_TRANSFER)                           \
   | DEMOS_LEDGER_KIND_BIT(DEMOS_LEDGER_KIND_RECLAIM)                          \
   | DEMOS_LEDGER_KIND_BIT(DEMOS_LEDGER_KIND_VALIDATOR)                        \
   | DEMOS_LEDGER_KIND_BIT(DEMOS_LEDGER_KIND_EVIDENCE))

/* Amount rules: any amount (a currency), powers of two only, or exactly 1
 * (a voting ledger). The rule applies to every output amount. */
#define DEMOS_LEDGER_AMOUNT_ANY 0
#define DEMOS_LEDGER_AMOUNT_POWER_OF_TWO 1
#define DEMOS_LEDGER_AMOUNT_ONE 2

/* Tags of the tagged hashes, the statement's tag and version, and the FIPS
 * 204/205 context strings of a move signature, a consensus key's rotation
 * and a block header (Appendix B). A header's digest, block-id, is named
 * for the documentation: the verifier compares the two bodies, which the
 * digest covers exactly. */
#define DEMOS_LEDGER_TAG_MOVE_ID "p2party/ledger/v2/move-id"
#define DEMOS_LEDGER_TAG_WITNESS "p2party/ledger/v2/witness"
#define DEMOS_LEDGER_TAG_OUTPUT_ID "p2party/ledger/v2/output-id"
#define DEMOS_LEDGER_TAG_OWNER "p2party/ledger/v2/owner"
#define DEMOS_LEDGER_TAG_VALIDATOR_ID "p2party/ledger/v2/validator-id"
#define DEMOS_LEDGER_TAG_BLOCK "p2party/consensus/v2/block"
#define DEMOS_LEDGER_TAG_BLOCK_ID "p2party/consensus/v2/block-id"
#define DEMOS_LEDGER_TAG_RULES "p2party/native/v2/rules"
#define DEMOS_LEDGER_STATEMENT_TAG "demos/proof/v2"
#define DEMOS_LEDGER_STATEMENT_VERSION 2
#define DEMOS_LEDGER_STATEMENT_IDENTITIES 1
#define DEMOS_LEDGER_CONTEXT_MOVE "p2party/ledger/v2/move"
#define DEMOS_LEDGER_CONTEXT_ROTATE "p2party/consensus/v2/rotate"
#define DEMOS_LEDGER_CONTEXT_BLOCK "p2party/consensus/v2/block"

/* Named in the rules digest; it changes whenever a check changes without a
 * constant changing. */
#define DEMOS_LEDGER_RULES_VERSION "libdemos ledger rules 2"

  /* The network's policy, as pinned in its genesis. Masks hold
   * DEMOS_LEDGER_SUITE_BIT and DEMOS_LEDGER_KIND_BIT bits. A valid policy
   * enables only suites 1 to 4 (DEMOS_LEDGER_MOVE_SUITES) in each suite mask
   * and kinds 1 to 9, names a known amount rule, and has a max_expiry_ms of
   * 1 to DEMOS_LEDGER_MAX_EXPIRY_MS. An encoding of the policy (a genesis,
   * the worker's frame) places consensus_suites after receive_suites, in
   * this order. */
  typedef struct
  {
    uint8_t chain_id[DEMOS_LEDGER_CHAIN_ID_BYTES];
    /* Input suites, position return suites, RECLAIM's owner suite and a
     * register's operator suite: the keys that sign the move context. */
    uint32_t spend_suites;
    /* Unit output suites and RECLAIM's destination suite. */
    uint32_t receive_suites;
    /* The consensus key a register or rotate names, and an EVIDENCE
     * header's suite. */
    uint32_t consensus_suites;
    uint32_t kinds;
    uint8_t amount_rule;
    uint64_t max_expiry_ms;
  } demos_ledger_policy;

/* Record kinds of a demos_ledger_auth. A move takes one UNIT record per
 * input, in input order, then the record of its kind: RECLAIM one
 * POSITION record; a rotate, endpoint or retire one VALIDATOR record;
 * EVIDENCE one AUTHOR record; TRANSFER and register none. */
#define DEMOS_LEDGER_AUTH_UNIT 1
#define DEMOS_LEDGER_AUTH_POSITION 2
#define DEMOS_LEDGER_AUTH_VALIDATOR 3
#define DEMOS_LEDGER_AUTH_AUTHOR 4

  /* What the caller's state says about one authorizer. A field a record
   * kind does not name below is 0 (an array all zero, a key NULL with
   * length 0).
   *
   *   UNIT       id: the unit ID; amount: its amount, 1 to 2^62; suite and
   *              commitment: its owner suite and owner commitment.
   *   POSITION   id: the position ID; amount: its amount, 1 to 2^62;
   *              suite and commitment: its return suite and return
   *              commitment.
   *   VALIDATOR  id: the validator ID; suite: its operator suite;
   *              commitment: SHA-512 of its operator public key, as the
   *              state holds it; public_key: the operator public key;
   *              consensus_suite and consensus_public_key: its current
   *              consensus key. Every one is present, whichever key signs.
   *              The operator key is bound to the ID (step 35); the
   *              consensus key is the state's word, used only by a rotate
   *              of signer_role 0, and elsewhere checked for its length
   *              only.
   *   AUTHOR     consensus_suite and consensus_public_key: the consensus
   *              key of the author of an EVIDENCE move's headers, in their
   *              epoch.
   *
   * The keys are the caller's: those of a validator are registered on
   * chain rather than revealed in the wire. A unit's or a position's key is
   * revealed in the wire, so its record holds none. In an encoding of a
   * record (the worker's frame) the fields come in this order. */
  typedef struct
  {
    uint8_t kind;
    uint8_t id[DEMOS_LEDGER_HASH_BYTES];
    uint64_t amount;
    uint8_t suite;
    uint8_t commitment[DEMOS_LEDGER_HASH_BYTES];
    const uint8_t *public_key;
    size_t public_key_len;
    uint8_t consensus_suite;
    const uint8_t *consensus_public_key;
    size_t consensus_public_key_len;
  } demos_ledger_auth;

  /* One output of an accepted move. For a unit, suite and commitment are the
   * new owner's and target is all zero; for a position, suite and
   * commitment are the return suite and commitment and target is the
   * validator it bonds to. id is its output ID. */
  typedef struct
  {
    uint8_t type;
    uint8_t suite;
    uint8_t commitment[DEMOS_LEDGER_HASH_BYTES];
    uint8_t target[DEMOS_LEDGER_HASH_BYTES];
    uint64_t amount;
    uint8_t id[DEMOS_LEDGER_HASH_BYTES];
  } demos_ledger_output;

  /* What the state layer needs from an accepted move; nothing in it is
   * secret. The whole structure is zeroed on every return, then filled only
   * on success. */
  typedef struct
  {
    uint8_t kind;
    uint8_t move_id[DEMOS_LEDGER_HASH_BYTES];
    uint8_t witness_hash[DEMOS_LEDGER_HASH_BYTES];
    uint64_t expiry_ms;
    uint64_t fee;
    size_t body_len;
    size_t n_inputs;
    uint8_t input_ids[DEMOS_LEDGER_MAX_INPUTS][DEMOS_LEDGER_HASH_BYTES];
    size_t n_outputs;
    demos_ledger_output outputs[DEMOS_LEDGER_MAX_OUTPUTS];
  } demos_ledger_result;

  /* Results of demos_ledger_check_move: 0 when the move is accepted,
   * otherwise one of these. Every code but DEMOS_LEDGER_E_PROVIDER rejects
   * the move; DEMOS_LEDGER_E_PROVIDER is a local fault (OpenSSL could not
   * fetch an algorithm, import a key or allocate), which a caller must
   * never treat as a rejection. */
  enum
  {
    DEMOS_LEDGER_OK = 0,
    DEMOS_LEDGER_E_ARGUMENT = -1, /* a NULL pointer where data is needed */
    DEMOS_LEDGER_E_POLICY = -2,   /* the policy is not a valid policy */
    DEMOS_LEDGER_E_SIZE = -3,     /* the wire is longer than 131,072 bytes */
    /* The wire ends inside a field, or the last signature, whose suite a
     * record gives, is shorter than that suite's. */
    DEMOS_LEDGER_E_TRUNCATED = -4,
    /* Bytes follow the last signature. */
    DEMOS_LEDGER_E_TRAILING = -5,
    DEMOS_LEDGER_E_MAGIC = -6,
    DEMOS_LEDGER_E_VERSION = -7,
    DEMOS_LEDGER_E_KIND_UNKNOWN = -8,      /* kind 0 or above 9 */
    DEMOS_LEDGER_E_KIND_DISABLED = -9,     /* not in the policy's kinds */
    DEMOS_LEDGER_E_KIND_UNSUPPORTED = -10, /* kinds 5 to 9, not checked */
    DEMOS_LEDGER_E_CHAIN = -11,            /* another chain ID */
    DEMOS_LEDGER_E_TOO_MANY_INPUTS = -12,  /* n_in above 8 */
    DEMOS_LEDGER_E_TOO_MANY_OUTPUTS = -13, /* n_out above 16 */
    DEMOS_LEDGER_E_EXTRA_TOO_LONG = -14,   /* extra_len above 16,384 */
    /* Fewer inputs than the kind or the action needs: none in a TRANSFER,
     * a register or an endpoint action. */
    DEMOS_LEDGER_E_NO_INPUTS = -15,
    DEMOS_LEDGER_E_NO_OUTPUTS = -16, /* a TRANSFER with n_out = 0 */
    /* extra_len above the most the kind's extra data can hold: 0 for a
     * TRANSFER. */
    DEMOS_LEDGER_E_EXTRA = -17,
    DEMOS_LEDGER_E_SUITE_UNKNOWN = -18,    /* suite 0 or above 5 */
    DEMOS_LEDGER_E_SUITE_NOT_LEDGER = -19, /* suite 5 in a move */
    DEMOS_LEDGER_E_SPEND_SUITE_DISABLED = -20,
    DEMOS_LEDGER_E_RECEIVE_SUITE_DISABLED = -21,
    DEMOS_LEDGER_E_OUTPUT_TYPE = -22, /* an output type other than 1 or 2 */
    DEMOS_LEDGER_E_AMOUNT = -23,      /* an output amount of 0 or above 2^62 */
    DEMOS_LEDGER_E_AMOUNT_RULE = -24, /* an amount the policy's rule forbids */
    DEMOS_LEDGER_E_DUPLICATE_INPUT = -25,  /* one unit ID twice */
    DEMOS_LEDGER_E_DUPLICATE_OUTPUT = -26, /* one output commitment twice */
    DEMOS_LEDGER_E_EXPIRY_ZERO = -27,
    DEMOS_LEDGER_E_EXPIRED = -28,        /* expiry_ms before now_ms */
    DEMOS_LEDGER_E_EXPIRY_TOO_FAR = -29, /* after now_ms + max_expiry_ms */
    /* n_auths is not the number of records the move takes. */
    DEMOS_LEDGER_E_AUTH_COUNT = -30,
    /* A record of another kind, or for another unit, position or
     * validator, or of another suite than the wire's; or one with a field
     * its kind does not use, or without one it needs (see
     * demos_ledger_auth). */
    DEMOS_LEDGER_E_AUTH_MISMATCH = -31,
    /* A unit's or a position's record amount of 0 or above 2^62. */
    DEMOS_LEDGER_E_AUTH_AMOUNT = -32,
    DEMOS_LEDGER_E_CONSERVATION = -33, /* inputs != outputs + fee */
    /* A revealed key and nonce hash do not open their record's commitment,
     * or a validator record's operator key does not hash to its key hash,
     * or that hash and its suite do not give its validator ID. */
    DEMOS_LEDGER_E_OPENING = -34,
    DEMOS_LEDGER_E_SIGNATURE = -35,
    DEMOS_LEDGER_E_PROVIDER = -36,
    /* More inputs (outputs) than the kind or the action allows: none in a
     * RECLAIM, an EVIDENCE, a rotate or a retire. */
    DEMOS_LEDGER_E_KIND_INPUTS = -37,
    DEMOS_LEDGER_E_KIND_OUTPUTS = -38,
    /* The kind's extra data is not exactly its fields: one is cut short by
     * extra_len, a header length runs past it, or bytes follow the last
     * field. */
    DEMOS_LEDGER_E_EXTRA_LENGTH = -39,
    DEMOS_LEDGER_E_VALIDATOR_ACTION = -40, /* an action other than 1 to 4 */
    DEMOS_LEDGER_E_SIGNER_ROLE = -41,      /* a signer_role other than 0 or 1 */
    /* A register's or rotate's consensus key, or an EVIDENCE header, of a
     * suite the policy does not enable for consensus. */
    DEMOS_LEDGER_E_CONSENSUS_SUITE_DISABLED = -42,
    /* An endpoint the byte rules above refuse, or longer than 200 bytes. */
    DEMOS_LEDGER_E_ENDPOINT = -43,
    DEMOS_LEDGER_E_COMMISSION = -44,    /* commission_bps above 10,000 */
    DEMOS_LEDGER_E_EVIDENCE_KIND = -45, /* an evidence kind other than 1, 2 */
    /* A header that does not decode as Appendix A.2 defines it: a version
     * other than 2, a field cut short by its length, parents not sorted by
     * (round, author) or two alike, a payload length above 1,048,576 or a
     * move count above 512, or a signature (the rest of its length) that is
     * not its suite's length, missing included. */
    DEMOS_LEDGER_E_EVIDENCE_HEADER = -46,
    DEMOS_LEDGER_E_EVIDENCE_CHAIN = -47, /* a header of another chain */
    /* The headers' epochs or authors differ. */
    DEMOS_LEDGER_E_EVIDENCE_AUTHOR = -48,
    DEMOS_LEDGER_E_EVIDENCE_ROUND = -49, /* an equivocation over two rounds */
    /* An equivocation whose two headers are the same (equal digests). */
    DEMOS_LEDGER_E_EVIDENCE_SAME_HEADER = -50,
    /* An execution conflict whose exec commit indexes differ. */
    DEMOS_LEDGER_E_EVIDENCE_COMMIT_INDEX = -51,
    /* An execution conflict whose other exec fields are all equal. */
    DEMOS_LEDGER_E_EVIDENCE_SAME_EXEC = -52
  };

  /* Checks one move at consensus time now_ms against the policy and the
   * records of its authorizers (auths, n_auths of them; NULL when n_auths is
   * 0). wire holds len bytes. On 0 the move is accepted and out describes
   * it; otherwise out is all zero and the result says why.
   *
   * The checks run in exactly this order, and the first that fails gives
   * the result, so a move with several faults reports the earliest of them.
   * Each step gives its results (DEMOS_LEDGER_E_ codes without the prefix)
   * and, in parentheses, its name. The structure of the header (its counts
   * and extra_len, which bound every later read) is checked before the
   * policy's kinds and chain, and the wire is decoded whole before any
   * policy suite, amount or record is looked at. This list is the one
   * description of the order: ledger/vectors/model.py reads the numbered
   * steps between "check order:" and "end of the check order." and runs its
   * own checks in this order, matching each step by its number, name and
   * results, and the vectors named reject-pair-* each hold two faults of
   * neighbouring steps, or of one step in wire order.
   *
   *   check order:
   *    1. ARGUMENT (arguments): out, p and wire are not NULL, nor auths when
   *       n_auths is not 0. With out NULL nothing is written.
   *    2. POLICY (policy): the policy is valid (see demos_ledger_policy).
   *    3. SIZE (size): len is at most DEMOS_LEDGER_MAX_WIRE_BYTES.
   *    4. TRUNCATED (header): the 56 bytes of the header are there.
   *    5. MAGIC (magic): the magic is 0x50 0x4c.
   *    6. VERSION (version): the format version is 2.
   *    7. KIND_UNKNOWN (kind): the kind is 1 to 9.
   *    8. TOO_MANY_INPUTS (input-count): n_in is at most 8.
   *    9. TOO_MANY_OUTPUTS (output-count): n_out is at most 16.
   *   10. EXTRA_TOO_LONG (extra-length): extra_len is at most 16,384.
   *   11. KIND_DISABLED (kind-enabled): the policy enables the kind.
   *   12. KIND_UNSUPPORTED (kind-checked): this verifier checks the kind (1 to
   *       4).
   *   13. CHAIN (chain): the chain ID is the policy's.
   *   14. NO_INPUTS, KIND_INPUTS (kind-inputs): n_in is at least the kind's
   *       minimum (1 for a TRANSFER), then at most its maximum (0 for a RECLAIM
   *       and an EVIDENCE; a VALIDATOR's action narrows the range at step 18).
   *   15. NO_OUTPUTS, KIND_OUTPUTS (kind-outputs): n_out is at least the kind's
   *       minimum (1 for a TRANSFER), then at most its maximum (0 for a RECLAIM
   *       and an EVIDENCE).
   *   16. EXTRA (kind-extra): extra_len is at most the most the kind's extra
   *       data can hold: 0 for a TRANSFER, 2,786 for a RECLAIM, 5,449 for a
   *       VALIDATOR, 16,384 for an EVIDENCE.
   *   17. TRUNCATED, SUITE_UNKNOWN, SUITE_NOT_LEDGER, OUTPUT_TYPE (lists): the
   *       inputs and outputs, field by field in wire order: each input's unit
   *       ID, its suite (known, then allowed in a move), nonce hash and key;
   *       each output's type, a position's target, the suite (known, then
   *       allowed), the commitment and the amount. Then the extra_len bytes of
   *       extra data. A field cut short is TRUNCATED.
   *   18. EXTRA_LENGTH, SUITE_UNKNOWN, SUITE_NOT_LEDGER, VALIDATOR_ACTION,
   *       NO_INPUTS, KIND_INPUTS, KIND_OUTPUTS, SIGNER_ROLE, EVIDENCE_KIND,
   *       EVIDENCE_HEADER (extra): the kind's extra data, field by field in its
   *       layout, each suite known, then allowed in a move. A VALIDATOR's
   *       action is read first and must be 1 to 4, then its counts: at least
   *       one input for a register or an endpoint action (NO_INPUTS), none for
   *       a rotate or a retire (KIND_INPUTS, then KIND_OUTPUTS); a rotate's
   *       signer_role is 0 or 1. An EVIDENCE's kind is 1 or 2; each header
   *       decodes, field by field, within its length (EVIDENCE_HEADER), and its
   *       length must not run past the extra data. A field cut short by
   *       extra_len, or a byte after the last field, is EXTRA_LENGTH.
   *   19. TRUNCATED (witness): the signatures in wire order, each its suite's
   *       length: each input's, then that of RECLAIM's owner or of a register's
   *       operator. A rotate's, endpoint's or retire's last signature, whose
   *       suite its record gives, is the rest of the wire (step 33).
   *   20. TRAILING (trailing): no byte follows the last signature.
   *   21. SPEND_SUITE_DISABLED (input-suites): each input's suite, in input
   *       order, is in the spend policy.
   *   22. SPEND_SUITE_DISABLED, RECEIVE_SUITE_DISABLED (output-suites): each
   *       output, in order: a position's return suite is in the spend policy, a
   *       unit's suite in the receive policy.
   *   23. SPEND_SUITE_DISABLED, RECEIVE_SUITE_DISABLED,
   *       CONSENSUS_SUITE_DISABLED (extra-suites): the extra data's suites, in
   *       its order: RECLAIM's owner suite in the spend policy and its
   *       destination suite in the receive policy; a register's operator suite
   *       in the spend policy and its consensus suite in the consensus policy;
   *       a rotate's consensus suite; each EVIDENCE header's suite, in the
   *       consensus policy.
   *   24. AMOUNT, AMOUNT_RULE (amounts): each output, in order: its amount is 1
   *       to 2^62, then the amount rule allows it.
   *   25. DUPLICATE_INPUT (distinct-inputs): no unit ID appears twice.
   *   26. DUPLICATE_OUTPUT (distinct-outputs): no output commitment (of a unit,
   *       or a position's return commitment) appears twice.
   *   27. EXPIRY_ZERO (expiry-set): expiry_ms is not 0.
   *   28. EXPIRED (not-expired): expiry_ms is not before now_ms.
   *   29. EXPIRY_TOO_FAR (expiry-near): expiry_ms is at most now_ms +
   *       max_expiry_ms.
   *   30. ENDPOINT, COMMISSION, EVIDENCE_CHAIN, EVIDENCE_AUTHOR,
   *       EVIDENCE_ROUND, EVIDENCE_SAME_HEADER, EVIDENCE_COMMIT_INDEX,
   *       EVIDENCE_SAME_EXEC (kind-rules): the kind's own rules. A register's
   *       or an endpoint action's endpoint follows the byte rules above; then a
   *       register's commission is at most 10,000. An EVIDENCE's headers are
   *       both of the move's chain, header a first; then of one author in one
   *       epoch; then an equivocation's are of one round and differ, an
   *       execution conflict's have equal exec commit indexes and differ in
   *       another exec field.
   *   31. AUTH_COUNT (record-count): n_auths is the number of records the move
   *       takes (see the record kinds).
   *   32. AUTH_MISMATCH, AUTH_AMOUNT (records): each record, in order, is the
   *       one its authorizer takes: a UNIT record for its input's unit and
   *       suite, a POSITION record for RECLAIM's position and owner suite, a
   *       VALIDATOR record for the move's validator ID, an AUTHOR record of the
   *       headers' suite, each with the fields its kind names and no other,
   *       each key its suite's length; then a unit's or a position's amount is
   *       1 to 2^62.
   *   33. TRUNCATED, TRAILING (record-signature): a rotate's, endpoint's or
   *       retire's last signature is exactly as long as its signer's suite's:
   *       the record's consensus suite for a rotate of signer_role 0, its
   *       operator suite otherwise.
   *   34. CONSERVATION (conservation): for a TRANSFER, a register and an
   *       endpoint action, the unit records' amounts equal the outputs' plus
   *       the fee, summed without wrap-around.
   *   35. OPENING (openings): each input's key and nonce hash, in input order,
   *       open its record's commitment under this chain; then RECLAIM's owner
   *       key and nonce hash open the position record's commitment; a validator
   *       record's operator key hashes to its key hash, and the validator ID
   *       under this chain of that hash and its suite is its ID.
   *   36. SIGNATURE, PROVIDER (signatures): each signature, in wire order,
   *       verifies over its authorization statement with its context string; an
   *       EVIDENCE's two header signatures, header a first, verify under the
   *       AUTHOR record's key over TH("p2party/consensus/v2/block", body) with
   *       that context string; a local fault is PROVIDER.
   *   end of the check order.
   *
   * A signature is checked only after every cheaper check has passed and
   * every key the wire reveals, and every operator key a record gives, has
   * been bound to its commitment or validator ID. The
   * function keeps no state, allocates nothing that outlives the call,
   * does no I/O and leaves the thread's OpenSSL error queue as it found it,
   * so several threads may call it at once. OpenSSL's own library state
   * (its initialisation and its cache of fetched algorithms) is
   * process-wide and thread-safe. */
  DEMOS_LEDGER_PUBLIC int
  demos_ledger_check_move(const demos_ledger_policy *p,
                          const demos_ledger_auth *auths, size_t n_auths,
                          const uint8_t *wire, size_t len, uint64_t now_ms,
                          demos_ledger_result *out);

  /* The owner commitment v2 of a key: TH("p2party/ledger/v2/owner", chain ID
   * || u8 suite || SHA-512(nonce) || SHA-512(public key)). nonce_hash and
   * pk_hash are the two SHA-512 values. Returns 0, DEMOS_LEDGER_E_ARGUMENT
   * for a NULL pointer, DEMOS_LEDGER_E_SUITE_UNKNOWN or
   * DEMOS_LEDGER_E_SUITE_NOT_LEDGER for a suite no move may use. */
  DEMOS_LEDGER_PUBLIC int
  demos_ledger_owner_v2(const uint8_t chain_id[DEMOS_LEDGER_CHAIN_ID_BYTES],
                        uint8_t suite,
                        const uint8_t nonce_hash[DEMOS_LEDGER_HASH_BYTES],
                        const uint8_t pk_hash[DEMOS_LEDGER_HASH_BYTES],
                        uint8_t out[DEMOS_LEDGER_HASH_BYTES]);

  /* The rules digest: one value that two builds share exactly when they
   * check moves by the same rules. It is TH("p2party/native/v2/rules", r)
   * over this encoding r of the constants above, the suite and kind tables
   * and the known-answer vectors, with strings as u8 length || ASCII:
   *
   *   DEMOS_LEDGER_RULES_VERSION
   *   magic 0 || magic 1 || format version                    (3 x u8)
   *   u8 7 || the seven tags: move-id, witness, output-id, owner,
   *     validator-id, block, and the statement tag
   *   statement version (u8) || statement identities (u64)
   *   u8 3 || the context strings: move, rotate, block
   *   u8 5 || for suites 1 to 5: u8 id || OpenSSL algorithm name ||
   *     u16 public key bytes || u16 signature bytes || u8 1 if a move may
   *     use it, else 0
   *   u8 9 || for kinds 1 to 9: u8 kind || u8 1 if this verifier checks it,
   *     else 0 || u8 minimum and u8 maximum n_in || u8 minimum and u8
   *     maximum n_out || u16 maximum extra_len (zeros for a kind not
   *     checked)
   *   u8 4 || for VALIDATOR actions 1 to 4: u8 action || u8 minimum and u8
   *     maximum n_in || u8 minimum and u8 maximum n_out
   *   u8 4 || the record kinds 1, 2, 3, 4
   *   u16 header bytes || u16 input fixed bytes || u16 unit output bytes ||
   *     u16 position output bytes || u8 max inputs || u8 max outputs ||
   *     u16 max extra bytes || u32 max wire bytes || u64 max amount ||
   *     u64 max expiry ms
   *   u8 max endpoint bytes || u16 max commission bps || u8 block version
   *     || u16 block header fixed bytes || u16 block parent bytes || u32
   *     max payload bytes || u16 max block moves || u8 2 (evidence kinds)
   *   u8 3 || the amount rules 0, 1, 2
   *   SHA-512 of ledger/vectors/v2.json (64 bytes)
   *
   * Writes 64 bytes. Returns 0, or DEMOS_LEDGER_E_ARGUMENT if out is NULL. */
  DEMOS_LEDGER_PUBLIC int
  demos_ledger_rules_digest(uint8_t out[DEMOS_LEDGER_HASH_BYTES]);

#ifdef __cplusplus
}
#endif

#endif
