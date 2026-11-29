#ifndef DEMOS_LEDGER_H
#define DEMOS_LEDGER_H

/* The P2PARTY ledger's move format, version 2, and its stateless verifier.
 *
 * demos_ledger_check_move decides everything that follows from a move's
 * bytes and the records the caller supplies for the units it spends: the
 * encoding, the network, the kind, the suites, the amounts, conservation,
 * the expiry bound, each spender's opening of its owner commitment and each
 * signature. Everything that needs ledger state stays with the caller:
 * whether the inputs exist and are unspent, whether a commitment was used
 * before, the fee against the fee schedule, positions and validators.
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
 *                 extra_len bytes of kind-specific data
 *
 * Witness: one signature per input, in input order, each the suite's
 * length, with no length prefix. The wire is body || witness, at most
 * DEMOS_LEDGER_MAX_WIRE_BYTES. Nothing may follow the witness.
 *
 * Identifiers:
 *   move ID        TH("p2party/ledger/v2/move-id", body)
 *   witness hash   TH("p2party/ledger/v2/witness", witness)
 *   output ID      TH("p2party/ledger/v2/output-id", move ID || u16 index),
 *                  one index space for units and positions
 *   owner          TH("p2party/ledger/v2/owner", chain ID || u8 suite
 *                     || SHA-512(nonce) || SHA-512(public key))
 *
 * Authorization statement of input i: libdemos's ownership-proof statement,
 * built by the same function as generate_proof's,
 *
 *   TH("demos/proof/v2", u8 2 || chain ID || u8 suite || owner commitment
 *      || unit ID || u64 1 || move ID || u64 expiry_ms)
 *
 * (version 2, domain = chain ID, current = the unit's owner commitment,
 * previous = the unit ID, one identity, action = the move ID, expiry =
 * expiry_ms). Input i's signature is Sign(key, statement) in the pure
 * signing mode of FIPS 204 or 205 with the context string
 * "p2party/ledger/v2/move".
 *
 * This verifier checks kind TRANSFER. Every other kind is decoded no
 * further than its header and is refused as disabled or unsupported. */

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

/* Output types. */
#define DEMOS_LEDGER_OUTPUT_UNIT 1
#define DEMOS_LEDGER_OUTPUT_POSITION 2

/* Kinds (Appendix B). Only TRANSFER is checked by this verifier. */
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

/* Signature suites (Appendix C): FIPS 204 ML-DSA and FIPS 205 SLH-DSA, with
 * their public key and signature lengths. Suites 1 to 4 may appear in a
 * move; a policy enables them for spending and for receiving. Suite 5 is
 * for relay quotes and evidence only and is never valid in a move. */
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
 * and 2 for spending and receiving, 3 and 4 known and disabled. */
#define DEMOS_LEDGER_MOVE_SUITES                                               \
  (DEMOS_LEDGER_SUITE_BIT(1) | DEMOS_LEDGER_SUITE_BIT(2)                       \
   | DEMOS_LEDGER_SUITE_BIT(3) | DEMOS_LEDGER_SUITE_BIT(4))
#define DEMOS_LEDGER_TESTNET2_SPEND_SUITES                                     \
  (DEMOS_LEDGER_SUITE_BIT(DEMOS_LEDGER_SUITE_ML_DSA_65)                        \
   | DEMOS_LEDGER_SUITE_BIT(DEMOS_LEDGER_SUITE_SLH_DSA_SHA2_192S))
#define DEMOS_LEDGER_TESTNET2_RECEIVE_SUITES DEMOS_LEDGER_TESTNET2_SPEND_SUITES

/* Amount rules: any amount (a currency), powers of two only, or exactly 1
 * (a voting ledger). The rule applies to every output amount. */
#define DEMOS_LEDGER_AMOUNT_ANY 0
#define DEMOS_LEDGER_AMOUNT_POWER_OF_TWO 1
#define DEMOS_LEDGER_AMOUNT_ONE 2

/* Tags of the tagged hashes, the statement's tag and version, and the FIPS
 * 204/205 context string of a move signature (Appendix B). */
#define DEMOS_LEDGER_TAG_MOVE_ID "p2party/ledger/v2/move-id"
#define DEMOS_LEDGER_TAG_WITNESS "p2party/ledger/v2/witness"
#define DEMOS_LEDGER_TAG_OUTPUT_ID "p2party/ledger/v2/output-id"
#define DEMOS_LEDGER_TAG_OWNER "p2party/ledger/v2/owner"
#define DEMOS_LEDGER_TAG_RULES "p2party/native/v2/rules"
#define DEMOS_LEDGER_STATEMENT_TAG "demos/proof/v2"
#define DEMOS_LEDGER_STATEMENT_VERSION 2
#define DEMOS_LEDGER_STATEMENT_IDENTITIES 1
#define DEMOS_LEDGER_CONTEXT_MOVE "p2party/ledger/v2/move"

/* Named in the rules digest; it changes whenever a check changes without a
 * constant changing. */
#define DEMOS_LEDGER_RULES_VERSION "libdemos ledger rules 1"

  /* The network's policy, as pinned in its genesis. Masks hold
   * DEMOS_LEDGER_SUITE_BIT and DEMOS_LEDGER_KIND_BIT bits. A valid policy
   * enables only suites 1 to 4 (DEMOS_LEDGER_MOVE_SUITES) and kinds 1 to 9,
   * names a known amount rule, and has a max_expiry_ms of 1 to
   * DEMOS_LEDGER_MAX_EXPIRY_MS. */
  typedef struct
  {
    uint8_t chain_id[DEMOS_LEDGER_CHAIN_ID_BYTES];
    uint32_t spend_suites;   /* input suites and position return suites */
    uint32_t receive_suites; /* unit output suites */
    uint32_t kinds;
    uint8_t amount_rule;
    uint64_t max_expiry_ms;
  } demos_ledger_policy;

/* Authorizer kinds of a demos_ledger_auth. A TRANSFER takes one UNIT record
 * per input, in input order. */
#define DEMOS_LEDGER_AUTH_UNIT 1
#define DEMOS_LEDGER_AUTH_POSITION 2
#define DEMOS_LEDGER_AUTH_VALIDATOR 3

  /* What the caller's state says about one authorizer: for a unit, its ID,
   * amount, owner suite and owner commitment. public_key is for validator
   * authorizers, whose keys are registered on chain; it is NULL with
   * public_key_len 0 for a unit. */
  typedef struct
  {
    uint8_t kind;
    uint8_t id[DEMOS_LEDGER_HASH_BYTES];
    uint64_t amount;
    uint8_t suite;
    uint8_t commitment[DEMOS_LEDGER_HASH_BYTES];
    const uint8_t *public_key;
    size_t public_key_len;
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
    DEMOS_LEDGER_E_ARGUMENT = -1,  /* a NULL pointer where data is needed */
    DEMOS_LEDGER_E_POLICY = -2,    /* the policy is not a valid policy */
    DEMOS_LEDGER_E_SIZE = -3,      /* the wire is longer than 131,072 bytes */
    DEMOS_LEDGER_E_TRUNCATED = -4, /* the wire ends inside a field */
    DEMOS_LEDGER_E_TRAILING = -5,  /* bytes follow the last signature */
    DEMOS_LEDGER_E_MAGIC = -6,
    DEMOS_LEDGER_E_VERSION = -7,
    DEMOS_LEDGER_E_KIND_UNKNOWN = -8,      /* kind 0 or above 9 */
    DEMOS_LEDGER_E_KIND_DISABLED = -9,     /* not in the policy's kinds */
    DEMOS_LEDGER_E_KIND_UNSUPPORTED = -10, /* enabled, not checked here */
    DEMOS_LEDGER_E_CHAIN = -11,            /* another chain ID */
    DEMOS_LEDGER_E_TOO_MANY_INPUTS = -12,  /* n_in above 8 */
    DEMOS_LEDGER_E_TOO_MANY_OUTPUTS = -13, /* n_out above 16 */
    DEMOS_LEDGER_E_EXTRA_TOO_LONG = -14,   /* extra_len above 16,384 */
    DEMOS_LEDGER_E_NO_INPUTS = -15,        /* a TRANSFER with n_in = 0 */
    DEMOS_LEDGER_E_NO_OUTPUTS = -16,       /* a TRANSFER with n_out = 0 */
    DEMOS_LEDGER_E_EXTRA = -17,            /* extra_len not 0 for a TRANSFER */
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
    DEMOS_LEDGER_E_AUTH_COUNT = -30,     /* not one record per authorizer */
    DEMOS_LEDGER_E_AUTH_MISMATCH = -31,  /* a record of another kind, unit
                                            or suite, or with a key */
    DEMOS_LEDGER_E_AUTH_AMOUNT = -32,    /* a record amount of 0 or > 2^62 */
    DEMOS_LEDGER_E_CONSERVATION = -33,   /* inputs != outputs + fee */
    DEMOS_LEDGER_E_OPENING = -34, /* the revealed key and nonce hash do not
                                     open the record's commitment */
    DEMOS_LEDGER_E_SIGNATURE = -35,
    DEMOS_LEDGER_E_PROVIDER = -36
  };

  /* Checks one move at consensus time now_ms against the policy and the
   * records of its authorizers (auths, n_auths of them; NULL when n_auths is
   * 0). wire holds len bytes. On 0 the move is accepted and out describes
   * it; otherwise out is all zero and the result says why.
   *
   * The checks run in exactly this order, and the first that fails gives
   * the result, so a move with several faults reports the earliest of them.
   * Each step gives its results (DEMOS_LEDGER_E_ codes without the prefix)
   * and, in parentheses, its name.
   * The structure of the header (its counts and extra_len, which bound
   * every later read) is checked before the policy's kinds and chain. This
   * list is the one description of the order: ledger/vectors/model.py
   * reads the numbered steps between "check order:" and "end of the check
   * order." and runs its own checks in this order, matching each step by
   * its number, name and results, and the vectors named reject-pair-* each
   * hold two faults of neighbouring steps, or of one step in wire order.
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
   *   12. KIND_UNSUPPORTED (kind-checked): this verifier checks the kind
   *       (TRANSFER only).
   *   13. CHAIN (chain): the chain ID is the policy's.
   *   14. NO_INPUTS (some-inputs): n_in is at least 1.
   *   15. NO_OUTPUTS (some-outputs): n_out is at least 1.
   *   16. EXTRA (no-extra): extra_len is 0.
   *   17. TRUNCATED, SUITE_UNKNOWN, SUITE_NOT_LEDGER, OUTPUT_TYPE (lists): the
   *       lists, field by field in wire order. Each input's unit ID, its suite
   *       (known, then allowed in a move), nonce hash and key; each output's
   *       type, a position's target, the suite (known, then allowed), the
   *       commitment and the amount; the extra data; each signature. A field
   *       cut short is TRUNCATED.
   *   18. TRAILING (trailing): no byte follows the last signature.
   *   19. SPEND_SUITE_DISABLED (input-suites): each input's suite, in input
   *       order, is in the spend policy.
   *   20. SPEND_SUITE_DISABLED, RECEIVE_SUITE_DISABLED (output-suites): each
   *       output, in order: a position's return suite is in the spend policy, a
   *       unit's suite in the receive policy.
   *   21. AMOUNT, AMOUNT_RULE (amounts): each output, in order: its amount is 1
   *       to 2^62, then the amount rule allows it.
   *   22. DUPLICATE_INPUT (distinct-inputs): no unit ID appears twice.
   *   23. DUPLICATE_OUTPUT (distinct-outputs): no output commitment (of a unit,
   *       or a position's return commitment) appears twice.
   *   24. EXPIRY_ZERO (expiry-set): expiry_ms is not 0.
   *   25. EXPIRED (not-expired): expiry_ms is not before now_ms.
   *   26. EXPIRY_TOO_FAR (expiry-near): expiry_ms is at most now_ms +
   *       max_expiry_ms.
   *   27. AUTH_COUNT (record-count): n_auths equals n_in.
   *   28. AUTH_MISMATCH, AUTH_AMOUNT (records): each record, in order: a UNIT
   *       record for its input's unit and suite, with no key; then its amount
   *       is 1 to 2^62.
   *   29. CONSERVATION (conservation): the records' amounts equal the outputs'
   *       plus the fee, summed without wrap-around.
   *   30. OPENING (openings): each input's key and nonce hash, in input order,
   *       open its record's commitment under this chain.
   *   31. SIGNATURE, PROVIDER (signatures): each signature, in input order,
   *       verifies over its authorization statement; a local fault is PROVIDER.
   *   end of the check order.
   *
   * A signature is checked only after every cheaper check has passed and
   * the revealed key has been bound to its commitment. The function keeps
   * no state, allocates nothing that outlives the call, does no I/O and
   * leaves the thread's OpenSSL error queue as it found it, so several
   * threads may call it at once. OpenSSL's own library state (its
   * initialisation and its cache of fetched algorithms) is process-wide and
   * thread-safe. */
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
   *   u8 5 || the five tags: move-id, witness, output-id, owner, and the
   *     statement tag
   *   statement version (u8) || statement identities (u64)
   *   u8 1 || the move context string
   *   u8 5 || for suites 1 to 5: u8 id || OpenSSL algorithm name ||
   *     u16 public key bytes || u16 signature bytes || u8 1 if a move may
   *     use it, else 0
   *   u8 9 || for kinds 1 to 9: u8 kind || u8 1 if this verifier checks it,
   *     else 0 || u8 minimum and u8 maximum n_in || u8 minimum and u8
   *     maximum n_out || u16 maximum extra_len (zeros for a kind not
   *     checked)
   *   u16 header bytes || u16 input fixed bytes || u16 unit output bytes ||
   *     u16 position output bytes || u8 max inputs || u8 max outputs ||
   *     u16 max extra bytes || u32 max wire bytes || u64 max amount ||
   *     u64 max expiry ms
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
