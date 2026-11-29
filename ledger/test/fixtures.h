#ifndef DEMOS_LEDGER_FIXTURES_H
#define DEMOS_LEDGER_FIXTURES_H

/* Deterministic material for the vectors, the tests and the fuzz harness.
 * Every byte string is fixture_bytes(label, index): byte j is byte j % 64 of
 * SHA-512(label || u32 index || u32 (j / 64)), so the vectors can say how
 * each value was made, and another implementation can make it again. */

#include "../move_internal.h"
#include "../signer.h"

#define FIXTURE_NOW_MS UINT64_C(1800000000000)
#define FIXTURE_HOUR_MS UINT64_C(3600000)
/* Keys per suite: FIXTURE_OWNER, another owner, a validator's operator key
 * and its consensus key. */
#define FIXTURE_KEYS_PER_SUITE 4
#define FIXTURE_OWNER 0
#define FIXTURE_OTHER 1
#define FIXTURE_OPERATOR 2
#define FIXTURE_CONSENSUS 3
/* The room the decoded extra data takes when it is encoded again. */
#define FIXTURE_EXTRA_CAPACITY DEMOS_LEDGER_MAX_EXTRA_BYTES

void fixture_bytes(const char *label, uint32_t index, uint8_t *out, size_t len);

/* The chain ID of network index (0 is the vectors' network). */
void fixture_chain(uint32_t index, uint8_t out[DEMOS_LEDGER_CHAIN_ID_BYTES]);

/* Key index (0 to FIXTURE_KEYS_PER_SUITE - 1) of a suite, from the seed
 * fixture_bytes("key", 16 * suite + index). seed receives the seed when it
 * is not NULL (up to 96 bytes). Returns 1, or 0 on failure. */
int fixture_key(uint8_t suite, uint32_t index, demos_ledger_test_key *key,
                uint8_t *seed);

/* The policy of a network with the given suites for spending and
 * receiving, Testnet 2's consensus suites and kinds, any amount and a
 * 24-hour expiry bound. */
demos_ledger_policy fixture_policy(uint32_t chain, uint32_t suites);

/* An input that spends unit `unit` (its ID is fixture_bytes("unit", unit))
 * of a key, with the nonce fixture_bytes("nonce", unit); its commitment
 * under the chain of the body goes to commitment and its record, with the
 * amount, to auth. */
void fixture_input(demos_ledger_test_body *body, size_t i,
                   const demos_ledger_test_key *key, uint32_t unit,
                   uint64_t amount, uint8_t commitment[DEMOS_LEDGER_HASH_BYTES],
                   demos_ledger_auth *auth);

/* A unit output to the commitment fixture_bytes("receiver", receiver). */
void fixture_unit_output(demos_ledger_test_body *body, size_t o, uint8_t suite,
                         uint32_t receiver, uint64_t amount);

/* A position output bonding to validator fixture_bytes("validator",
 * validator) with the return commitment fixture_bytes("receiver",
 * receiver). */
void fixture_position_output(demos_ledger_test_body *body, size_t o,
                             uint8_t return_suite, uint32_t validator,
                             uint32_t receiver, uint64_t amount);

/* A TRANSFER body on chain 0 expiring an hour after FIXTURE_NOW_MS, with no
 * inputs or outputs yet. */
void fixture_body(demos_ledger_test_body *body, uint64_t fee);

/* The body the decoder read, field by field, for the test signer to encode
 * again: the round-trip test and the fuzz oracle both use it, so the two
 * cannot drift apart. The kind's extra data is encoded again from its
 * decoded fields into extra (FIXTURE_EXTRA_CAPACITY bytes), a header's
 * signature copied as the decoder found it. Its other pointers point into
 * the decoded wire. Returns 1, or 0 if the extra data does not fit. It
 * keeps an evidence's headers in static buffers, so one thread at a time
 * may call it. */
int fixture_body_from_decoded(const demos_ledger_decoded *d,
                              demos_ledger_test_body *body, uint8_t *extra);

/* A POSITION record. */
void fixture_position_record(demos_ledger_auth *auth,
                             const uint8_t position_id[DEMOS_LEDGER_HASH_BYTES],
                             uint8_t suite,
                             const uint8_t commitment[DEMOS_LEDGER_HASH_BYTES],
                             uint64_t amount);

/* The VALIDATOR record of the validator whose operator key and current
 * consensus key these are, on a chain. */
void
fixture_validator_record(demos_ledger_auth *auth,
                         const uint8_t chain_id[DEMOS_LEDGER_CHAIN_ID_BYTES],
                         const demos_ledger_test_key *operator_key,
                         const demos_ledger_test_key *consensus_key);

/* The AUTHOR record of a consensus key. */
void fixture_author_record(demos_ledger_auth *auth,
                           const demos_ledger_test_key *consensus_key);

#endif
