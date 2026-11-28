#ifndef DEMOS_LEDGER_SIGNER_H
#define DEMOS_LEDGER_SIGNER_H

/* The test signer: key generation from seeds, the deterministic signing
 * variants of FIPS 204 (rnd = 0^32) and FIPS 205 (opt_rand = PK.seed), and
 * an encoder that writes any body, including malformed ones. It builds the
 * known-answer vectors and the fuzzer's oracle and is linked only into
 * tests, the vector generator and the fuzz harness; the shipped verifier
 * libraries do not contain it. It is the only code that holds a secret key,
 * and only inside OpenSSL's EVP_PKEY, which OpenSSL wipes when it is freed;
 * the seeds belong to the caller. */

#include <openssl/evp.h>

#include "../include/demos_ledger.h"

/* Room for the malformed moves of the vectors: one input and one output
 * past the limits. */
#define DEMOS_LEDGER_TEST_MAX_INPUTS (DEMOS_LEDGER_MAX_INPUTS + 1)
#define DEMOS_LEDGER_TEST_MAX_OUTPUTS (DEMOS_LEDGER_MAX_OUTPUTS + 1)

typedef struct
{
  uint8_t suite;
  EVP_PKEY *key;
  uint8_t public_key[DEMOS_LEDGER_MAX_PUBLIC_KEY_BYTES];
  size_t public_key_len;
} demos_ledger_test_key;

/* Seed length of a suite: 32 bytes (the ML-DSA seed xi) or 3n bytes
 * (SK.seed || SK.prf || PK.seed of SLH-DSA); 0 for an unknown suite. */
size_t demos_ledger_test_seed_bytes(uint8_t suite);

/* Generates the suite's key from a seed of demos_ledger_test_seed_bytes.
 * Returns 1, or 0 on failure (key is then zeroed). */
int demos_ledger_test_key_from_seed(uint8_t suite, const uint8_t *seed,
                                    size_t seed_len,
                                    demos_ledger_test_key *key);

void demos_ledger_test_key_free(demos_ledger_test_key *key);

/* Signs a 64-byte message in pure mode with a context string, with the
 * deterministic variant unless hedged is 1. Writes the suite's signature
 * length. Returns 1, or 0 on failure. */
int demos_ledger_test_sign(const demos_ledger_test_key *key,
                           const char *context, int hedged,
                           const uint8_t message[DEMOS_LEDGER_HASH_BYTES],
                           uint8_t *signature, size_t capacity,
                           size_t *written);

/* SHA-512 through OpenSSL, independent of the verifier's libsodium. */
void demos_ledger_test_sha512(const uint8_t *data, size_t len,
                              uint8_t out[DEMOS_LEDGER_HASH_BYTES]);

/* TH(tag, chain ID || suite || nonce_hash || SHA-512(public key)): the owner
 * commitment under DEMOS_LEDGER_TAG_OWNER, or under another tag. */
void demos_ledger_test_commitment(
    const char *tag, const uint8_t chain_id[DEMOS_LEDGER_CHAIN_ID_BYTES],
    uint8_t suite, const uint8_t nonce_hash[DEMOS_LEDGER_HASH_BYTES],
    const uint8_t *public_key, size_t public_key_len,
    uint8_t out[DEMOS_LEDGER_HASH_BYTES]);

typedef struct
{
  uint8_t unit_id[DEMOS_LEDGER_HASH_BYTES];
  uint8_t suite;
  uint8_t nonce_hash[DEMOS_LEDGER_HASH_BYTES];
  const uint8_t *public_key;
  size_t public_key_len;
} demos_ledger_test_input;

/* A body, field by field. The counts are written as given and the lists
 * hold that many entries (outputs use type, suite, commitment, target and
 * amount); nothing is checked, so malformed bodies can be built. */
typedef struct
{
  uint8_t kind;
  uint8_t chain_id[DEMOS_LEDGER_CHAIN_ID_BYTES];
  uint64_t expiry_ms;
  uint64_t fee;
  size_t n_inputs;
  size_t n_outputs;
  demos_ledger_test_input inputs[DEMOS_LEDGER_TEST_MAX_INPUTS];
  demos_ledger_output outputs[DEMOS_LEDGER_TEST_MAX_OUTPUTS];
  size_t extra_len;
  const uint8_t *extra;
} demos_ledger_test_body;

/* Writes the body. Returns its length, or 0 if it does not fit in capacity
 * or a count does not fit its field. */
size_t demos_ledger_test_encode_body(const demos_ledger_test_body *body,
                                     uint8_t *out, size_t capacity);

/* What a signer may get wrong, for the negative vectors. NULL and 0 mean
 * the right thing: the move context, the body's move ID as the action, the
 * move-ID tag, the body's chain ID as the domain, deterministic signing. */
typedef struct
{
  const char *context;
  const uint8_t *action;
  const char *move_id_tag;
  const uint8_t *domain;
  int hedged;
} demos_ledger_test_sign_options;

/* Encodes the body and appends a signature per input: keys[i] signs input
 * i's authorization statement over commitments[i] (the commitment of the
 * unit it spends). Returns the wire length, or 0 on failure. */
size_t demos_ledger_test_sign_move(
    const demos_ledger_test_body *body,
    const demos_ledger_test_key *const *keys,
    const uint8_t (*commitments)[DEMOS_LEDGER_HASH_BYTES],
    const demos_ledger_test_sign_options *options, uint8_t *wire,
    size_t capacity);

#endif
