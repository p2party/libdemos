#include <stdint.h>
#include <string.h>

#include "../libsodium/src/libsodium/include/sodium/crypto_auth_hmacsha512.h"
#include "../libsodium/src/libsodium/include/sodium/crypto_hash_sha512.h"
#include "../libsodium/src/libsodium/include/sodium/crypto_sign_ed25519.h"
#include "../libsodium/src/libsodium/include/sodium/utils.h"

#include "../include/demos.h"

/* Ownership proof, wire format version 2:
 *
 *   offset  size  field
 *        0     1  version (2)
 *        1     1  suite (1 = Ed25519)
 *        2     8  expiry, big-endian
 *       10    64  previous commit
 *       74    32  public key of the proving identity r
 *      106    32  its opening: nonce_0 if r = 0, else the chain key k_r
 *      138  64*m  public key || nonce of each identity after r
 *   end-64    64  signature by identity r over the signed message
 *
 * where m = identities - 1 and identities = n - r is the number of
 * identities in the proof. The signed message is demos_proof_message's
 * statement (proof_statement.c):
 *
 *   TH("demos/proof/v2", version || domain || suite || current commit
 *      || previous commit || identities || action || expiry) */

#include "proof_statement.c"

enum
{
  DEMOS_PROOF_VERSION_OFFSET = 0,
  DEMOS_PROOF_SUITE_OFFSET = 1,
  DEMOS_PROOF_EXPIRY_OFFSET = 2,
  DEMOS_PROOF_PREVIOUS_OFFSET = 10,
  DEMOS_PROOF_IDENTITIES_OFFSET = DEMOS_PROOF_PREVIOUS_OFFSET
      + crypto_hash_sha512_BYTES
};

static uint64_t
demos_load_u64_be(const uint8_t in[8])
{
  uint64_t value = 0;
  for (int i = 0; i < 8; i++)
    value = (value << 8) | in[i];

  return value;
}

/* Proof length for a number of identities, or 0 if the number is not between
 * 1 and DEMOS_PROOF_MAX_IDENTITIES. */
static uint64_t
demos_proof_length(const uint64_t IDENTITIES)
{
  if (IDENTITIES < 1 || IDENTITIES > DEMOS_PROOF_MAX_IDENTITIES) return 0;

  return DEMOS_PROOF_FIXED_BYTES + IDENTITIES * DEMOS_PROOF_IDENTITY_BYTES;
}
