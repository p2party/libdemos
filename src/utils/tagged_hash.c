#include <stdint.h>
#include <string.h>

#include "../../libsodium/src/libsodium/include/sodium/crypto_hash_sha512.h"

/* TH(tag, m) = SHA-512(len(tag) || tag || m), with len(tag) as one byte.
 * This is the construction of the ledger's tagged hashes. A tag gives every
 * hash input its own domain: the first byte of a tagged input is the tag's
 * length, never the 0x00 or 0x01 that starts a Merkle leaf or node, and its
 * length differs from both. */

/* Domain of commit(): TH(DEMOS_COMMIT_TAG, details || previous commit). */
#define DEMOS_COMMIT_TAG "demos/commit/v2"

static void
demos_tagged_hash_init(crypto_hash_sha512_state *state, const char *tag)
{
  const size_t TAG_LEN = strlen(tag);
  const uint8_t length = (uint8_t)TAG_LEN;

  crypto_hash_sha512_init(state);
  crypto_hash_sha512_update(state, &length, 1);
  crypto_hash_sha512_update(state, (const uint8_t *)tag, TAG_LEN);
}
