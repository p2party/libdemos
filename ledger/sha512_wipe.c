/* The ledger compiles one file of the vendored libsodium: its SHA-512
 * (crypto_hash/sha512/cp/hash_sha512_cp.c), the only libsodium code that
 * move.c, the core's tagged hash and the core's ownership-proof statement
 * call. That file wipes its state with sodium_memzero, the only function it
 * takes from the rest of libsodium. libsodium defines it in sodium/utils.c,
 * which needs sodium/core.c and, through sodium_init, every primitive the
 * core library compiles. So the ledger defines it here through OpenSSL,
 * which it links anyway: OPENSSL_cleanse is OpenSSL's wipe, which the
 * compiler may not remove. The ledger hashes only public data, so the wipe
 * protects nothing secret; it keeps libsodium's contract. */

#include <openssl/crypto.h>

#include "../libsodium/src/libsodium/include/sodium/utils.h"

void
sodium_memzero(void *const pnt, const size_t len)
{
  OPENSSL_cleanse(pnt, len);
}
