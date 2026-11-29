#ifndef DEMOS_LEDGER_KEY_OPS_H
#define DEMOS_LEDGER_KEY_OPS_H

#include "../include/demos_ledger.h"
#include <openssl/evp.h>

/* Private to executables that create keys. Neither verifier library links this
 * code. */
size_t demos_key_seed_bytes(uint8_t suite);
EVP_PKEY *demos_key_from_seed(uint8_t suite, const uint8_t *seed, size_t len);
int demos_sign_digest(EVP_PKEY *key, uint8_t suite, const char *context,
                      const uint8_t message[DEMOS_LEDGER_HASH_BYTES],
                      int hedged, uint8_t *signature, size_t capacity,
                      size_t *written);

#endif
