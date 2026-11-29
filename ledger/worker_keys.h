#ifndef DEMOS_LEDGER_WORKER_KEYS_H
#define DEMOS_LEDGER_WORKER_KEYS_H

#include "key_ops.h"

enum
{
  DEMOS_KEY_CONSENSUS = 1,
  DEMOS_KEY_SPENDING = 2
};
int demos_open_key_directory(const char *path);
int demos_worker_keygen(int directory, const char *name, uint8_t purpose,
                        uint8_t suite, const uint8_t *seed, size_t seed_len,
                        uint8_t *public_key, size_t *public_len);
EVP_PKEY *demos_worker_load_key(int directory, const char *name,
                                uint8_t *purpose, uint8_t *suite);
#endif
