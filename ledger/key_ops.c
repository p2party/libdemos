/* Key generation and signing shared by the custody worker and test fixtures. */
#include "key_ops.h"
#include "move_internal.h"
#include <openssl/core_names.h>
#include <openssl/err.h>
#include <openssl/params.h>
#include <string.h>

#define HASH DEMOS_LEDGER_HASH_BYTES

size_t
demos_key_seed_bytes(const uint8_t suite)
{
  switch (suite)
  {
  case DEMOS_LEDGER_SUITE_ML_DSA_65:
  case DEMOS_LEDGER_SUITE_ML_DSA_87:
  case DEMOS_LEDGER_SUITE_ML_DSA_44:
    return 32;
  case DEMOS_LEDGER_SUITE_SLH_DSA_SHA2_192S:
    return 3 * 24;
  case DEMOS_LEDGER_SUITE_SLH_DSA_SHAKE_256S:
    return 3 * 32;
  default:
    return 0;
  }
}

EVP_PKEY *
demos_key_from_seed(uint8_t suite, const uint8_t *seed, size_t len)
{
  const demos_ledger_suite_info *info = demos_ledger_suite(suite);
  EVP_PKEY *key = NULL;
  if (!info || !seed || len != demos_key_seed_bytes(suite)) return NULL;
  OSSL_PARAM params[] = { OSSL_PARAM_construct_octet_string(
                              "seed", (void *)(uintptr_t)seed, len),
                          OSSL_PARAM_construct_end() };
  EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(NULL, info->algorithm, NULL);
  if (!ctx || EVP_PKEY_keygen_init(ctx) != 1
      || EVP_PKEY_CTX_set_params(ctx, params) != 1
      || EVP_PKEY_generate(ctx, &key) != 1)
  {
    EVP_PKEY_free(key);
    key = NULL;
  }
  EVP_PKEY_CTX_free(ctx);
  return key;
}

int
demos_sign_digest(EVP_PKEY *key, uint8_t suite, const char *context,
                  const uint8_t message[HASH], int hedged, uint8_t *signature,
                  size_t capacity, size_t *written)
{
  const demos_ledger_suite_info *info = demos_ledger_suite(suite);
  int deterministic = !hedged;
  int ok = 0;

  if (key == NULL || info == NULL || capacity < info->signature_bytes) return 0;

  OSSL_PARAM params[3]
      = { OSSL_PARAM_construct_octet_string(OSSL_SIGNATURE_PARAM_CONTEXT_STRING,
                                            (void *)(uintptr_t)context,
                                            strlen(context)),
          OSSL_PARAM_construct_int(OSSL_SIGNATURE_PARAM_DETERMINISTIC,
                                   &deterministic),
          OSSL_PARAM_construct_end() };
  EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_pkey(NULL, key, NULL);
  EVP_SIGNATURE *algorithm = EVP_SIGNATURE_fetch(NULL, info->algorithm, NULL);
  size_t length = capacity;

  if (ctx != NULL && algorithm != NULL
      && EVP_PKEY_sign_message_init(ctx, algorithm, params) == 1
      && EVP_PKEY_sign(ctx, signature, &length, message, HASH) == 1
      && length == info->signature_bytes)
  {
    *written = length;
    ok = 1;
  }
  EVP_SIGNATURE_free(algorithm);
  EVP_PKEY_CTX_free(ctx);
  ERR_clear_error();
  return ok;
}
