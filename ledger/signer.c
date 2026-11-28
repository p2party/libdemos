/* The test signer (signer.h). Test builds only. */

#include <string.h>

#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/params.h>

#include "move_internal.h"
#include "signer.h"

#define HASH DEMOS_LEDGER_HASH_BYTES

size_t
demos_ledger_test_seed_bytes(const uint8_t suite)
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

int
demos_ledger_test_key_from_seed(const uint8_t suite, const uint8_t *seed,
                                const size_t seed_len,
                                demos_ledger_test_key *key)
{
  const demos_ledger_suite_info *info = demos_ledger_suite(suite);
  EVP_PKEY_CTX *ctx = NULL;
  int ok = 0;

  memset(key, 0, sizeof *key);
  if (info == NULL || seed_len != demos_ledger_test_seed_bytes(suite)) return 0;

  const int ml_dsa = suite == DEMOS_LEDGER_SUITE_ML_DSA_65
                     || suite == DEMOS_LEDGER_SUITE_ML_DSA_87
                     || suite == DEMOS_LEDGER_SUITE_ML_DSA_44;
  OSSL_PARAM params[2] = { OSSL_PARAM_construct_octet_string(
                               ml_dsa ? OSSL_PKEY_PARAM_ML_DSA_SEED
                                      : OSSL_PKEY_PARAM_SLH_DSA_SEED,
                               (void *)(uintptr_t)seed, seed_len),
                           OSSL_PARAM_construct_end() };

  ctx = EVP_PKEY_CTX_new_from_name(NULL, info->algorithm, NULL);
  if (ctx != NULL && EVP_PKEY_keygen_init(ctx) == 1
      && EVP_PKEY_CTX_set_params(ctx, params) == 1
      && EVP_PKEY_generate(ctx, &key->key) == 1
      && EVP_PKEY_get_octet_string_param(
             key->key, OSSL_PKEY_PARAM_PUB_KEY, key->public_key,
             sizeof key->public_key, &key->public_key_len)
             == 1
      && key->public_key_len == info->public_key_bytes)
  {
    key->suite = suite;
    ok = 1;
  }
  EVP_PKEY_CTX_free(ctx);
  if (!ok) demos_ledger_test_key_free(key);
  return ok;
}

void
demos_ledger_test_key_free(demos_ledger_test_key *key)
{
  EVP_PKEY_free(key->key);
  OPENSSL_cleanse(key, sizeof *key);
}

int
demos_ledger_test_sign(const demos_ledger_test_key *key, const char *context,
                       const int hedged, const uint8_t message[HASH],
                       uint8_t *signature, const size_t capacity,
                       size_t *written)
{
  const demos_ledger_suite_info *info = demos_ledger_suite(key->suite);
  int deterministic = !hedged;
  int ok = 0;

  if (info == NULL || capacity < info->signature_bytes) return 0;

  OSSL_PARAM params[3]
      = { OSSL_PARAM_construct_octet_string(OSSL_SIGNATURE_PARAM_CONTEXT_STRING,
                                            (void *)(uintptr_t)context,
                                            strlen(context)),
          OSSL_PARAM_construct_int(OSSL_SIGNATURE_PARAM_DETERMINISTIC,
                                   &deterministic),
          OSSL_PARAM_construct_end() };
  EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_pkey(NULL, key->key, NULL);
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

void
demos_ledger_test_sha512(const uint8_t *data, const size_t len,
                         uint8_t out[HASH])
{
  unsigned int written = 0;

  if (EVP_Digest(data, len, out, &written, EVP_sha512(), NULL) != 1
      || written != HASH)
    memset(out, 0, HASH);
}

void
demos_ledger_test_commitment(
    const char *tag, const uint8_t chain_id[DEMOS_LEDGER_CHAIN_ID_BYTES],
    const uint8_t suite, const uint8_t nonce_hash[HASH],
    const uint8_t *public_key, const size_t public_key_len, uint8_t out[HASH])
{
  uint8_t pk_hash[HASH];

  demos_ledger_test_sha512(public_key, public_key_len, pk_hash);
  const demos_ledger_part parts[4]
      = { { chain_id, DEMOS_LEDGER_CHAIN_ID_BYTES },
          { &suite, 1 },
          { nonce_hash, HASH },
          { pk_hash, HASH } };
  demos_ledger_tagged_hash(tag, parts, 4, out);
}

/* The body under construction: put fails once the capacity is reached. */
struct writer
{
  uint8_t *out;
  size_t capacity;
  size_t len;
  int full;
};

static void
put(struct writer *w, const void *data, const size_t n)
{
  if (w->full || n > w->capacity - w->len)
  {
    w->full = 1;
    return;
  }
  if (n > 0) memcpy(&w->out[w->len], data, n);
  w->len += n;
}

static void
put_u8(struct writer *w, const uint8_t value)
{
  put(w, &value, 1);
}

static void
put_u64(struct writer *w, const uint64_t value)
{
  uint8_t bytes[8];

  for (int i = 0; i < 8; i++)
    bytes[i] = (uint8_t)(value >> (56 - 8 * i));
  put(w, bytes, 8);
}

size_t
demos_ledger_test_encode_body(const demos_ledger_test_body *body, uint8_t *out,
                              const size_t capacity)
{
  struct writer w = { out, capacity, 0, 0 };

  if (body->n_inputs > DEMOS_LEDGER_TEST_MAX_INPUTS
      || body->n_outputs > DEMOS_LEDGER_TEST_MAX_OUTPUTS
      || body->extra_len > 0xffff)
    return 0;

  put_u8(&w, DEMOS_LEDGER_MAGIC_0);
  put_u8(&w, DEMOS_LEDGER_MAGIC_1);
  put_u8(&w, DEMOS_LEDGER_FORMAT_VERSION);
  put_u8(&w, body->kind);
  put(&w, body->chain_id, DEMOS_LEDGER_CHAIN_ID_BYTES);
  put_u64(&w, body->expiry_ms);
  put_u64(&w, body->fee);
  put_u8(&w, (uint8_t)body->n_inputs);
  put_u8(&w, (uint8_t)body->n_outputs);
  put_u8(&w, (uint8_t)(body->extra_len >> 8));
  put_u8(&w, (uint8_t)body->extra_len);

  for (size_t i = 0; i < body->n_inputs; i++)
  {
    const demos_ledger_test_input *in = &body->inputs[i];

    put(&w, in->unit_id, HASH);
    put_u8(&w, in->suite);
    put(&w, in->nonce_hash, HASH);
    put(&w, in->public_key, in->public_key_len);
  }
  for (size_t o = 0; o < body->n_outputs; o++)
  {
    const demos_ledger_output *output = &body->outputs[o];

    put_u8(&w, output->type);
    if (output->type == DEMOS_LEDGER_OUTPUT_POSITION)
      put(&w, output->target, HASH);
    put_u8(&w, output->suite);
    put(&w, output->commitment, HASH);
    put_u64(&w, output->amount);
  }
  put(&w, body->extra, body->extra_len);

  return w.full ? 0 : w.len;
}

size_t
demos_ledger_test_sign_move(const demos_ledger_test_body *body,
                            const demos_ledger_test_key *const *keys,
                            const uint8_t (*commitments)[HASH],
                            const demos_ledger_test_sign_options *options,
                            uint8_t *wire, const size_t capacity)
{
  static const demos_ledger_test_sign_options right
      = { NULL, NULL, NULL, NULL, 0 };
  const demos_ledger_test_sign_options *o = options ? options : &right;
  uint8_t move_id[HASH];

  size_t len = demos_ledger_test_encode_body(body, wire, capacity);
  if (len == 0) return 0;

  const demos_ledger_part part = { wire, len };
  demos_ledger_tagged_hash(o->move_id_tag ? o->move_id_tag
                                          : DEMOS_LEDGER_TAG_MOVE_ID,
                           &part, 1, move_id);

  for (size_t i = 0; i < body->n_inputs; i++)
  {
    uint8_t statement[HASH];
    size_t written = 0;

    demos_ledger_statement(
        o->domain ? o->domain : body->chain_id, body->inputs[i].suite,
        commitments[i], body->inputs[i].unit_id,
        o->action ? o->action : move_id, body->expiry_ms, statement);
    if (!demos_ledger_test_sign(
            keys[i], o->context ? o->context : DEMOS_LEDGER_CONTEXT_MOVE,
            o->hedged, statement, &wire[len], capacity - len, &written))
      return 0;
    len += written;
  }
  return len;
}
