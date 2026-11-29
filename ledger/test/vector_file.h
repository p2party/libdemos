#ifndef DEMOS_LEDGER_VECTOR_FILE_H
#define DEMOS_LEDGER_VECTOR_FILE_H

/* One vector of ledger/vectors/v2.json, read into what
 * demos_ledger_check_move takes: the vectors test, the sweeps and the
 * threads test read the file through this, and the fuzz seeds are written
 * from it. */

#include <stdlib.h>
#include <string.h>

#include "codes.h"
#include "fuzz_input.h"
#include "json.h"

/* A vector's inputs, read from the file. */
struct test_vector
{
  char name[80];
  struct demos_check_input in;
  uint8_t *wire;
  uint8_t *keys[DEMOS_CHECK_MAX_AUTHS][2];
  int code;
};

static inline void
test_vector_free(struct test_vector *v)
{
  free(v->wire);
  for (size_t i = 0; i < DEMOS_CHECK_MAX_AUTHS; i++)
  {
    free(v->keys[i][0]);
    free(v->keys[i][1]);
  }
}

/* A record's key: a hexadecimal string, empty for a record without one
 * (NULL, 0). The buffer goes to *buffer, for test_vector_free. */
static inline int
test_vector_key(const struct json *s, const uint8_t **key, size_t *len,
                uint8_t **buffer)
{
  *buffer = json_hex_alloc(s, len);
  if (*buffer == NULL) return 0;
  *key = *len ? *buffer : NULL;
  return 1;
}

static inline int
test_vector_policy(const struct json *p, demos_ledger_policy *policy)
{
  memset(policy, 0, sizeof *policy);
  policy->spend_suites = (uint32_t)json_int(json_get(p, "spend_suites"));
  policy->receive_suites = (uint32_t)json_int(json_get(p, "receive_suites"));
  policy->consensus_suites
      = (uint32_t)json_int(json_get(p, "consensus_suites"));
  policy->kinds = (uint32_t)json_int(json_get(p, "kinds"));
  policy->amount_rule = (uint8_t)json_int(json_get(p, "amount_rule"));
  return json_hex(json_get(p, "chain_id"), policy->chain_id,
                  sizeof policy->chain_id)
         && json_u64(json_get(p, "max_expiry_ms"), &policy->max_expiry_ms);
}

static inline int
test_vector_read(const struct json *j, struct test_vector *v)
{
  const struct json *name = json_get(j, "name"), *auths = json_get(j, "auths");
  int expected = 0;

  memset(v, 0, sizeof *v);
  if (name == NULL || name->type != JSON_STRING || name->len >= sizeof v->name)
    return 0;
  memcpy(v->name, name->text, name->len);
  v->code = (int)json_int(json_get(j, "code"));

  /* The name of the expected result agrees with its code. */
  const struct json *expect = json_get(j, "expect");
  char word[64] = "";
  if (expect == NULL || expect->type != JSON_STRING
      || expect->len >= sizeof word)
    return 0;
  memcpy(word, expect->text, expect->len);
  if (strcmp(word, "accept") == 0
          ? v->code != 0
          : !code_of(word, &expected) || expected != v->code || v->code == 0)
    return 0;

  if (!test_vector_policy(json_get(j, "policy"), &v->in.policy)
      || !json_u64(json_get(j, "now_ms"), &v->in.now_ms)
      || json_count(auths) > DEMOS_CHECK_MAX_AUTHS)
    return 0;
  v->in.n_auths = json_count(auths);
  for (size_t i = 0; i < v->in.n_auths; i++)
  {
    const struct json *a = json_item(auths, i);
    demos_ledger_auth *auth = &v->in.auths[i];
    auth->kind = (uint8_t)json_int(json_get(a, "kind"));
    auth->suite = (uint8_t)json_int(json_get(a, "suite"));
    auth->consensus_suite = (uint8_t)json_int(json_get(a, "consensus_suite"));
    if (!json_hex(json_get(a, "id"), auth->id, DEMOS_LEDGER_HASH_BYTES)
        || !json_u64(json_get(a, "amount"), &auth->amount)
        || !json_hex(json_get(a, "commitment"), auth->commitment,
                     DEMOS_LEDGER_HASH_BYTES)
        || !test_vector_key(json_get(a, "public_key"), &auth->public_key,
                            &auth->public_key_len, &v->keys[i][0])
        || !test_vector_key(json_get(a, "consensus_public_key"),
                            &auth->consensus_public_key,
                            &auth->consensus_public_key_len, &v->keys[i][1]))
      return 0;
  }
  v->wire = json_hex_alloc(json_get(j, "wire"), &v->in.wire_len);
  v->in.wire = v->wire;
  return v->wire != NULL;
}

/* The vector of a name in the file's vector list, read into v; 1, or 0 if
 * there is none or it is malformed. */
static inline int
test_vector_named(const struct json *list, const char *name,
                  struct test_vector *v)
{
  for (size_t i = 0; i < json_count(list); i++)
  {
    const struct json *n = json_get(json_item(list, i), "name");
    if (n != NULL && n->type == JSON_STRING && n->len == strlen(name)
        && memcmp(n->text, name, n->len) == 0)
      return test_vector_read(json_item(list, i), v);
  }
  memset(v, 0, sizeof *v);
  return 0;
}

#endif
