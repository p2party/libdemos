/* Checks every vector of ledger/vectors/v2.json against the verifier, which
 * is all this program links: each wire, in a heap buffer of exactly its
 * length, must give the vector's code, and an accepted one its whole
 * result.
 *
 *   ledger_vectors_test FILE                   checks the vectors
 *   ledger_vectors_test FILE --provider-fault  expects a local fault, never a
 *       rejection, wherever a signature would be checked (run with an
 *       OpenSSL configuration that loads no signature algorithm)
 *   ledger_vectors_test FILE --corpus DIR      writes one fuzz input per
 *       vector to DIR */

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

#include "../../__tests__/check.h"
#include "codes.h"
#include "files.h"
#include "vector_file.h"

#define HASH DEMOS_LEDGER_HASH_BYTES

/* 1 if the result is the one the vector records. */
static int
same_result(const struct json *r, const demos_ledger_result *got)
{
  demos_ledger_result want;
  const struct json *inputs = json_get(r, "input_ids"),
                    *outputs = json_get(r, "outputs");
  uint64_t body_len = 0;

  memset(&want, 0, sizeof want);
  want.kind = (uint8_t)json_int(json_get(r, "kind"));
  body_len = (uint64_t)json_int(json_get(r, "body_len"));
  want.body_len = (size_t)body_len;
  want.n_inputs = json_count(inputs);
  want.n_outputs = json_count(outputs);
  if (want.n_inputs > DEMOS_LEDGER_MAX_INPUTS
      || want.n_outputs > DEMOS_LEDGER_MAX_OUTPUTS
      || !json_hex(json_get(r, "move_id"), want.move_id, HASH)
      || !json_hex(json_get(r, "witness_hash"), want.witness_hash, HASH)
      || !json_u64(json_get(r, "expiry_ms"), &want.expiry_ms)
      || !json_u64(json_get(r, "fee"), &want.fee))
    return 0;
  for (size_t i = 0; i < want.n_inputs; i++)
    if (!json_hex(json_item(inputs, i), want.input_ids[i], HASH)) return 0;
  for (size_t o = 0; o < want.n_outputs; o++)
  {
    const struct json *x = json_item(outputs, o);
    demos_ledger_output *out = &want.outputs[o];
    out->type = (uint8_t)json_int(json_get(x, "type"));
    out->suite = (uint8_t)json_int(json_get(x, "suite"));
    if (!json_hex(json_get(x, "commitment"), out->commitment, HASH)
        || !json_hex(json_get(x, "target"), out->target, HASH)
        || !json_u64(json_get(x, "amount"), &out->amount)
        || !json_hex(json_get(x, "id"), out->id, HASH))
      return 0;
  }
  /* Both structures were zeroed before they were filled. */
  return memcmp(&want, got, sizeof want) == 0;
}

/* The checks before the signatures cannot need a signature algorithm, so
 * only the codes that come from the signature stage may change: an
 * accepted move and a bad signature both become a local fault. */
static int
code_under_fault(const int code)
{
  return code == 0 || code == DEMOS_LEDGER_E_SIGNATURE ? DEMOS_LEDGER_E_PROVIDER
                                                       : code;
}

static int
write_corpus(const char *directory, const struct test_vector *v)
{
  char path[4096];
  uint8_t *bytes = malloc(fuzz_input_size(&v->in));

  if (bytes == NULL
      || (size_t)snprintf(path, sizeof path, "%s/%s", directory, v->name)
             >= sizeof path)
  {
    free(bytes);
    return 0;
  }
  const size_t len = fuzz_input_write(&v->in, bytes);
  FILE *f = fopen(path, "wb");
  int ok = f != NULL && fwrite(bytes, 1, len, f) == len;
  if (f != NULL && fclose(f) != 0) ok = 0;
  free(bytes);
  return ok;
}

int
main(int argc, char **argv)
{
  const int fault = argc == 3 && strcmp(argv[2], "--provider-fault") == 0;
  const int corpus = argc == 4 && strcmp(argv[2], "--corpus") == 0;

  if (!(argc == 2 || fault || corpus))
  {
    fprintf(stderr, "usage: %s FILE [--provider-fault | --corpus DIR]\n",
            argv[0]);
    return 2;
  }
  if (corpus)
  {
    char parent[4096];
    snprintf(parent, sizeof parent, "%s", argv[3]);
    char *slash = strrchr(parent, '/');
    if (slash != NULL)
    {
      *slash = '\0';
      mkdir(parent, 0755);
    }
    if (mkdir(argv[3], 0755) != 0 && errno != EEXIST)
    {
      fprintf(stderr, "cannot make %s\n", argv[3]);
      return 2;
    }
  }

  size_t len = 0;
  char *text = test_read_file(argv[1], &len);
  struct json *root = text ? json_parse(text, len) : NULL;
  const struct json *list = json_get(root, "vectors");
  const size_t n = json_count(list);
  size_t accepted = 0, rejected = 0, written = 0;

  CHECK(root != NULL && n > 0, "%s parses and holds %zu vectors", argv[1], n);
  for (size_t i = 0; i < n; i++)
  {
    struct test_vector v;
    demos_ledger_result result;

    if (!test_vector_read(json_item(list, i), &v))
    {
      CHECK(0, "vector %zu is well formed", i);
      test_vector_free(&v);
      continue;
    }
    if (corpus)
    {
      written += (size_t)write_corpus(argv[3], &v);
      test_vector_free(&v);
      continue;
    }

    const int want = fault ? code_under_fault(v.code) : v.code;
    const int got = demos_ledger_check_move(
        &v.in.policy, v.in.n_auths ? v.in.auths : NULL, v.in.n_auths, v.wire,
        v.in.wire_len, v.in.now_ms, &result);
    int same = got == want;
    if (same && got == 0)
      same = same_result(json_get(json_item(list, i), "result"), &result);
    CHECK(same, "%s: %s (expected %s)", v.name, code_name(got),
          code_name(want));
    if (v.code == 0) accepted++;
    else
      rejected++;
    test_vector_free(&v);
  }

  if (corpus)
    CHECK(written == n, "wrote %zu of %zu vectors to %s", written, n, argv[3]);
  else
    printf("%zu vectors: %zu accepted, %zu rejected%s\n", n, accepted, rejected,
           fault ? " (under a provider fault)" : "");
  json_free(root);
  free(text);
  return check_summary(corpus  ? "corpus"
                       : fault ? "provider-fault vector"
                               : "vector");
}
