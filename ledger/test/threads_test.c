/* Two threads check different moves 10,000 times each, at the same time, and
 * must get exactly the answers one thread got for the same moves: the same
 * code and the same result, byte for byte. Each thread has its own moves:
 * accepted ML-DSA-65 and SLH-DSA-SHA2-192s transfers and transfers rejected
 * at the signature, the opening, conservation and decoding, and, read from
 * the vectors file (ledger_threads_test FILE), a RECLAIM, each VALIDATOR
 * action and each evidence kind, each accepted and with a flipped
 * signature bit. */

#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../../__tests__/check.h"
#include "../signer.h"
#include "codes.h"
#include "files.h"
#include "fixtures.h"
#include "vector_file.h"

#define HASH DEMOS_LEDGER_HASH_BYTES
#define COIN UINT64_C(100000000)
#define ROUNDS 10000
#define TRANSFERS 5
#define KIND_VECTORS 8
#define MOVES_PER_THREAD (TRANSFERS + 2 * KIND_VECTORS)

struct move
{
  demos_ledger_policy policy;
  demos_ledger_auth auths[2];
  size_t n_auths;
  uint64_t now_ms;
  uint8_t wire[24000];
  size_t len;
  int code;
  demos_ledger_result result;
  struct test_vector vector; /* the keys of a vector's records */
};

struct worker
{
  pthread_t thread;
  struct move moves[MOVES_PER_THREAD];
  size_t mismatches;
};

static demos_ledger_test_key keys[3];

/* Move number `which` of a thread: a variant of one spend of `unit`. */
static int
make(struct move *m, const uint8_t suite, const uint32_t unit, const int which)
{
  demos_ledger_test_body body;
  uint8_t commitment[1][HASH];
  const demos_ledger_test_key *signers[1] = { &keys[suite] };

  fixture_body(&body, 0);
  fixture_input(&body, 0, &keys[suite], unit, COIN, commitment[0],
                &m->auths[0]);
  body.n_inputs = 1;
  fixture_unit_output(&body, 0, DEMOS_LEDGER_SUITE_ML_DSA_65, unit, COIN);
  body.n_outputs = 1;
  if (which == 3) body.outputs[0].amount = COIN + 1;
  m->policy = fixture_policy(0, DEMOS_LEDGER_TESTNET2_SPEND_SUITES);
  m->n_auths = 1;
  m->now_ms = FIXTURE_NOW_MS;
  m->len = demos_ledger_test_sign_move(&body, signers,
                                       (const uint8_t (*)[HASH])commitment,
                                       NULL, m->wire, sizeof m->wire);
  if (m->len == 0) return 0;
  if (which == 1) m->wire[m->len - 1] ^= 0x80;
  if (which == 2) m->auths[0].commitment[0] ^= 1;
  if (which == 4) m->len -= 1;
  m->code = demos_ledger_check_move(&m->policy, m->auths, 1, m->wire, m->len,
                                    FIXTURE_NOW_MS, &m->result);
  return 1;
}

static const char *const kind_vectors[KIND_VECTORS]
    = { "accept-reclaim",
        "accept-validator-register",
        "accept-validator-rotate-by-consensus-key",
        "accept-validator-rotate-by-operator-key",
        "accept-validator-endpoint",
        "accept-validator-retire",
        "accept-evidence-equivocation",
        "accept-evidence-execution-conflict" };

/* A thread's own copy of an accepted vector of the file, with its last
 * signature bit flipped when flipped is 1, checked once. */
static int
make_from_vector(struct move *m, const struct json *list, const char *name,
                 const int flipped)
{
  if (!test_vector_named(list, name, &m->vector)
      || m->vector.in.wire_len > sizeof m->wire || m->vector.in.n_auths > 2)
    return 0;
  m->policy = m->vector.in.policy;
  m->n_auths = m->vector.in.n_auths;
  memcpy(m->auths, m->vector.in.auths, m->n_auths * sizeof m->auths[0]);
  m->now_ms = m->vector.in.now_ms;
  memcpy(m->wire, m->vector.wire, m->vector.in.wire_len);
  m->len = m->vector.in.wire_len;
  if (flipped) m->wire[m->len - 1] ^= 1;
  m->code = demos_ledger_check_move(&m->policy, m->auths, m->n_auths, m->wire,
                                    m->len, m->now_ms, &m->result);
  return m->code == (flipped ? DEMOS_LEDGER_E_SIGNATURE : 0);
}

static void *
run(void *argument)
{
  struct worker *w = argument;

  for (size_t round = 0; round < ROUNDS; round++)
  {
    const struct move *m = &w->moves[round % MOVES_PER_THREAD];
    demos_ledger_result result;
    const int code = demos_ledger_check_move(
        &m->policy, m->auths, m->n_auths, m->wire, m->len, m->now_ms, &result);
    if (code != m->code || memcmp(&result, &m->result, sizeof result) != 0)
      w->mismatches++;
  }
  return NULL;
}

int
main(int argc, char **argv)
{
  static struct worker workers[2];
  int made = 1;
  size_t text_len = 0;

  if (argc != 2)
  {
    fprintf(stderr, "usage: %s FILE\n", argv[0]);
    return 2;
  }
  char *text = test_read_file(argv[1], &text_len);
  struct json *root = text ? json_parse(text, text_len) : NULL;
  const struct json *list = json_get(root, "vectors");

  for (uint8_t s = 1; s <= 2; s++)
    made = made && fixture_key(s, 0, &keys[s], NULL);
  for (size_t t = 0; t < 2; t++)
    for (int which = 0; which < TRANSFERS; which++)
      made = made
             && make(&workers[t].moves[which], (uint8_t)(1 + (which + t) % 2),
                     (uint32_t)(80 + 10 * t + (size_t)which), which);
  CHECK(made, "the transfers are made, and one thread checked each once");

  const int expected[TRANSFERS]
      = { 0, DEMOS_LEDGER_E_SIGNATURE, DEMOS_LEDGER_E_OPENING,
          DEMOS_LEDGER_E_CONSERVATION, DEMOS_LEDGER_E_TRUNCATED };
  int single = 1;
  for (size_t t = 0; t < 2; t++)
    for (int which = 0; which < TRANSFERS; which++)
      single = single && workers[t].moves[which].code == expected[which];
  CHECK(single,
        "one thread: each thread's five transfers are accepted, or rejected "
        "at the signature, the opening, conservation and decoding");

  int kinds = list != NULL;
  for (size_t t = 0; t < 2; t++)
    for (size_t k = 0; k < 2 * KIND_VECTORS; k++)
      kinds = kinds
              && make_from_vector(&workers[t].moves[TRANSFERS + k], list,
                                  kind_vectors[(k + t) % KIND_VECTORS],
                                  (int)(k / KIND_VECTORS));
  CHECK(kinds,
        "one thread: each thread's RECLAIM, four VALIDATOR actions and two "
        "evidence kinds are accepted, and rejected at the signature with a "
        "flipped bit");

  int started = 1;
  for (size_t t = 0; t < 2; t++)
    started
        = started
          && pthread_create(&workers[t].thread, NULL, run, &workers[t]) == 0;
  for (size_t t = 0; t < 2 && started; t++)
    pthread_join(workers[t].thread, NULL);

  CHECK(started && workers[0].mismatches == 0 && workers[1].mismatches == 0,
        "two threads checking their own moves %d times each at once get the "
        "single-threaded answers (%zu and %zu differ)",
        ROUNDS, workers[0].mismatches, workers[1].mismatches);

  for (size_t t = 0; t < 2; t++)
    for (size_t k = 0; k < MOVES_PER_THREAD; k++)
      test_vector_free(&workers[t].moves[k].vector);
  json_free(root);
  free(text);
  for (uint8_t s = 1; s <= 2; s++)
    demos_ledger_test_key_free(&keys[s]);
  return check_summary("threads");
}
