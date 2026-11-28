/* Two threads check different moves 10,000 times each, at the same time, and
 * must get exactly the answers one thread got for the same moves: the same
 * code and the same result, byte for byte. Each thread has its own moves:
 * accepted ML-DSA-65 and SLH-DSA-SHA2-192s moves and moves rejected at the
 * signature, the opening, conservation and decoding. */

#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../../__tests__/check.h"
#include "../signer.h"
#include "codes.h"
#include "fixtures.h"

#define HASH DEMOS_LEDGER_HASH_BYTES
#define COIN UINT64_C(100000000)
#define ROUNDS 10000
#define MOVES_PER_THREAD 5

struct move
{
  demos_ledger_policy policy;
  demos_ledger_auth auths[1];
  uint8_t wire[24000];
  size_t len;
  int code;
  demos_ledger_result result;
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

static void *
run(void *argument)
{
  struct worker *w = argument;

  for (size_t round = 0; round < ROUNDS; round++)
  {
    const struct move *m = &w->moves[round % MOVES_PER_THREAD];
    demos_ledger_result result;
    const int code = demos_ledger_check_move(&m->policy, m->auths, 1, m->wire,
                                             m->len, FIXTURE_NOW_MS, &result);
    if (code != m->code || memcmp(&result, &m->result, sizeof result) != 0)
      w->mismatches++;
  }
  return NULL;
}

int
main(void)
{
  static struct worker workers[2];
  int made = 1;

  for (uint8_t s = 1; s <= 2; s++)
    made = made && fixture_key(s, 0, &keys[s], NULL);
  for (size_t t = 0; t < 2; t++)
    for (int which = 0; which < MOVES_PER_THREAD; which++)
      made = made
             && make(&workers[t].moves[which], (uint8_t)(1 + (which + t) % 2),
                     (uint32_t)(80 + 10 * t + (size_t)which), which);
  CHECK(made, "the moves are made, and one thread checked each once");

  const int expected[MOVES_PER_THREAD]
      = { 0, DEMOS_LEDGER_E_SIGNATURE, DEMOS_LEDGER_E_OPENING,
          DEMOS_LEDGER_E_CONSERVATION, DEMOS_LEDGER_E_TRUNCATED };
  int single = 1;
  for (size_t t = 0; t < 2; t++)
    for (int which = 0; which < MOVES_PER_THREAD; which++)
      single = single && workers[t].moves[which].code == expected[which];
  CHECK(single,
        "one thread: each thread's five moves are accepted, or rejected at "
        "the signature, the opening, conservation and decoding");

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

  for (uint8_t s = 1; s <= 2; s++)
    demos_ledger_test_key_free(&keys[s]);
  return check_summary("threads");
}
