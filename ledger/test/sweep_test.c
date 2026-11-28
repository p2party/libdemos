/* Sweeps over a valid move.
 *
 *   ledger_sweep_test bit-flips   flips every bit of the public key and of
 *       the signature of an ML-DSA-65 move, every bit of the public key and
 *       one bit of every signature byte of an SLH-DSA-SHA2-192s move, and
 *       requires each to be rejected for the reason it must be: a changed
 *       key no longer opens the commitment; with the record changed to the
 *       changed key's commitment, the signature no longer verifies; a
 *       changed signature does not verify.
 *   ledger_sweep_test truncation  checks every prefix of a valid wire, and
 *       the wire followed by 1 and by 4,096 bytes, each in a heap buffer of
 *       exactly its length, so that a sanitizer build reports any read past
 *       the end. */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../../__tests__/check.h"
#include "../move_internal.h"
#include "../signer.h"
#include "codes.h"
#include "fixtures.h"

#define HASH DEMOS_LEDGER_HASH_BYTES
#define COIN UINT64_C(100000000)

struct move
{
  demos_ledger_test_body body;
  const demos_ledger_test_key *signers[DEMOS_LEDGER_TEST_MAX_INPUTS];
  uint8_t commitments[DEMOS_LEDGER_TEST_MAX_INPUTS][HASH];
  demos_ledger_auth auths[DEMOS_LEDGER_TEST_MAX_INPUTS];
  demos_ledger_policy policy;
  uint8_t wire[DEMOS_LEDGER_MAX_WIRE_BYTES];
  size_t len;
};

static struct move move;
static demos_ledger_test_key keys[3];

static int
check(const uint8_t *wire, const size_t len)
{
  demos_ledger_result r;
  return demos_ledger_check_move(&move.policy, move.auths, move.body.n_inputs,
                                 wire, len, FIXTURE_NOW_MS, &r);
}

/* The suites' keys spend one unit each to a unit and a position output. */
static int
make_move(const uint8_t *suites, const size_t n)
{
  memset(&move, 0, sizeof move);
  fixture_body(&move.body, 0);
  for (size_t i = 0; i < n; i++)
  {
    fixture_input(&move.body, i, &keys[suites[i]], (uint32_t)(70 + i), COIN,
                  move.commitments[i], &move.auths[i]);
    move.signers[i] = &keys[suites[i]];
  }
  move.body.n_inputs = n;
  fixture_unit_output(&move.body, 0, DEMOS_LEDGER_SUITE_ML_DSA_65, 40, COIN);
  fixture_position_output(&move.body, 1, DEMOS_LEDGER_SUITE_SLH_DSA_SHA2_192S,
                          5, 41, (uint64_t)n * COIN - COIN);
  move.body.n_outputs = n > 1 ? 2 : 1;
  if (n == 1) move.body.outputs[0].amount = COIN;
  move.policy = fixture_policy(0, DEMOS_LEDGER_TESTNET2_SPEND_SUITES);
  move.len = demos_ledger_test_sign_move(
      &move.body, move.signers, (const uint8_t (*)[HASH])move.commitments, NULL,
      move.wire, sizeof move.wire);
  return move.len > 0 && check(move.wire, move.len) == 0;
}

/* The commitment the record would need for the key as it is now in the
 * wire. */
static void
recommit(const size_t key_at, const size_t key_len)
{
  demos_ledger_test_commitment(
      DEMOS_LEDGER_TAG_OWNER, move.body.chain_id, move.body.inputs[0].suite,
      move.body.inputs[0].nonce_hash, &move.wire[key_at], key_len,
      move.auths[0].commitment);
}

static void
sweep_suite(const uint8_t suite, const int every_signature_bit)
{
  const demos_ledger_suite_info *info = demos_ledger_suite(suite);
  const uint8_t suites[1] = { suite };

  if (!make_move(suites, 1))
  {
    CHECK(0, "%s: the move to sweep is accepted", info->algorithm);
    return;
  }

  const size_t key_at
      = DEMOS_LEDGER_HEADER_BYTES + DEMOS_LEDGER_INPUT_FIXED_BYTES;
  const size_t key_len = info->public_key_bytes;
  const size_t signature_at = move.len - info->signature_bytes;
  uint8_t commitment[HASH];
  size_t key_flips = 0, opening = 0, signature = 0, signature_flips = 0;
  size_t wrong = 0;

  memcpy(commitment, move.auths[0].commitment, HASH);
  for (size_t byte = 0; byte < key_len; byte++)
    for (int bit = 0; bit < 8; bit++)
    {
      move.wire[key_at + byte] ^= (uint8_t)(1u << bit);
      key_flips++;
      int res = check(move.wire, move.len);
      if (res == DEMOS_LEDGER_E_OPENING) opening++;
      else
        wrong++;
      recommit(key_at, key_len);
      res = check(move.wire, move.len);
      if (res == DEMOS_LEDGER_E_SIGNATURE) signature++;
      else
        wrong++;
      memcpy(move.auths[0].commitment, commitment, HASH);
      move.wire[key_at + byte] ^= (uint8_t)(1u << bit);
    }

  size_t rejected = 0;
  for (size_t byte = 0; byte < info->signature_bytes; byte++)
    for (int bit = 0; bit < 8; bit++)
    {
      if (!every_signature_bit && bit != (int)(byte % 8)) continue;
      move.wire[signature_at + byte] ^= (uint8_t)(1u << bit);
      signature_flips++;
      if (check(move.wire, move.len) == DEMOS_LEDGER_E_SIGNATURE) rejected++;
      else
        wrong++;
      move.wire[signature_at + byte] ^= (uint8_t)(1u << bit);
    }

  CHECK(opening == key_flips && signature == key_flips
            && rejected == signature_flips && wrong == 0
            && check(move.wire, move.len) == 0,
        "%s: %zu flips of the %zu-byte public key fail to open the "
        "commitment (%zu) and, against the changed key's own commitment, "
        "fail the signature (%zu); %zu flips of the %zu-byte signature (%s) "
        "fail the signature (%zu); %zu other results",
        info->algorithm, key_flips, key_len, opening, signature,
        signature_flips, (size_t)info->signature_bytes,
        every_signature_bit ? "every bit" : "bit i mod 8 of byte i", rejected,
        wrong);
}

static int
check_copy(const uint8_t *wire, const size_t len, const size_t copied)
{
  uint8_t *exact = malloc(len ? len : 1);

  if (exact == NULL) return DEMOS_LEDGER_E_ARGUMENT;
  memcpy(exact, wire, copied);
  if (len > copied) memset(&exact[copied], 0, len - copied);
  const int res = check(exact, len);
  free(exact);
  return res;
}

static void
sweep_truncation(void)
{
  const uint8_t suites[2]
      = { DEMOS_LEDGER_SUITE_ML_DSA_65, DEMOS_LEDGER_SUITE_SLH_DSA_SHA2_192S };

  if (!make_move(suites, 2))
  {
    CHECK(0, "the move to truncate is accepted");
    return;
  }

  size_t truncated = 0, other = 0;
  for (size_t len = 0; len < move.len; len++)
  {
    const int res = check_copy(move.wire, len, len);
    if (res == DEMOS_LEDGER_E_TRUNCATED) truncated++;
    else
      other++;
  }
  const int one = check_copy(move.wire, move.len + 1, move.len);
  const int page = check_copy(move.wire, move.len + 4096, move.len);
  CHECK(truncated == move.len && other == 0,
        "every prefix of the %zu-byte move (inputs of suites 1 and 2, a unit "
        "and a position output), from 0 to %zu bytes, is truncated (%zu), "
        "none otherwise (%zu)",
        move.len, move.len - 1, truncated, other);
  CHECK(one == DEMOS_LEDGER_E_TRAILING && page == DEMOS_LEDGER_E_TRAILING,
        "the move followed by 1 byte (%s) and by 4,096 bytes (%s) has "
        "trailing bytes",
        code_name(one), code_name(page));
}

int
main(int argc, char **argv)
{
  const int flips = argc == 2 && strcmp(argv[1], "bit-flips") == 0;
  const int truncation = argc == 2 && strcmp(argv[1], "truncation") == 0;

  if (!flips && !truncation)
  {
    fprintf(stderr, "usage: %s bit-flips | truncation\n", argv[0]);
    return 2;
  }
  for (uint8_t s = 1; s <= 2; s++)
    if (!fixture_key(s, 0, &keys[s], NULL))
    {
      printf("FAIL: cannot make the key of suite %u\n", (unsigned)s);
      return 1;
    }

  if (flips)
  {
    sweep_suite(DEMOS_LEDGER_SUITE_ML_DSA_65, 1);
    sweep_suite(DEMOS_LEDGER_SUITE_SLH_DSA_SHA2_192S, 0);
  }
  else
    sweep_truncation();

  for (uint8_t s = 1; s <= 2; s++)
    demos_ledger_test_key_free(&keys[s]);
  return check_summary(flips ? "bit-flip" : "truncation");
}
