#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../include/demos.h"
#include "../libsodium/src/libsodium/include/sodium/utils.h"
#include "check.h"

enum
{
  N = 6,
  H = crypto_hash_sha512_BYTES,
  PK = crypto_sign_ed25519_PUBLICKEYBYTES,
  SK = crypto_sign_ed25519_SECRETKEYBYTES,
  NONCE = crypto_auth_hmacsha512_KEYBYTES,
  SIG = crypto_sign_ed25519_BYTES,
  MAX_PROOF = DEMOS_PROOF_LEN(N)
};

static const uint64_t EXPIRY = 1000;

typedef struct
{
  uint8_t nonces[N * NONCE];
  uint8_t public_keys[N * PK];
  uint8_t secret_keys[N * SK];
  uint8_t previous[H];
  uint8_t current[H];
} ladder;

static uint8_t domain[DEMOS_PROOF_DOMAIN_BYTES];
static uint8_t action[DEMOS_PROOF_ACTION_BYTES];

static int
make_ladder(ladder *l)
{
  uint8_t details[crypto_auth_hmacsha512_BYTES];
  int res = generate_identities(N, l->nonces, l->public_keys, l->secret_keys);
  res |= generate_commit_details(N, l->nonces, l->public_keys, details);
  res |= random_bytes(H, l->previous);
  res |= commit(l->current, l->previous, details);

  return res;
}

static void
store_u64_be(uint8_t out[8], uint64_t value)
{
  for (int i = 7; i >= 0; i--)
  {
    out[i] = (uint8_t)value;
    value >>= 8;
  }
}

/* The signed message, built from the documentation in include/demos.h
 * independently of the library. */
static void
signed_message(uint8_t out[H], const uint8_t version, const uint8_t *dom,
               const uint8_t suite, const uint8_t *current,
               const uint8_t *previous, const uint64_t identities,
               const uint8_t *act, const uint64_t expiry)
{
  static const char tag[] = "demos/proof/v2";
  uint8_t input[1 + sizeof tag - 1 + 1 + DEMOS_PROOF_DOMAIN_BYTES + 1 + 2 * H
                + 8 + DEMOS_PROOF_ACTION_BYTES + 8];
  size_t at = 0;

  input[at++] = (uint8_t)(sizeof tag - 1);
  memcpy(&input[at], tag, sizeof tag - 1);
  at += sizeof tag - 1;
  input[at++] = version;
  memcpy(&input[at], dom, DEMOS_PROOF_DOMAIN_BYTES);
  at += DEMOS_PROOF_DOMAIN_BYTES;
  input[at++] = suite;
  memcpy(&input[at], current, H);
  at += H;
  memcpy(&input[at], previous, H);
  at += H;
  store_u64_be(&input[at], identities);
  at += 8;
  memcpy(&input[at], act, DEMOS_PROOF_ACTION_BYTES);
  at += DEMOS_PROOF_ACTION_BYTES;
  store_u64_be(&input[at], expiry);
  at += 8;

  crypto_hash_sha512(out, input, at);
}

static int
prove(const ladder *l, const unsigned int r, uint8_t *proof)
{
  return generate_proof(DEMOS_PROOF_LEN(N - r), N, domain, action, EXPIRY,
                        l->current, l->previous, l->nonces, l->public_keys,
                        &l->secret_keys[r * SK], proof);
}

/* Honest proofs at the first, a middle and the last identity verify and
 * return their precedence; the wire layout and the signed message are as
 * documented. */
static void
check_honest_proofs(const ladder *l)
{
  const unsigned int provers[3] = { 0, N / 2, N - 1 };
  for (unsigned int k = 0; k < 3; k++)
  {
    const unsigned int r = provers[k];
    uint8_t proof[MAX_PROOF], message[H], expiry_be[8];
    const unsigned int PROOF_LEN = DEMOS_PROOF_LEN(N - r);
    const int generated = prove(l, r, proof);
    const int now_zero
        = verify_proof(PROOF_LEN, domain, action, 0, l->current, proof);
    const int now_expiry
        = verify_proof(PROOF_LEN, domain, action, EXPIRY, l->current, proof);

    store_u64_be(expiry_be, EXPIRY);
    signed_message(message, DEMOS_PROOF_VERSION, domain,
                   DEMOS_PROOF_SUITE_ED25519, l->current, l->previous, N - r,
                   action, EXPIRY);
    const int layout
        = proof[0] == 2 && proof[1] == 1 && memcmp(&proof[2], expiry_be, 8) == 0
          && memcmp(&proof[10], l->previous, H) == 0
          && memcmp(&proof[10 + H], &l->public_keys[r * PK], PK) == 0
          && (r != 0 || memcmp(&proof[10 + H + PK], l->nonces, NONCE) == 0)
          && (r == N - 1
              || (memcmp(&proof[10 + H + DEMOS_PROOF_IDENTITY_BYTES],
                         &l->public_keys[(r + 1) * PK], PK)
                      == 0
                  && memcmp(&proof[10 + H + DEMOS_PROOF_IDENTITY_BYTES + PK],
                            &l->nonces[(r + 1) * NONCE], NONCE)
                         == 0))
          && crypto_sign_ed25519_verify_detached(
                 &proof[PROOF_LEN - SIG], message, H, &l->public_keys[r * PK])
                 == 0;

    CHECK(generated == 0 && now_zero == (int)(N - r)
              && now_expiry == (int)(N - r) && layout,
          "identity %u of %u proves with %u identities (verify returned %d "
          "and %d); the layout and the signed message match the "
          "documentation",
          r, N, N - r, now_zero, now_expiry);
  }
}

/* The audit's replay: a copied proof is worthless for any other action or
 * domain, down to a single changed bit. */
static void
check_replay(const ladder *l)
{
  uint8_t proof[MAX_PROOF], copy[MAX_PROOF];
  const unsigned int r = 1, PROOF_LEN = DEMOS_PROOF_LEN(N - r);
  prove(l, r, proof);
  memcpy(copy, proof, PROOF_LEN);

  uint8_t other_action[DEMOS_PROOF_ACTION_BYTES],
      other_domain[DEMOS_PROOF_DOMAIN_BYTES];
  random_bytes(sizeof other_action, other_action);
  random_bytes(sizeof other_domain, other_domain);

  const int owner
      = verify_proof(PROOF_LEN, domain, action, 1, l->current, proof);
  const int for_other_action
      = verify_proof(PROOF_LEN, domain, other_action, 1, l->current, copy);
  const int for_other_domain
      = verify_proof(PROOF_LEN, other_domain, action, 1, l->current, copy);
  CHECK(owner == (int)(N - r) && for_other_action == -8
            && for_other_domain == -8,
        "a copied proof does not verify for another action (%d) or another "
        "domain (%d); the original still does (%d)",
        for_other_action, for_other_domain, owner);

  unsigned int accepted = 0;
  for (size_t i = 0; i < sizeof domain * 8; i++)
  {
    domain[i / 8] ^= (uint8_t)(1u << (i % 8));
    if (verify_proof(PROOF_LEN, domain, action, 1, l->current, proof) != -8)
      accepted++;
    domain[i / 8] ^= (uint8_t)(1u << (i % 8));
  }
  for (size_t i = 0; i < sizeof action * 8; i++)
  {
    action[i / 8] ^= (uint8_t)(1u << (i % 8));
    if (verify_proof(PROOF_LEN, domain, action, 1, l->current, proof) != -8)
      accepted++;
    action[i / 8] ^= (uint8_t)(1u << (i % 8));
  }
  CHECK(accepted == 0,
        "every single-bit change of the domain or the action is rejected "
        "with -8 (%u not rejected)",
        accepted);
}

/* Altering any byte of the proof, or the commit it is checked against,
 * fails verification. */
static void
check_every_field(const ladder *l)
{
  uint8_t proof[MAX_PROOF], current[H];
  const unsigned int r = 2, PROOF_LEN = DEMOS_PROOF_LEN(N - r);
  prove(l, r, proof);

  unsigned int accepted = 0;
  for (unsigned int i = 0; i < PROOF_LEN; i++)
  {
    for (unsigned int bit = 0; bit < 8; bit += 7)
    {
      proof[i] ^= (uint8_t)(1u << bit);
      if (verify_proof(PROOF_LEN, domain, action, 1, l->current, proof) >= 0)
        accepted++;
      proof[i] ^= (uint8_t)(1u << bit);
    }
  }
  memcpy(current, l->current, H);
  for (unsigned int i = 0; i < H; i++)
  {
    current[i] ^= 1;
    if (verify_proof(PROOF_LEN, domain, action, 1, current, proof) != -7)
      accepted++;
    current[i] ^= 1;
  }
  CHECK(accepted == 0,
        "flipping the low or high bit of any of the %u proof bytes, or any "
        "byte of the current commit, fails verification (%u accepted)",
        PROOF_LEN, accepted);
}

/* The expiry is signed and enforced, and zero is never "no expiry". */
static void
check_expiry(const ladder *l)
{
  uint8_t proof[MAX_PROOF], message[H];
  const unsigned int r = 0, PROOF_LEN = DEMOS_PROOF_LEN(N - r);
  prove(l, r, proof);

  const int at_expiry
      = verify_proof(PROOF_LEN, domain, action, EXPIRY, l->current, proof);
  const int after_expiry
      = verify_proof(PROOF_LEN, domain, action, EXPIRY + 1, l->current, proof);
  CHECK(at_expiry == (int)N && after_expiry == -6,
        "a proof verifies until its expiry (%d) and not after it (%d)",
        at_expiry, after_expiry);

  uint8_t untouched[MAX_PROOF];
  memset(untouched, 0xA5, sizeof untouched);
  const int zero
      = generate_proof(PROOF_LEN, N, domain, action, 0, l->current, l->previous,
                       l->nonces, l->public_keys, l->secret_keys, untouched);
  unsigned int written = 0;
  for (size_t i = 0; i < sizeof untouched; i++)
    if (untouched[i] != 0xA5) written++;
  CHECK(zero == -2 && written == 0,
        "generate_proof refuses an expiry of 0 with -2 (%d, %u bytes "
        "written)",
        zero, written);

  /* Proofs that are correctly signed by identity r but carry an expiry of
   * 0, an unknown suite or an unknown version are rejected. */
  uint8_t forged[MAX_PROOF];
  memcpy(forged, proof, PROOF_LEN);
  memset(&forged[2], 0, 8);
  signed_message(message, 2, domain, 1, l->current, l->previous, N, action, 0);
  crypto_sign_ed25519_detached(&forged[PROOF_LEN - SIG], NULL, message, H,
                               l->secret_keys);
  const int no_expiry
      = verify_proof(PROOF_LEN, domain, action, 0, l->current, forged);

  memcpy(forged, proof, PROOF_LEN);
  forged[1] = 2;
  signed_message(message, 2, domain, 2, l->current, l->previous, N, action,
                 EXPIRY);
  crypto_sign_ed25519_detached(&forged[PROOF_LEN - SIG], NULL, message, H,
                               l->secret_keys);
  const int other_suite
      = verify_proof(PROOF_LEN, domain, action, 0, l->current, forged);

  memcpy(forged, proof, PROOF_LEN);
  forged[0] = 3;
  signed_message(message, 3, domain, 1, l->current, l->previous, N, action,
                 EXPIRY);
  crypto_sign_ed25519_detached(&forged[PROOF_LEN - SIG], NULL, message, H,
                               l->secret_keys);
  const int other_version
      = verify_proof(PROOF_LEN, domain, action, 0, l->current, forged);

  CHECK(no_expiry == -5 && other_suite == -4 && other_version == -3,
        "signed proofs with expiry 0 (%d), suite 2 (%d) or version 3 (%d) "
        "are rejected",
        no_expiry, other_suite, other_version);
}

/* What held before still holds: a bad signature and a wrong opening are
 * rejected. */
static void
check_signature_and_opening(const ladder *l)
{
  uint8_t proof[MAX_PROOF], tampered[MAX_PROOF], message[H];
  const unsigned int r = N - 2, PROOF_LEN = DEMOS_PROOF_LEN(N - r);
  const size_t SIGNATURE = PROOF_LEN - SIG;
  const size_t OPENING = 10 + H + PK;
  prove(l, r, proof);

  memcpy(tampered, proof, PROOF_LEN);
  memset(&tampered[SIGNATURE], 0, SIG);
  const int zeroed
      = verify_proof(PROOF_LEN, domain, action, 1, l->current, tampered);

  unsigned int flips_accepted = 0;
  for (size_t i = 0; i < SIG * 8; i++)
  {
    memcpy(tampered, proof, PROOF_LEN);
    tampered[SIGNATURE + i / 8] ^= (uint8_t)(1u << (i % 8));
    if (verify_proof(PROOF_LEN, domain, action, 1, l->current, tampered) != -8)
      flips_accepted++;
  }

  /* Identity 0 signs the right message, but identity r opens the proof. */
  memcpy(tampered, proof, PROOF_LEN);
  signed_message(message, 2, domain, 1, l->current, l->previous, N - r, action,
                 EXPIRY);
  crypto_sign_ed25519_detached(&tampered[SIGNATURE], NULL, message, H,
                               l->secret_keys);
  const int other_key
      = verify_proof(PROOF_LEN, domain, action, 1, l->current, tampered);

  CHECK(zeroed == -8 && flips_accepted == 0 && other_key == -8,
        "a zeroed signature (%d), each of the 512 single-bit signature "
        "changes (%u accepted) and a signature by another identity (%d) are "
        "rejected",
        zeroed, flips_accepted, other_key);

  /* A wrong opening: the chain key, a later nonce or the previous commit
   * changed, or an attacker's own key in place of pk_r, correctly signed by
   * that key. */
  uint8_t attacker_pk[PK], attacker_sk[SK];
  keypair(attacker_pk, attacker_sk);
  int wrong_opening[4];
  memcpy(tampered, proof, PROOF_LEN);
  tampered[OPENING] ^= 1;
  wrong_opening[0]
      = verify_proof(PROOF_LEN, domain, action, 1, l->current, tampered);
  memcpy(tampered, proof, PROOF_LEN);
  tampered[OPENING + NONCE + PK] ^= 1;
  wrong_opening[1]
      = verify_proof(PROOF_LEN, domain, action, 1, l->current, tampered);
  memcpy(tampered, proof, PROOF_LEN);
  tampered[10] ^= 1;
  wrong_opening[2]
      = verify_proof(PROOF_LEN, domain, action, 1, l->current, tampered);
  memcpy(tampered, proof, PROOF_LEN);
  memcpy(&tampered[10 + H], attacker_pk, PK);
  crypto_sign_ed25519_detached(&tampered[SIGNATURE], NULL, message, H,
                               attacker_sk);
  wrong_opening[3]
      = verify_proof(PROOF_LEN, domain, action, 1, l->current, tampered);
  sodium_memzero(attacker_sk, sizeof attacker_sk);

  CHECK(wrong_opening[0] == -7 && wrong_opening[1] == -7
            && wrong_opening[2] == -7 && wrong_opening[3] == -7,
        "a changed chain key (%d), later nonce (%d) or previous commit (%d), "
        "and another signer's key in the opening (%d), are rejected with -7",
        wrong_opening[0], wrong_opening[1], wrong_opening[2], wrong_opening[3]);
}

static void
check_generate_errors(const ladder *l)
{
  uint8_t proof[MAX_PROOF], stranger_pk[PK], stranger_sk[SK];
  int res[6];
  keypair(stranger_pk, stranger_sk);

  res[0] = generate_proof(DEMOS_PROOF_LEN(1), 0, domain, action, EXPIRY,
                          l->current, l->previous, l->nonces, l->public_keys,
                          l->secret_keys, proof);
  /* Far more identities than the arrays hold: rejected before any read. */
  res[1] = generate_proof(DEMOS_PROOF_LEN(1), DEMOS_PROOF_MAX_IDENTITIES + 1,
                          domain, action, EXPIRY, l->current, l->previous,
                          l->nonces, l->public_keys, l->secret_keys, proof);
  res[2] = generate_proof(DEMOS_PROOF_LEN(N) - 1, N, domain, action, EXPIRY,
                          l->current, l->previous, l->nonces, l->public_keys,
                          l->secret_keys, proof);
  res[3] = generate_proof(DEMOS_PROOF_LEN(N), N, domain, action, EXPIRY,
                          l->current, l->previous, l->nonces, l->public_keys,
                          stranger_sk, proof);
  res[4] = generate_proof(DEMOS_PROOF_LEN(N - 1), N, domain, action, EXPIRY,
                          l->current, l->previous, l->nonces, l->public_keys,
                          l->secret_keys, proof);
  CHECK(res[0] == -1 && res[1] == -1 && res[2] == -3 && res[3] == -4
            && res[4] == -5,
        "generate_proof rejects no identities (%d), too many identities "
        "(%d), a malformed length (%d), a foreign key (%d) and a length for "
        "another position (%d)",
        res[0], res[1], res[2], res[3], res[4]);

  /* The identities do not open this commit: nothing secret stays in the
   * proof buffer, which held the opening s_0 = nonce_0 by then. */
  uint8_t wrong_commit[H];
  memcpy(wrong_commit, l->current, H);
  wrong_commit[0] ^= 1;
  res[5] = generate_proof(DEMOS_PROOF_LEN(N), N, domain, action, EXPIRY,
                          wrong_commit, l->previous, l->nonces, l->public_keys,
                          l->secret_keys, proof);
  unsigned int left = 0;
  for (unsigned int i = 0; i < DEMOS_PROOF_LEN(N); i++)
    if (proof[i] != 0) left++;
  CHECK(res[5] == -6 && left == 0,
        "generate_proof for a commit the identities do not open returns -6 "
        "and wipes the proof (%d, %u bytes left)",
        res[5], left);

  sodium_memzero(stranger_sk, sizeof stranger_sk);
}

/* Lengths below one identity or between whole identities are rejected
 * before the proof is read; the buffers are exactly as long as claimed. */
static void
check_verify_lengths(const ladder *l)
{
  unsigned int wrong = 0;
  for (unsigned int len = 0; len <= DEMOS_PROOF_LEN(1) + 1; len++)
  {
    if (len == DEMOS_PROOF_LEN(1)) continue;
    uint8_t *proof = calloc(len == 0 ? 1 : len, 1);
    if (proof == NULL)
    {
      wrong++;
      continue;
    }
    const int expected = len < DEMOS_PROOF_LEN(1) ? -1 : -2;
    if (verify_proof(len, domain, action, 1, l->current, proof) != expected)
      wrong++;
    free(proof);
  }
  CHECK(wrong == 0,
        "proof lengths of 0 to 201 bytes are rejected with -1 and 203 bytes "
        "with -2 (%u wrong)",
        wrong);
}

int
main(void)
{
  ladder *l = malloc(sizeof *l);
  if (l == NULL || make_ladder(l) != 0)
  {
    printf("ERROR: could not build a ladder\n");
    free(l);
    return 1;
  }
  random_bytes(sizeof domain, domain);
  random_bytes(sizeof action, action);

  check_honest_proofs(l);
  check_replay(l);
  check_every_field(l);
  check_expiry(l);
  check_signature_and_opening(l);
  check_generate_errors(l);
  check_verify_lengths(l);

  sodium_memzero(l, sizeof *l);
  free(l);

  return check_summary("commitment proof");
}
