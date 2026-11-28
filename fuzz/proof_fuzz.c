#include "expand.h"

/* Ownership proofs.
 * Mode 0 feeds verify_proof arbitrary bytes: domain (32) || action (64) ||
 * now (8) || current commit (64) || proof. It must neither crash nor read
 * outside the proof, and a success must report the identity count that
 * the length implies.
 * Mode 1 builds a valid proof from keys and nonces derived from the input,
 * checks that it verifies, then applies one input-chosen change to the
 * proof, the domain, the action, the commit or the time; every change must
 * be rejected (the negative oracle the audit asked for). */

enum
{
  MAX_N = 4,
  H = crypto_hash_sha512_BYTES
};

static void
raw(const uint8_t *data, size_t size)
{
  if (size < 32 + 64 + 8 + H) return;

  uint64_t now = 0;
  for (int i = 0; i < 8; i++)
    now = (now << 8) | data[96 + i];

  const size_t PROOF_LEN = size - (32 + 64 + 8 + H);
  uint8_t *proof = malloc(PROOF_LEN ? PROOF_LEN : 1);
  FUZZ_ASSERT(proof != NULL);
  memcpy(proof, data + 32 + 64 + 8 + H, PROOF_LEN);

  const int res = verify_proof((unsigned int)PROOF_LEN, data, data + 32, now,
                               data + 104, proof);
  if (res > 0) FUZZ_ASSERT(PROOF_LEN == DEMOS_PROOF_LEN((unsigned int)res));

  free(proof);
}

static void
oracle(const uint8_t *data, size_t size)
{
  uint8_t material[MAX_N * (32 + 32) + 32 + 64 + H + 16];
  fuzz_expand(data, size, 1, material, sizeof material);

  const unsigned int n = 1 + material[0] % MAX_N;
  const unsigned int r = material[1] % n;
  const uint64_t expiry = 1 + (material[2] | (uint64_t)material[3] << 8);
  const uint8_t *seeds = material + 16;
  const uint8_t *nonces = seeds + MAX_N * 32;
  const uint8_t *domain = nonces + MAX_N * 32;
  const uint8_t *action = domain + 32;
  const uint8_t *previous = action + 64;

  uint8_t pks[MAX_N * 32], sks[MAX_N * 64], details[H], current[H];
  for (unsigned int i = 0; i < n; i++)
    FUZZ_ASSERT(keypair_from_seed(&pks[i * 32], &sks[i * 64], &seeds[i * 32])
                == 0);
  FUZZ_ASSERT(generate_commit_details(n, nonces, pks, details) == 0);
  FUZZ_ASSERT(commit(current, previous, details) == 0);

  const unsigned int PROOF_LEN = DEMOS_PROOF_LEN(n - r);
  uint8_t proof[DEMOS_PROOF_LEN(MAX_N)];
  FUZZ_ASSERT(generate_proof(PROOF_LEN, n, domain, action, expiry, current,
                             previous, nonces, pks, &sks[r * 64], proof)
              == 0);
  FUZZ_ASSERT(verify_proof(PROOF_LEN, domain, action, expiry, current, proof)
              == (int)(n - r));

  if (size < 4) return;

  /* One change chosen by the input. */
  const unsigned int where = data[1] % 5;
  const unsigned int position = data[2] | (unsigned int)data[3] << 8;
  const uint8_t mask = data[0] ? data[0] : 1;
  uint8_t changed_domain[32], changed_action[64], changed_current[H];
  memcpy(changed_domain, domain, 32);
  memcpy(changed_action, action, 64);
  memcpy(changed_current, current, H);
  uint64_t now = expiry;

  switch (where)
  {
  case 0:
    proof[position % PROOF_LEN] ^= mask;
    break;
  case 1:
    changed_domain[position % 32] ^= mask;
    break;
  case 2:
    changed_action[position % 64] ^= mask;
    break;
  case 3:
    changed_current[position % H] ^= mask;
    break;
  default:
    now = expiry + 1 + position;
    break;
  }

  FUZZ_ASSERT(verify_proof(PROOF_LEN, changed_domain, changed_action, now,
                           changed_current, proof)
              < 0);
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  if (size < 1) return 0;
  if (data[0] & 1) oracle(data + 1, size - 1);
  else
    raw(data + 1, size - 1);

  return 0;
}
