#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "../include/demos.h"

/* Linked against the shared libdemos with every symbol of this program
 * exported (-rdynamic). The program defines its own verify and its own
 * crypto_sign_ed25519_verify_detached, both accepting everything, the way an
 * unrelated application helper might. If libdemos reached either through an
 * interposable symbol, verify_proof would accept a proof with a broken
 * signature. It must not. */

int
verify(const unsigned int DATA_LEN, const uint8_t *data,
       const uint8_t public_key[crypto_sign_ed25519_PUBLICKEYBYTES],
       const uint8_t signature[crypto_sign_ed25519_BYTES])
{
  (void)DATA_LEN;
  (void)data;
  (void)public_key;
  (void)signature;

  return 0;
}

int
crypto_sign_ed25519_verify_detached(const unsigned char *sig,
                                    const unsigned char *m,
                                    unsigned long long mlen,
                                    const unsigned char *pk)
{
  (void)sig;
  (void)m;
  (void)mlen;
  (void)pk;

  return 0;
}

enum
{
  N = 2,
  PROOF_LEN = DEMOS_PROOF_LEN(N)
};

int
main(void)
{
  uint8_t nonces[N * crypto_auth_hmacsha512_KEYBYTES];
  uint8_t public_keys[N * crypto_sign_ed25519_PUBLICKEYBYTES];
  uint8_t secret_keys[N * crypto_sign_ed25519_SECRETKEYBYTES];
  uint8_t details[crypto_auth_hmacsha512_BYTES];
  uint8_t previous[crypto_hash_sha512_BYTES], current[crypto_hash_sha512_BYTES];
  uint8_t domain[DEMOS_PROOF_DOMAIN_BYTES] = { 1 };
  uint8_t action[DEMOS_PROOF_ACTION_BYTES] = { 2 };
  uint8_t proof[PROOF_LEN];

  if (generate_identities(N, nonces, public_keys, secret_keys) != 0
      || generate_commit_details(N, nonces, public_keys, details) != 0
      || random_bytes(sizeof previous, previous) != 0
      || commit(current, previous, details) != 0
      || generate_proof(PROOF_LEN, N, domain, action, 10, current, previous,
                        nonces, public_keys, secret_keys, proof)
             != 0)
  {
    printf("ERROR: could not build a proof\n");
    return 2;
  }

  const int honest = verify_proof(PROOF_LEN, domain, action, 1, current, proof);
  proof[PROOF_LEN - 1] ^= 1;
  const int broken = verify_proof(PROOF_LEN, domain, action, 1, current, proof);
  const int own = verify(0, NULL, NULL, NULL);

  printf("%s: with the application's own accept-all verify (returns %d), "
         "verify_proof accepts the honest proof (%d) and rejects a broken "
         "signature (%d)\n",
         honest == N && broken == -8 && own == 0 ? "PASS" : "FAIL", own, honest,
         broken);

  return honest == N && broken == -8 && own == 0 ? 0 : 1;
}
