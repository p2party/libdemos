#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "../include/demos.h"
#include "../libsodium/src/libsodium/include/sodium/core.h"

/* Run once per entry point, each time in a fresh process: the named library
 * function is the first thing the program calls, and afterwards libsodium
 * must already be initialised (sodium_init returns 1, not 0). */
int
main(int argc, char **argv)
{
  if (argc != 2) return 2;

  const char *entry = argv[1];
  uint8_t buffer[256] = { 0 }, out[256];
  uint8_t pk[crypto_sign_ed25519_PUBLICKEYBYTES];
  uint8_t sk[crypto_sign_ed25519_SECRETKEYBYTES];
  uint8_t other_pk[crypto_sign_ed25519_PUBLICKEYBYTES];
  uint8_t other_sk[crypto_sign_ed25519_SECRETKEYBYTES];
  uint8_t seed[crypto_sign_ed25519_SEEDBYTES] = { 1 };
  uint8_t salt[crypto_pwhash_argon2id_SALTBYTES] = { 2 };
  int number, res;

  if (strcmp(entry, "random_bytes") == 0)
    res = random_bytes(sizeof buffer, buffer);
  else if (strcmp(entry, "random_number_in_range") == 0)
    res = random_number_in_range(0, 10, &number);
  else if (strcmp(entry, "keypair") == 0)
    res = keypair(pk, sk);
  else if (strcmp(entry, "argon2") == 0)
    res = argon2(4, seed, "four", salt);
  else if (strcmp(entry, "generate_identities") == 0)
    res = generate_identities(1, buffer, pk, sk);
  else if (strcmp(entry, "split_secret") == 0)
    res = split_secret(3, 2, 8, buffer, out);
  else if (strcmp(entry, "encrypt_chachapoly_symmetric") == 0)
    res = encrypt_chachapoly_symmetric(8, buffer, seed, 0, NULL, out);
  else if (strcmp(entry, "encrypt_chachapoly_asymmetric") == 0
           || strcmp(entry, "decrypt_chachapoly_asymmetric") == 0)
  {
    /* Deterministic keys: keypair would initialise libsodium itself. */
    keypair_from_seed(pk, sk, seed);
    seed[0] = 3;
    keypair_from_seed(other_pk, other_sk, seed);
    res = entry[0] == 'e' ? encrypt_chachapoly_asymmetric(8, buffer, other_pk,
                                                          sk, 0, NULL, out)
          : decrypt_chachapoly_asymmetric(48, buffer, other_pk, sk, 0, NULL,
                                          out)
                  == -7
              ? 0
              : 1;
  }
  else
    return 2;

  const int again = sodium_init();
  printf("%s: %s returned %d; sodium_init afterwards returned %d (1 means "
         "already initialised)\n",
         res == 0 && again == 1 ? "PASS" : "FAIL", entry, res, again);

  return res == 0 && again == 1 ? 0 : 1;
}
