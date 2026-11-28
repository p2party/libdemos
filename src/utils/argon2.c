#include "utils.h"

/* Derives an Ed25519 seed from a mnemonic with Argon2id (interactive
 * limits). Returns 0, -1 if libsodium cannot be initialised and -2 if
 * Argon2id fails (for example when its memory cannot be allocated). */
int
argon2(const unsigned int MNEMONIC_LEN,
       uint8_t seed[crypto_sign_ed25519_SEEDBYTES], const char *mnemonic,
       const uint8_t salt[crypto_pwhash_argon2id_SALTBYTES])
{
  static const char empty[1] = { 0 };

  if (demos_init() != 0) return -1;

  if (crypto_pwhash_argon2id(seed, crypto_sign_ed25519_SEEDBYTES,
                             MNEMONIC_LEN == 0 ? empty : mnemonic,
                             MNEMONIC_LEN, salt,
                             crypto_pwhash_argon2id_OPSLIMIT_INTERACTIVE,
                             crypto_pwhash_argon2id_MEMLIMIT_INTERACTIVE,
                             crypto_pwhash_argon2id_ALG_ARGON2ID13)
      != 0)
    return -2;

  return 0;
}
