#include "chacha20poly1305.h"

/**
 * Writes nonce || ciphertext || tag to encrypted, which must hold
 * DATA_LEN + 40 bytes and must not overlap data. The nonce is drawn from the
 * system generator straight into encrypted; nothing is allocated.
 *
 * Returns 0 on success, -1 if DATA_LEN + 40 exceeds UINT_MAX, -2 if the AEAD
 * call fails, in which case encrypted is wiped, and -3 if libsodium cannot be
 * initialised.
 */
int
encrypt_chachapoly_symmetric(
    const unsigned int DATA_LEN, const uint8_t *data,
    const uint8_t key[crypto_aead_xchacha20poly1305_ietf_KEYBYTES],
    const unsigned int ADDITIONAL_DATA_LEN, const uint8_t *additional_data,
    uint8_t *encrypted)
{
  if (DATA_LEN > UINT_MAX - DEMOS_AEAD_OVERHEAD) return -1;
  if (demos_init() != 0) return -3;

  const size_t ENCRYPTED_LEN = (size_t)DATA_LEN + DEMOS_AEAD_OVERHEAD;
  unsigned long long CIPHERTEXT_LEN = 0;

  randombytes_buf(encrypted, DEMOS_AEAD_NONCE_BYTES);

  const int encrypted_ok = crypto_aead_xchacha20poly1305_ietf_encrypt(
      encrypted + DEMOS_AEAD_NONCE_BYTES, &CIPHERTEXT_LEN, data, DATA_LEN,
      additional_data, ADDITIONAL_DATA_LEN, NULL, encrypted, key);
  if (encrypted_ok != 0
      || CIPHERTEXT_LEN != (unsigned long long)DATA_LEN + DEMOS_AEAD_TAG_BYTES)
  {
    sodium_memzero(encrypted, ENCRYPTED_LEN);

    return -2;
  }

  return 0;
}
