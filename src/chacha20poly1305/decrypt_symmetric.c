#include "chacha20poly1305.h"

/**
 * Reads nonce || ciphertext || tag and writes ENCRYPTED_LEN - 40 plaintext
 * bytes to data. Nothing is allocated.
 *
 * Returns 0 on success, -1 if ENCRYPTED_LEN is below 40 and -2 if the tag
 * does not authenticate the ciphertext and additional data, in which case
 * data is wiped.
 */
int
decrypt_chachapoly_symmetric(
    const unsigned int ENCRYPTED_LEN, const uint8_t *encrypted_data,
    const uint8_t key[crypto_aead_xchacha20poly1305_ietf_KEYBYTES],
    const unsigned int ADDITIONAL_DATA_LEN, const uint8_t *additional_data,
    uint8_t *data)
{
  if (ENCRYPTED_LEN < DEMOS_AEAD_OVERHEAD) return -1;

  const size_t DATA_LEN = (size_t)ENCRYPTED_LEN - DEMOS_AEAD_OVERHEAD;
  unsigned long long DECRYPTED_LEN = 0;

  const int decrypted = crypto_aead_xchacha20poly1305_ietf_decrypt(
      data, &DECRYPTED_LEN, NULL, encrypted_data + DEMOS_AEAD_NONCE_BYTES,
      ENCRYPTED_LEN - DEMOS_AEAD_NONCE_BYTES, additional_data,
      ADDITIONAL_DATA_LEN, encrypted_data, key);
  if (decrypted != 0 || DECRYPTED_LEN != DATA_LEN)
  {
    sodium_memzero(data, DATA_LEN);

    return -2;
  }

  return 0;
}
