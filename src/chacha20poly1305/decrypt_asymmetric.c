#include "chacha20poly1305.h"

/**
 * Decrypts what encrypt_chachapoly_asymmetric wrote for this receiver. The
 * receiver takes the client role of crypto_kx and decrypts with its reception
 * key, which equals the sender's transmission key.
 *
 * Writes ENCRYPTED_LEN - 40 plaintext bytes to data.
 *
 * Returns 0 on success; -1 if ENCRYPTED_LEN is below 40; -2 if the guarded
 * key memory cannot be allocated; -3 if the secret key cannot be converted;
 * -4 if its X25519 public key cannot be derived; -5 if the sender's public
 * key is not a valid Ed25519 point; -6 if the key exchange fails; -7 if the
 * tag does not authenticate the ciphertext and additional data; -8 if
 * libsodium cannot be initialised. data is untouched except on -7, when it
 * is wiped.
 */
int
decrypt_chachapoly_asymmetric(
    const unsigned int ENCRYPTED_LEN, const uint8_t *encrypted_data,
    const uint8_t sender_public_key[crypto_sign_ed25519_PUBLICKEYBYTES],
    const uint8_t receiver_secret_key[crypto_sign_ed25519_SECRETKEYBYTES],
    const unsigned int ADDITIONAL_DATA_LEN, const uint8_t *additional_data,
    uint8_t *data)
{
  if (ENCRYPTED_LEN < DEMOS_AEAD_OVERHEAD) return -1;
  if (demos_init() != 0) return -8;

  const size_t DATA_LEN = (size_t)ENCRYPTED_LEN - DEMOS_AEAD_OVERHEAD;
  uint8_t receiver_x25519_pk[crypto_scalarmult_curve25519_BYTES];
  uint8_t sender_x25519_pk[crypto_scalarmult_curve25519_BYTES];
  unsigned long long DECRYPTED_LEN = 0;
  int res;

  uint8_t *keys = demos_secure_alloc(DEMOS_KX_KEYS_LEN);
  if (keys == NULL) return -2;

  if (crypto_sign_ed25519_sk_to_curve25519(&keys[DEMOS_KX_SECRET],
                                           receiver_secret_key)
      != 0)
  {
    res = -3;
    goto done;
  }

  if (crypto_scalarmult_curve25519_base(receiver_x25519_pk,
                                        &keys[DEMOS_KX_SECRET])
      != 0)
  {
    res = -4;
    goto done;
  }

  if (crypto_sign_ed25519_pk_to_curve25519(sender_x25519_pk, sender_public_key)
      != 0)
  {
    res = -5;
    goto done;
  }

  if (crypto_kx_client_session_keys(&keys[DEMOS_KX_RX], &keys[DEMOS_KX_TX],
                                    receiver_x25519_pk, &keys[DEMOS_KX_SECRET],
                                    sender_x25519_pk)
      != 0)
  {
    res = -6;
    goto done;
  }

  if (crypto_aead_xchacha20poly1305_ietf_decrypt(
          data, &DECRYPTED_LEN, NULL, encrypted_data + DEMOS_AEAD_NONCE_BYTES,
          ENCRYPTED_LEN - DEMOS_AEAD_NONCE_BYTES, additional_data,
          ADDITIONAL_DATA_LEN, encrypted_data, &keys[DEMOS_KX_RX])
          != 0
      || DECRYPTED_LEN != DATA_LEN)
  {
    sodium_memzero(data, DATA_LEN);
    res = -7;
    goto done;
  }

  res = 0;

done:
  demos_secure_free(keys, DEMOS_KX_KEYS_LEN);

  return res;
}
