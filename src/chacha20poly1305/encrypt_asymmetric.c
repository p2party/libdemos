#include "chacha20poly1305.h"

/**
 * Encrypts data from the sender's Ed25519 secret key to the receiver's
 * Ed25519 public key. Both keys are converted to X25519 and crypto_kx derives
 * the key; the sender takes the server role and encrypts with its
 * transmission key, which is the receiver's reception key. That key is
 * BLAKE2b-512(X25519 shared secret || receiver key || sender key)[0:32], so it
 * is bound to both keys and to the direction of the message.
 *
 * Writes nonce || ciphertext || tag to encrypted, which must hold
 * DATA_LEN + 40 bytes and must not overlap data. The nonce is drawn from the
 * system generator straight into encrypted after the key exists, with no
 * allocation in between.
 *
 * Returns 0 on success; -1 if DATA_LEN + 40 exceeds UINT_MAX; -2 if the
 * guarded key memory cannot be allocated; -3 if the secret key cannot be
 * converted; -4 if its X25519 public key cannot be derived; -5 if the
 * receiver's public key is not a valid Ed25519 point; -6 if the key exchange
 * fails; -7 if the AEAD call fails; -8 if libsodium cannot be initialised.
 * encrypted is untouched except on -7, when it is wiped.
 */
int
encrypt_chachapoly_asymmetric(
    const unsigned int DATA_LEN, const uint8_t *data,
    const uint8_t receiver_public_key[crypto_sign_ed25519_PUBLICKEYBYTES],
    const uint8_t sender_secret_key[crypto_sign_ed25519_SECRETKEYBYTES],
    const unsigned int ADDITIONAL_DATA_LEN, const uint8_t *additional_data,
    uint8_t *encrypted)
{
  if (DATA_LEN > UINT_MAX - DEMOS_AEAD_OVERHEAD) return -1;
  if (demos_init() != 0) return -8;

  const size_t ENCRYPTED_LEN = (size_t)DATA_LEN + DEMOS_AEAD_OVERHEAD;
  uint8_t sender_x25519_pk[crypto_scalarmult_curve25519_BYTES];
  uint8_t receiver_x25519_pk[crypto_scalarmult_curve25519_BYTES];
  unsigned long long CIPHERTEXT_LEN = 0;
  int res;

  uint8_t *keys = demos_secure_alloc(DEMOS_KX_KEYS_LEN);
  if (keys == NULL) return -2;

  if (crypto_sign_ed25519_sk_to_curve25519(&keys[DEMOS_KX_SECRET],
                                           sender_secret_key)
      != 0)
  {
    res = -3;
    goto done;
  }

  if (crypto_scalarmult_curve25519_base(sender_x25519_pk,
                                        &keys[DEMOS_KX_SECRET])
      != 0)
  {
    res = -4;
    goto done;
  }

  if (crypto_sign_ed25519_pk_to_curve25519(receiver_x25519_pk,
                                           receiver_public_key)
      != 0)
  {
    res = -5;
    goto done;
  }

  if (crypto_kx_server_session_keys(&keys[DEMOS_KX_RX], &keys[DEMOS_KX_TX],
                                    sender_x25519_pk, &keys[DEMOS_KX_SECRET],
                                    receiver_x25519_pk)
      != 0)
  {
    res = -6;
    goto done;
  }

  randombytes_buf(encrypted, DEMOS_AEAD_NONCE_BYTES);

  if (crypto_aead_xchacha20poly1305_ietf_encrypt(
          encrypted + DEMOS_AEAD_NONCE_BYTES, &CIPHERTEXT_LEN, data, DATA_LEN,
          additional_data, ADDITIONAL_DATA_LEN, NULL, encrypted,
          &keys[DEMOS_KX_TX])
          != 0
      || CIPHERTEXT_LEN != (unsigned long long)DATA_LEN + DEMOS_AEAD_TAG_BYTES)
  {
    sodium_memzero(encrypted, ENCRYPTED_LEN);
    res = -7;
    goto done;
  }

  res = 0;

done:
  demos_secure_free(keys, DEMOS_KX_KEYS_LEN);

  return res;
}
