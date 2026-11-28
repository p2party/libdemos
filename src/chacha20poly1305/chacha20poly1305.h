#ifndef chacha20poly1305_H
#define chacha20poly1305_H

#include <limits.h>
#include <stdint.h>
#include <string.h>

#include "../utils/utils.h"

#include "../../libsodium/src/libsodium/include/sodium/randombytes.h"
#include "../../libsodium/src/libsodium/include/sodium/utils.h"

#include "../../libsodium/src/libsodium/include/sodium/crypto_aead_xchacha20poly1305.h"
#include "../../libsodium/src/libsodium/include/sodium/crypto_kx.h"
#include "../../libsodium/src/libsodium/include/sodium/crypto_scalarmult_curve25519.h"
#include "../../libsodium/src/libsodium/include/sodium/crypto_sign_ed25519.h"

/* Every encryption output is nonce || ciphertext || tag: a fresh random
 * 24-byte XChaCha20-Poly1305 nonce, the ciphertext of the same length as the
 * plaintext and the 16-byte Poly1305 tag. */
#define DEMOS_AEAD_NONCE_BYTES crypto_aead_xchacha20poly1305_ietf_NPUBBYTES
#define DEMOS_AEAD_TAG_BYTES crypto_aead_xchacha20poly1305_ietf_ABYTES
#define DEMOS_AEAD_OVERHEAD (DEMOS_AEAD_NONCE_BYTES + DEMOS_AEAD_TAG_BYTES)

/* Layout of the guarded allocation that holds the X25519 secret key and the
 * two crypto_kx session keys. */
enum
{
  DEMOS_KX_SECRET = 0,
  DEMOS_KX_RX = DEMOS_KX_SECRET + crypto_scalarmult_curve25519_SCALARBYTES,
  DEMOS_KX_TX = DEMOS_KX_RX + crypto_kx_SESSIONKEYBYTES,
  DEMOS_KX_KEYS_LEN = DEMOS_KX_TX + crypto_kx_SESSIONKEYBYTES
};

#endif
