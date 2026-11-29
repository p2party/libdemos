#pragma once

/* DEMOS_PUBLIC marks the API. The libraries are built with hidden default
 * visibility, so only these functions are exported, and libdemos calls
 * itself and its libsodium copy directly rather than through symbols that
 * another library or the application could interpose. On Windows the DLL
 * build defines DEMOS_BUILDING and users of the static library define
 * DEMOS_STATIC (CMake does both). */
#ifndef DEMOS_PUBLIC
#if defined _WIN32 || defined __CYGWIN__
#if defined DEMOS_STATIC
#define DEMOS_PUBLIC
#elif defined DEMOS_BUILDING
#define DEMOS_PUBLIC __declspec(dllexport)
#else
#define DEMOS_PUBLIC __declspec(dllimport)
#endif
#elif defined __GNUC__ || defined __clang__
#define DEMOS_PUBLIC __attribute__((visibility("default")))
#else
#define DEMOS_PUBLIC
#endif
#endif

#ifdef __cplusplus
extern "C"
{
#endif

#include <stddef.h>
#include <stdint.h>

#include "../libsodium/src/libsodium/include/sodium/crypto_aead_xchacha20poly1305.h"
#include "../libsodium/src/libsodium/include/sodium/crypto_auth_hmacsha512.h"
#include "../libsodium/src/libsodium/include/sodium/crypto_hash_sha512.h"
#include "../libsodium/src/libsodium/include/sodium/crypto_kx.h"
#include "../libsodium/src/libsodium/include/sodium/crypto_pwhash_argon2id.h"
#include "../libsodium/src/libsodium/include/sodium/crypto_scalarmult_curve25519.h"
#include "../libsodium/src/libsodium/include/sodium/crypto_sign_ed25519.h"

  /* Every function returns 0 (or, for verify_proof and get_merkle_proof, a
   * non-negative result) on success and a negative code on failure. A
   * function that needs libsodium's generator, guarded allocator or Argon2
   * initialises libsodium first and reports a failure to do so. Buffers of
   * zero length may be NULL. Lengths are unsigned int; a request whose
   * output would not fit in UINT_MAX bytes is rejected.
   *
   * A buffer whose length is a parameter is declared as a pointer, and the
   * comment above each function gives its length. A buffer of fixed length
   * is declared as an array of that length. */

  /* Writes SIZE random bytes to array. Returns 0, or -1 if libsodium cannot
   * be initialised. */
  DEMOS_PUBLIC int random_bytes(const unsigned int SIZE, uint8_t *array);

  /* Writes a uniform random integer in [MIN, MAX) to number. Returns 0, -1
   * if MIN >= MAX, -2 if libsodium cannot be initialised. */
  DEMOS_PUBLIC int random_number_in_range(const int MIN, const int MAX,
                                          int *number);

  /* Hashes the DATA_LEN bytes of data. Returns 0. */
  DEMOS_PUBLIC int sha512(const unsigned int DATA_LEN, const uint8_t *data,
                          uint8_t hash[crypto_hash_sha512_BYTES]);

  /* Argon2id with the interactive limits over the MNEMONIC_LEN characters
   * of mnemonic. Returns 0, -1 if libsodium cannot be initialised, -2 if
   * Argon2id fails. */
  DEMOS_PUBLIC int argon2(const unsigned int MNEMONIC_LEN,
                          uint8_t seed[crypto_sign_ed25519_SEEDBYTES],
                          const char *mnemonic,
                          const uint8_t salt[crypto_pwhash_argon2id_SALTBYTES]);

  /* Returns 0, or -1 if libsodium cannot be initialised. */
  DEMOS_PUBLIC int
  keypair(uint8_t public_key[crypto_sign_ed25519_PUBLICKEYBYTES],
          uint8_t secret_key[crypto_sign_ed25519_SECRETKEYBYTES]);

  DEMOS_PUBLIC int
  keypair_from_seed(uint8_t public_key[crypto_sign_ed25519_PUBLICKEYBYTES],
                    uint8_t secret_key[crypto_sign_ed25519_SECRETKEYBYTES],
                    const uint8_t seed[crypto_sign_ed25519_SEEDBYTES]);

  DEMOS_PUBLIC int keypair_from_secret_key(
      uint8_t public_key[crypto_sign_ed25519_PUBLICKEYBYTES],
      const uint8_t secret_key[crypto_sign_ed25519_SECRETKEYBYTES]);

  /* sign and verify an Ed25519 signature over the DATA_LEN bytes of data;
   * verify returns 0 if the signature is valid. */
  DEMOS_PUBLIC int
  sign(const unsigned int DATA_LEN, const uint8_t *data,
       const uint8_t secret_key[crypto_sign_ed25519_SECRETKEYBYTES],
       uint8_t signature[crypto_sign_ed25519_BYTES]);

  DEMOS_PUBLIC int
  verify(const unsigned int DATA_LEN, const uint8_t *data,
         const uint8_t public_key[crypto_sign_ed25519_PUBLICKEYBYTES],
         const uint8_t signature[crypto_sign_ed25519_BYTES]);

  /* Authenticated encryption with XChaCha20-Poly1305 (IETF). Every output is
   * nonce (24 bytes) || ciphertext (DATA_LEN bytes) || tag (16 bytes), so
   * encrypted holds DATA_LEN + 40 bytes and a decrypted message has
   * ENCRYPTED_LEN - 40 bytes. Each encryption draws a fresh random nonce
   * straight into the output. Outputs must not overlap inputs.
   *
   * data holds DATA_LEN bytes when it is encrypted and ENCRYPTED_LEN - 40
   * when it receives a decryption; encrypted and encrypted_data hold
   * DATA_LEN + 40 and ENCRYPTED_LEN bytes; additional_data holds
   * ADDITIONAL_DATA_LEN bytes.
   *
   * The asymmetric functions convert the Ed25519 keys to X25519 and derive
   * the key with crypto_kx (sender as server, receiver as client); the key
   * is bound to both public keys and to the direction of the message. Keys
   * are static, so there is no forward secrecy.
   *
   * encrypt_chachapoly_asymmetric returns 0, or -1 if DATA_LEN + 40 exceeds
   * UINT_MAX, -2 if guarded key memory cannot be allocated, -3 or -4 if the
   * sender's key cannot be converted, -5 if the receiver's public key is not
   * a valid point, -6 if the key exchange fails, -7 if encryption fails, -8
   * if libsodium cannot be initialised. encrypted is untouched except on -7,
   * when it is wiped.
   *
   * decrypt_chachapoly_asymmetric returns 0, or -1 if ENCRYPTED_LEN < 40,
   * -2 to -6 as above for the receiver's and sender's keys, -7 if the tag
   * does not authenticate the ciphertext and additional data, -8 if
   * libsodium cannot be initialised. data is untouched except on -7, when it
   * is wiped.
   *
   * encrypt_chachapoly_symmetric allocates nothing and returns 0, or -1 if
   * DATA_LEN + 40 exceeds UINT_MAX, -2 if encryption fails (encrypted is
   * wiped), -3 if libsodium cannot be initialised.
   * decrypt_chachapoly_symmetric returns 0, or -1 if ENCRYPTED_LEN < 40, -2
   * if the tag does not authenticate (data is wiped). */
  DEMOS_PUBLIC int encrypt_chachapoly_asymmetric(
      const unsigned int DATA_LEN, const uint8_t *data,
      const uint8_t receiver_public_key[crypto_sign_ed25519_PUBLICKEYBYTES],
      const uint8_t sender_secret_key[crypto_sign_ed25519_SECRETKEYBYTES],
      const unsigned int ADDITIONAL_DATA_LEN, const uint8_t *additional_data,
      uint8_t *encrypted);

  DEMOS_PUBLIC int decrypt_chachapoly_asymmetric(
      const unsigned int ENCRYPTED_LEN, const uint8_t *encrypted_data,
      const uint8_t sender_public_key[crypto_sign_ed25519_PUBLICKEYBYTES],
      const uint8_t receiver_secret_key[crypto_sign_ed25519_SECRETKEYBYTES],
      const unsigned int ADDITIONAL_DATA_LEN, const uint8_t *additional_data,
      uint8_t *data);

  DEMOS_PUBLIC
  int encrypt_chachapoly_symmetric(
      const unsigned int DATA_LEN, const uint8_t *data,
      const uint8_t key[crypto_aead_xchacha20poly1305_ietf_KEYBYTES],
      const unsigned int ADDITIONAL_DATA_LEN, const uint8_t *additional_data,
      uint8_t *encrypted);

  DEMOS_PUBLIC
  int decrypt_chachapoly_symmetric(
      const unsigned int ENCRYPTED_LEN, const uint8_t *encrypted_data,
      const uint8_t key[crypto_aead_xchacha20poly1305_ietf_KEYBYTES],
      const unsigned int ADDITIONAL_DATA_LEN, const uint8_t *additional_data,
      uint8_t *data);

  /* nonces holds IDENTITIES_LEN * crypto_auth_hmacsha512_KEYBYTES bytes,
   * public_keys IDENTITIES_LEN * crypto_sign_ed25519_PUBLICKEYBYTES and
   * secret_keys IDENTITIES_LEN * crypto_sign_ed25519_SECRETKEYBYTES, one
   * identity after the other in ladder order.
   *
   * generate_identities returns 0, or -1 if IDENTITIES_LEN is 0 or above
   * DEMOS_PROOF_MAX_IDENTITIES, -2 if libsodium cannot be initialised, -3 if
   * a key pair cannot be generated (nonces and secret keys are then wiped).
   * generate_commit_details returns 0, or -1 if IDENTITIES_LEN is 0, -2 if
   * it is above DEMOS_PROOF_MAX_IDENTITIES. commit returns 0. */
  DEMOS_PUBLIC int generate_identities(const unsigned int IDENTITIES_LEN,
                                       uint8_t *nonces, uint8_t *public_keys,
                                       uint8_t *secret_keys);

  DEMOS_PUBLIC int
  generate_commit_details(const unsigned int IDENTITIES_LEN,
                          const uint8_t *nonces, const uint8_t *public_keys,
                          uint8_t commit_details[crypto_auth_hmacsha512_BYTES]);

  /* commit = TH("demos/commit/v2", details || in), where
   * TH(tag, m) = SHA-512(len(tag) as one byte || tag || m) and in is the
   * previous commit. The tag separates commits from Merkle tree nodes. */
  DEMOS_PUBLIC int commit(uint8_t out[crypto_hash_sha512_BYTES],
                          const uint8_t in[crypto_hash_sha512_BYTES],
                          const uint8_t details[crypto_auth_hmacsha512_BYTES]);

  /* Ownership proofs ("the ladder"). A receiver makes n identities
   * (nonce_i, pk_i) with generate_identities. generate_commit_details chains
   * them: D_0 = HMAC-SHA512(key nonce_0, pk_0) and, for i >= 1,
   * k_i = HMAC-SHA512(key nonce_i, D_{i-1})[0:32], D_i = HMAC-SHA512(key k_i,
   * pk_i). The new commit is commit(previous commit, D_{n-1}).
   *
   * A proof by identity r reveals identities r to n-1 and authorises one
   * action in one domain until an expiry:
   *
   *   version (1) || suite (1) || expiry (8, big-endian) || previous commit
   *   (64) || pk_r (32) || s_r (32) || (pk_j (32) || nonce_j (32)) for each
   *   j > r || signature (64)
   *
   * where s_r is nonce_0 for r = 0 and k_r otherwise. Its length is
   * DEMOS_PROOF_LEN(n - r). The signature is Ed25519 by identity r over
   *
   *   TH("demos/proof/v2", version || domain || suite || current commit ||
   *      previous commit || n - r || action || expiry)
   *
   * with TH(tag, m) = SHA-512(len(tag) || tag || m), n - r and the expiry as
   * 8 big-endian bytes. The domain is a caller-chosen 32-byte id of the
   * chain, election or deployment; the action is a caller-computed 64-byte
   * hash of what the proof authorises (for example the outputs of a
   * transition). An expiry of 0 is invalid: every proof expires. Only suite
   * 1, Ed25519, exists; the suite byte is on the wire for later suites.
   *
   * generate_proof takes the receiver's IDENTITIES_LEN identities (nonces
   * and public keys as for generate_commit_details) and writes PROOF_LEN
   * bytes to proof; verify_proof reads PROOF_LEN bytes of proof.
   *
   * generate_proof returns 0, or -1 if IDENTITIES_LEN is 0 or above
   * DEMOS_PROOF_MAX_IDENTITIES, -2 if expiry is 0, -3 if PROOF_LEN is not a
   * proof length for 1 to IDENTITIES_LEN identities, -4 if secret_key's
   * public key is not among public_keys, -5 if PROOF_LEN does not match that
   * key's position, -6 if the identities and previous_commit do not open
   * current_commit, -7 if signing fails. The proof buffer is untouched on -1
   * to -5 and wiped on -6 and -7.
   *
   * verify_proof checks a proof for the expected domain and action at the
   * caller's current time or height now (valid while now <= expiry). It
   * returns n - r (higher means higher precedence), or -1 if PROOF_LEN is
   * out of range, -2 if it is not a whole number of identities, -3 for an
   * unknown version, -4 for an unknown suite, -5 for an expiry of 0, -6 if
   * expired, -7 if the identities do not open current_commit, -8 if the
   * signature does not verify. The protocol must still order and deduplicate
   * the actions it accepts. */
#define DEMOS_PROOF_VERSION 2
#define DEMOS_PROOF_SUITE_ED25519 1
#define DEMOS_PROOF_DOMAIN_BYTES 32
#define DEMOS_PROOF_ACTION_BYTES crypto_hash_sha512_BYTES
#define DEMOS_PROOF_IDENTITY_BYTES                                             \
  (crypto_sign_ed25519_PUBLICKEYBYTES + crypto_auth_hmacsha512_KEYBYTES)
#define DEMOS_PROOF_FIXED_BYTES                                                \
  (10 + crypto_hash_sha512_BYTES + crypto_sign_ed25519_BYTES)
#define DEMOS_PROOF_LEN(IDENTITIES)                                            \
  (DEMOS_PROOF_FIXED_BYTES + (IDENTITIES) * DEMOS_PROOF_IDENTITY_BYTES)
#define DEMOS_PROOF_MAX_IDENTITIES                                             \
  ((0xFFFFFFFFu - DEMOS_PROOF_FIXED_BYTES) / DEMOS_PROOF_IDENTITY_BYTES)

  DEMOS_PUBLIC int generate_proof(
      const unsigned int PROOF_LEN, const unsigned int IDENTITIES_LEN,
      const uint8_t domain[DEMOS_PROOF_DOMAIN_BYTES],
      const uint8_t action[DEMOS_PROOF_ACTION_BYTES], const uint64_t expiry,
      const uint8_t current_commit[crypto_hash_sha512_BYTES],
      const uint8_t previous_commit[crypto_hash_sha512_BYTES],
      const uint8_t *nonces, const uint8_t *public_keys,
      const uint8_t secret_key[crypto_sign_ed25519_SECRETKEYBYTES],
      uint8_t *proof);

  DEMOS_PUBLIC int
  verify_proof(const unsigned int PROOF_LEN,
               const uint8_t domain[DEMOS_PROOF_DOMAIN_BYTES],
               const uint8_t action[DEMOS_PROOF_ACTION_BYTES],
               const uint64_t now,
               const uint8_t current_commit[crypto_hash_sha512_BYTES],
               const uint8_t *proof);

  /* Merkle trees follow RFC 9162, section 2.1, with SHA-512: leaves are
   * 64-byte values, a leaf hashes to SHA-512(0x00 || leaf), an interior node
   * to SHA-512(0x01 || left || right), a tree of n > 1 leaves splits at the
   * largest power of two below n, and the empty tree hashes to SHA-512("").
   * An inclusion proof lists the 64-byte sibling hashes from the leaf level
   * up; its length is fixed by the tree size and the leaf index, it has at
   * most DEMOS_MERKLE_MAX_PROOF_BYTES bytes, and a single-leaf tree has an
   * empty proof. A verifier must authenticate the tree size with the root.
   *
   * leaves holds LEAVES_LEN * 64 bytes. get_merkle_proof writes to a proof
   * buffer of DEMOS_MERKLE_MAX_PROOF_BYTES bytes; the other functions read
   * PROOF_ARTIFACTS_LEN * 64 bytes of proof.
   *
   * get_merkle_root returns 0, or -1 if LEAVES_LEN is above
   * DEMOS_MERKLE_MAX_LEAVES (UINT_MAX / 64: the leaves must fit in UINT_MAX
   * bytes). leaves may be NULL when LEAVES_LEN is 0.
   *
   * get_merkle_proof returns the number of proof bytes written (a multiple
   * of 64), or -1 if LEAF_INDEX >= LEAVES_LEN, -2 if LEAVES_LEN is above
   * DEMOS_MERKLE_MAX_LEAVES.
   *
   * get_merkle_root_from_proof returns 0 and writes root, or -1 if
   * LEAF_INDEX >= LEAVES_LEN, -2 if PROOF_ARTIFACTS_LEN is not the proof
   * length for that size and index.
   *
   * verify_merkle_proof returns 0 if leaf is leaf LEAF_INDEX of the tree of
   * LEAVES_LEN leaves with this root, 1 if the proof leads to another root,
   * -1 if LEAF_INDEX >= LEAVES_LEN, -2 if PROOF_ARTIFACTS_LEN is not the
   * proof length for that size and index. */
#define DEMOS_MERKLE_MAX_LEAVES (0xFFFFFFFFu / crypto_hash_sha512_BYTES)
#define DEMOS_MERKLE_MAX_PROOF_BYTES (32 * crypto_hash_sha512_BYTES)

  DEMOS_PUBLIC int get_merkle_root(const unsigned int LEAVES_LEN,
                                   const uint8_t *leaves,
                                   uint8_t root[crypto_hash_sha512_BYTES]);

  DEMOS_PUBLIC int get_merkle_proof(const unsigned int LEAVES_LEN,
                                    const uint8_t *leaves,
                                    const unsigned int LEAF_INDEX,
                                    uint8_t *proof);

  DEMOS_PUBLIC int get_merkle_root_from_proof(
      const unsigned int LEAVES_LEN, const unsigned int LEAF_INDEX,
      const uint8_t leaf[crypto_hash_sha512_BYTES],
      const unsigned int PROOF_ARTIFACTS_LEN, const uint8_t *proof,
      uint8_t root[crypto_hash_sha512_BYTES]);

  DEMOS_PUBLIC int verify_merkle_proof(
      const unsigned int LEAVES_LEN, const unsigned int LEAF_INDEX,
      const uint8_t leaf[crypto_hash_sha512_BYTES],
      const uint8_t root[crypto_hash_sha512_BYTES],
      const unsigned int PROOF_ARTIFACTS_LEN, const uint8_t *proof);

  /* Shamir secret sharing over GF(2^8), one polynomial per secret byte.
   * A share is SECRET_LEN bytes followed by its x coordinate (1 to 255).
   * secret holds SECRET_LEN bytes and shares holds SHARES_LEN shares,
   * SHARES_LEN * (SECRET_LEN + 1) bytes. The shares must not overlap the
   * secret (nor, for split_secret_with_randomness, the coefficients):
   * split_secret draws its random coefficients into shares 1 to
   * THRESHOLD - 1 before it reads the secret, and both write share bytes
   * while they still read the secret, so a secret stored inside shares
   * would be overwritten and the shares would encode other bytes.
   *
   * split_secret returns 0, or -1 if THRESHOLD < 2, -2 if
   * SHARES_LEN < THRESHOLD, -3 if SHARES_LEN > 255, -4 if
   * SHARES_LEN * (SECRET_LEN + 1) exceeds UINT_MAX, -5 if libsodium cannot
   * be initialised.
   *
   * restore_secret returns 0, or -1 if SHARES_LEN < 2, -2 if
   * SHARES_LEN > 255, -3 if SHARES_LEN * (SECRET_LEN + 1) exceeds UINT_MAX,
   * -4 if an x coordinate is 0 or repeated. Fewer shares than the split's
   * threshold restore an unrelated value.
   *
   * Stack use: split_secret, split_secret_with_randomness and restore_secret
   * each hold 2,295 bytes of fixed-size locals, whatever the lengths (255
   * bytes of coefficients or x coordinates and 255 * 8 bytes of prepared
   * multiples), plus small frames for the functions they call. An embedder
   * with a small stack, such as a thread or a WebAssembly module with a
   * reduced stack size, must leave room for them. */
  DEMOS_PUBLIC int split_secret(const unsigned int SHARES_LEN,
                                const unsigned int THRESHOLD,
                                const unsigned int SECRET_LEN,
                                const uint8_t *secret, uint8_t *shares);

  /* coefficients holds one THRESHOLD-byte row per secret byte and must be
   * exactly SECRET_LEN * THRESHOLD bytes. Byte 0 of each row is ignored (the
   * secret byte takes its place); the other bytes are that byte's random
   * coefficients. Returns 0, or -1 if THRESHOLD < 2, -2 if
   * SHARES_LEN < THRESHOLD, -3 if SHARES_LEN > 255, -4 if COEFFICIENTS_LEN
   * is not SECRET_LEN * THRESHOLD, -5 if SHARES_LEN * (SECRET_LEN + 1)
   * exceeds UINT_MAX. */
  DEMOS_PUBLIC int split_secret_with_randomness(
      const unsigned int SHARES_LEN, const unsigned int THRESHOLD,
      const unsigned int SECRET_LEN, const uint8_t *secret,
      const unsigned int COEFFICIENTS_LEN, const uint8_t *coefficients,
      uint8_t *shares);

  DEMOS_PUBLIC int restore_secret(const unsigned int SHARES_LEN,
                                  const unsigned int SECRET_LEN,
                                  const uint8_t *shares, uint8_t *secret);

#ifdef __cplusplus
}
#endif
