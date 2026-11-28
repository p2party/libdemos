#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../include/demos.h"
#include "../libsodium/src/libsodium/include/sodium/randombytes.h"
#include "../libsodium/src/libsodium/include/sodium/randombytes_sysrandom.h"
#include "check.h"
#include "testing.h"

/* Runs against demos_static_test, whose allocations can be made to fail and
 * which records every buffer it wipes. Every failure must be reported
 * through the return code and must leave the output untouched; with
 * LeakSanitizer, no failure path may leak. */

enum
{
  MESSAGE_LEN = 100,
  OVERHEAD = crypto_aead_xchacha20poly1305_ietf_NPUBBYTES
      + crypto_aead_xchacha20poly1305_ietf_ABYTES,
  SENTINEL = 0xA5
};

static int
untouched(const uint8_t *buffer, const size_t len)
{
  for (size_t i = 0; i < len; i++)
    if (buffer[i] != SENTINEL) return 0;

  return 1;
}

static void
check_asymmetric_encryption_faults(const uint8_t *sender_pk,
                                   const uint8_t *sender_sk,
                                   const uint8_t *receiver_pk,
                                   const uint8_t *receiver_sk)
{
  uint8_t message[MESSAGE_LEN], encrypted[MESSAGE_LEN + OVERHEAD];
  uint8_t decrypted[MESSAGE_LEN];
  memset(message, 0x42, sizeof message);

  demos_testing_fail_allocation(-1);
  const int encrypted_ok = encrypt_chachapoly_asymmetric(
      MESSAGE_LEN, message, receiver_pk, sender_sk, 0, NULL, encrypted);
  const unsigned long encrypt_allocations = demos_testing_allocation_count();
  demos_testing_fail_allocation(-1);
  const int decrypted_ok = decrypt_chachapoly_asymmetric(
      sizeof encrypted, encrypted, sender_pk, receiver_sk, 0, NULL, decrypted);
  const unsigned long decrypt_allocations = demos_testing_allocation_count();
  CHECK(encrypted_ok == 0 && decrypted_ok == 0 && encrypt_allocations == 1
            && decrypt_allocations == 1,
        "asymmetric encryption and decryption each allocate once (%lu and "
        "%lu allocations)",
        encrypt_allocations, decrypt_allocations);

  unsigned int wrong = 0;
  for (unsigned long k = 0; k < encrypt_allocations; k++)
  {
    uint8_t out[MESSAGE_LEN + OVERHEAD];
    memset(out, SENTINEL, sizeof out);
    demos_testing_fail_allocation((long)k);
    const int res = encrypt_chachapoly_asymmetric(
        MESSAGE_LEN, message, receiver_pk, sender_sk, 0, NULL, out);
    if (res != -2 || !untouched(out, sizeof out)) wrong++;
  }
  for (unsigned long k = 0; k < decrypt_allocations; k++)
  {
    uint8_t out[MESSAGE_LEN];
    memset(out, SENTINEL, sizeof out);
    demos_testing_fail_allocation((long)k);
    const int res = decrypt_chachapoly_asymmetric(
        sizeof encrypted, encrypted, sender_pk, receiver_sk, 0, NULL, out);
    if (res != -2 || !untouched(out, sizeof out)) wrong++;
  }
  demos_testing_fail_allocation(-1);

  CHECK(wrong == 0,
        "an injected allocation failure makes asymmetric encryption and "
        "decryption return -2 without writing any output (%u wrong)",
        wrong);
}

/* Symmetric encryption allocates nothing, so a failing allocator cannot
 * leave it with an unwritten nonce: it still succeeds, with fresh nonces. */
static void
check_symmetric_encryption_needs_no_allocation(void)
{
  uint8_t key[crypto_aead_xchacha20poly1305_ietf_KEYBYTES];
  uint8_t message[MESSAGE_LEN], first[MESSAGE_LEN + OVERHEAD],
      second[MESSAGE_LEN + OVERHEAD], decrypted[MESSAGE_LEN];
  random_bytes(sizeof key, key);
  memset(message, 0x42, sizeof message);
  memset(first, SENTINEL, sizeof first);
  memset(second, SENTINEL, sizeof second);

  demos_testing_fail_allocation(0);
  const int one
      = encrypt_chachapoly_symmetric(MESSAGE_LEN, message, key, 0, NULL, first);
  const int two = encrypt_chachapoly_symmetric(MESSAGE_LEN, message, key, 0,
                                               NULL, second);
  const int opened = decrypt_chachapoly_symmetric(sizeof first, first, key, 0,
                                                  NULL, decrypted);
  const unsigned long allocations = demos_testing_allocation_count();
  demos_testing_fail_allocation(-1);

  CHECK(
      one == 0 && two == 0 && opened == 0 && allocations == 0
          && memcmp(first, second, crypto_aead_xchacha20poly1305_ietf_NPUBBYTES)
                 != 0
          && memcmp(decrypted, message, MESSAGE_LEN) == 0,
      "symmetric encryption and decryption make no allocation (%lu) and "
      "draw a fresh nonce for each message while allocation fails",
      allocations);
}

/* A buffer the library must wipe, in the order it wipes them: one the
 * caller passed or the library allocated, known by its address, or one of
 * the library's own locals (address LOCAL), known by its length and its
 * place in the order. */
#define LOCAL ((uintptr_t)0)

struct wipe
{
  uintptr_t address;
  size_t size;
};

/* The wipes since the last call are exactly the expected ones: the same
 * number, in the same order, each of the expected length, a named buffer at
 * its address and every local at an address of its own. */
static void
check_wipes(const char *call, const struct wipe *expected, const size_t count)
{
  struct demos_testing_wipe recorded[DEMOS_TESTING_MAX_WIPES];
  const size_t made = demos_testing_take_wipes(recorded);
  int same = made == count;

  for (size_t i = 0; same && i < count; i++)
  {
    if (recorded[i].size != expected[i].size) same = 0;
    if (expected[i].address != LOCAL
        && recorded[i].address != expected[i].address)
      same = 0;
    if (expected[i].address == LOCAL && recorded[i].address == 0) same = 0;
    for (size_t j = 0; j < i; j++)
      if (recorded[j].address == recorded[i].address) same = 0;
  }

  char found[256] = "";
  size_t used = 0;
  for (size_t i = 0; i < made && i < DEMOS_TESTING_MAX_WIPES; i++)
  {
    const int named = i < count && expected[i].address != LOCAL
                      && recorded[i].address == expected[i].address;
    const int written
        = snprintf(&found[used], sizeof found - used, "%s%zu bytes %s",
                   i ? ", " : "", recorded[i].size, named ? "named" : "local");
    if (written < 0 || (size_t)written >= sizeof found - used) break;
    used += (size_t)written;
  }
  CHECK(same, "%s: exactly the expected %zu wipes (found %zu: %s)", call, count,
        made, found);
}

/* Every function that holds secret material wipes each such buffer, on
 * success and on the error paths, and nothing else: the record of wipes
 * (address and length) must match the list of buffers exactly. */
static void
check_secrets_are_wiped(const uint8_t *sender_pk, const uint8_t *sender_sk,
                        const uint8_t *receiver_pk, const uint8_t *receiver_sk)
{
  enum
  {
    N = 4,
    THRESHOLD = 3,
    SECRET = 32,
    /* One polynomial or row (split), a chain key, a hash state and the
     * guarded block of the X25519 secret and both session keys. */
    POLYNOMIAL = 255,
    CHAIN = crypto_auth_hmacsha512_BYTES,
    STATE = sizeof(crypto_hash_sha512_state),
    KEYS = crypto_scalarmult_curve25519_SCALARBYTES
        + 2 * crypto_kx_SESSIONKEYBYTES
  };
  uint8_t secret[SECRET], restored[SECRET], shares[5 * (SECRET + 1)];
  uint8_t coefficients[SECRET * THRESHOLD];
  uint8_t nonces[N * 32], pks[N * 32], sks[N * 64];
  uint8_t details[64], previous[64], current[64], wrong[64];
  uint8_t domain[DEMOS_PROOF_DOMAIN_BYTES] = { 1 };
  uint8_t action[DEMOS_PROOF_ACTION_BYTES] = { 2 };
  uint8_t proof[DEMOS_PROOF_LEN(N)];
  uint8_t key[crypto_aead_xchacha20poly1305_ietf_KEYBYTES];
  uint8_t message[MESSAGE_LEN], encrypted[MESSAGE_LEN + OVERHEAD],
      sealed[MESSAGE_LEN + OVERHEAD], decrypted[MESSAGE_LEN];
  /* The identity element is a small-order point, not a usable public key. */
  uint8_t small_order[crypto_sign_ed25519_PUBLICKEYBYTES] = { 1 };
  const uintptr_t output = (uintptr_t)decrypted;
  struct demos_testing_wipe earlier[DEMOS_TESTING_MAX_WIPES];

  demos_testing_take_wipes(earlier);
  random_bytes(sizeof secret, secret);
  random_bytes(sizeof coefficients, coefficients);
  random_bytes(sizeof key, key);
  memset(message, 0x42, sizeof message);
  generate_identities(N, nonces, pks, sks);
  random_bytes(sizeof previous, previous);
  check_wipes("generate_identities", NULL, 0);

  split_secret(5, THRESHOLD, SECRET, secret, shares);
  check_wipes("split_secret", (const struct wipe[]){ { LOCAL, POLYNOMIAL } },
              1);
  split_secret_with_randomness(5, THRESHOLD, SECRET, secret,
                               sizeof coefficients, coefficients, shares);
  check_wipes("split_secret_with_randomness",
              (const struct wipe[]){ { LOCAL, POLYNOMIAL } }, 1);
  /* restore_secret keeps no copy of a secret byte: they go from the shares
   * straight into restored, and its locals hold only the public x
   * coordinates and weights. */
  restore_secret(THRESHOLD, SECRET, shares, restored);
  check_wipes("restore_secret", NULL, 0);
  generate_commit_details(N, nonces, pks, details);
  check_wipes("generate_commit_details",
              (const struct wipe[]){ { LOCAL, CHAIN } }, 1);
  commit(current, previous, details);
  check_wipes("commit", (const struct wipe[]){ { LOCAL, STATE } }, 1);

  /* commit's hash state, then the ladder's details and chain key; on
   * failure also the proof buffer, before them. */
  generate_proof(sizeof proof, N, domain, action, 9, current, previous, nonces,
                 pks, sks, proof);
  check_wipes("generate_proof",
              (const struct wipe[]){
                  { LOCAL, STATE }, { LOCAL, CHAIN }, { LOCAL, CHAIN } },
              3);
  memcpy(wrong, current, sizeof wrong);
  wrong[0] ^= 1;
  const int mismatch = generate_proof(sizeof proof, N, domain, action, 9, wrong,
                                      previous, nonces, pks, sks, proof);
  check_wipes("generate_proof of a commit it does not open",
              (const struct wipe[]){ { LOCAL, STATE },
                                     { (uintptr_t)proof, sizeof proof },
                                     { LOCAL, CHAIN },
                                     { LOCAL, CHAIN } },
              4);
  CHECK(mismatch == -6, "that proof is refused with -6 (got %d)", mismatch);

  /* The guarded key block, wherever this call allocated it. */
  encrypt_chachapoly_asymmetric(MESSAGE_LEN, message, receiver_pk, sender_sk, 0,
                                NULL, encrypted);
  check_wipes(
      "encrypt_chachapoly_asymmetric",
      (const struct wipe[]){ { demos_testing_last_allocation(), KEYS } }, 1);
  decrypt_chachapoly_asymmetric(sizeof encrypted, encrypted, sender_pk,
                                receiver_sk, 0, NULL, decrypted);
  check_wipes(
      "decrypt_chachapoly_asymmetric",
      (const struct wipe[]){ { demos_testing_last_allocation(), KEYS } }, 1);
  const int invalid_key = encrypt_chachapoly_asymmetric(
      MESSAGE_LEN, message, small_order, sender_sk, 0, NULL, sealed);
  check_wipes(
      "encrypt_chachapoly_asymmetric to an invalid key",
      (const struct wipe[]){ { demos_testing_last_allocation(), KEYS } }, 1);
  encrypted[0] ^= 1;
  const int bad_tag = decrypt_chachapoly_asymmetric(
      sizeof encrypted, encrypted, sender_pk, receiver_sk, 0, NULL, decrypted);
  check_wipes(
      "decrypt_chachapoly_asymmetric of a changed nonce (the output, "
      "then the keys)",
      (const struct wipe[]){ { output, sizeof decrypted },
                             { demos_testing_last_allocation(), KEYS } },
      2);
  CHECK(invalid_key == -5 && bad_tag == -7,
        "the invalid key is refused with -5 (got %d) and the changed nonce "
        "with -7 (got %d)",
        invalid_key, bad_tag);

  /* libsodium already clears the output of a failed decryption, so only
   * this record shows that the library wipes it too. */
  const int sealed_ok = encrypt_chachapoly_symmetric(MESSAGE_LEN, message, key,
                                                     0, NULL, sealed);
  const int opened = decrypt_chachapoly_symmetric(sizeof sealed, sealed, key, 0,
                                                  NULL, decrypted);
  check_wipes("encrypt_chachapoly_symmetric and decrypt_chachapoly_symmetric",
              NULL, 0);
  sealed[sizeof sealed - 1] ^= 1;
  const int refused = decrypt_chachapoly_symmetric(sizeof sealed, sealed, key,
                                                   0, NULL, decrypted);
  check_wipes("decrypt_chachapoly_symmetric of a changed tag",
              (const struct wipe[]){ { output, sizeof decrypted } }, 1);
  CHECK(sealed_ok == 0 && opened == 0 && refused == -2,
        "symmetric encryption (%d) and decryption (%d) succeed and the "
        "changed tag is refused with -2 (got %d)",
        sealed_ok, opened, refused);
}

/* No allocation outlives the call that made it, on any path. */
static void
check_no_allocation_is_kept(const uint8_t *sender_pk, const uint8_t *sender_sk,
                            const uint8_t *receiver_pk,
                            const uint8_t *receiver_sk)
{
  uint8_t message[MESSAGE_LEN], encrypted[MESSAGE_LEN + OVERHEAD],
      decrypted[MESSAGE_LEN];
  uint8_t small_order[crypto_sign_ed25519_PUBLICKEYBYTES] = { 1 };
  memset(message, 0x42, sizeof message);

  const long before = demos_testing_outstanding_allocations();
  encrypt_chachapoly_asymmetric(MESSAGE_LEN, message, receiver_pk, sender_sk, 0,
                                NULL, encrypted);
  decrypt_chachapoly_asymmetric(sizeof encrypted, encrypted, sender_pk,
                                receiver_sk, 0, NULL, decrypted);
  encrypt_chachapoly_asymmetric(MESSAGE_LEN, message, small_order, sender_sk, 0,
                                NULL, encrypted);
  decrypt_chachapoly_asymmetric(sizeof encrypted, encrypted, small_order,
                                receiver_sk, 0, NULL, decrypted);
  encrypted[0] ^= 1;
  decrypt_chachapoly_asymmetric(sizeof encrypted, encrypted, sender_pk,
                                receiver_sk, 0, NULL, decrypted);
  const long after = demos_testing_outstanding_allocations();

  CHECK(before == 0 && after == 0,
        "no guarded allocation outlives its call, on success or on a "
        "rejected key or tag (%ld before, %ld after)",
        before, after);
}

/* The system generator, counting the calls that draw bytes. Emscripten has
 * no system generator to forward to (libsodium's JavaScript one cannot be
 * named), so there the number of draws is not checked; it does not depend
 * on the target. */
static unsigned long generator_draws = 0;

#ifndef __EMSCRIPTEN__
static void
counted_buf(void *const buffer, const size_t size)
{
  generator_draws++;
  randombytes_sysrandom_implementation.buf(buffer, size);
}

static uint32_t
counted_random(void)
{
  generator_draws++;
  return randombytes_sysrandom_implementation.random();
}

static const char *
counted_name(void)
{
  return "counted";
}

static const randombytes_implementation counted_generator
    = { counted_name, counted_random, NULL, NULL, counted_buf, NULL };

/* Installs the counting generator with a count of 0, or puts the system
 * generator back. */
static void
counting_draws(const int on)
{
  if (on) generator_draws = 0;
  randombytes_set_implementation(on ? &counted_generator
                                    : &randombytes_sysrandom_implementation);
}
#define DRAWS_COUNTED 1
#else
static void
counting_draws(const int on)
{
  (void)on;
}
#define DRAWS_COUNTED 0
#endif

/* The field work of a split and a restore, counted by demos_static_test.
 * Restoring computes the Lagrange weights from the public x coordinates
 * once: its inversions (one per share) and general multiplications do not
 * grow with the length of the secret, and each secret byte costs one
 * multiplication by a prepared weight per share. Splitting makes no
 * inversion and no general multiplication: Horner's rule starts from the
 * top coefficient, so each share byte costs THRESHOLD - 1 multiplications by
 * a prepared share index. split_secret draws all its coefficients with one
 * call to the generator, whatever the length of the secret. */
static void
check_field_work(void)
{
  enum
  {
    N = 7,
    T = 5,
    LONGEST = 200
  };
  static const unsigned int lengths[3] = { 1, 32, LONGEST };
  static uint8_t secret[LONGEST], restored[LONGEST], coefficients[LONGEST * T],
      shares[N * (LONGEST + 1)];
  struct demos_testing_field_operations split[3], restore[3], drawn[3], ignored;
  unsigned long draws[3];
  int restores = 1;

  random_bytes(sizeof secret, secret);
  random_bytes(sizeof coefficients, coefficients);
  demos_testing_take_field_operations(&split[0]);
  for (unsigned int k = 0; k < 3; k++)
  {
    const unsigned int S = lengths[k];
    split_secret_with_randomness(N, T, S, secret, S * T, coefficients, shares);
    demos_testing_take_field_operations(&split[k]);
    restore_secret(T, S, shares, restored);
    demos_testing_take_field_operations(&restore[k]);

    counting_draws(1);
    split_secret(N, T, S, secret, shares);
    counting_draws(0);
    draws[k] = generator_draws;
    demos_testing_take_field_operations(&drawn[k]);
    restores = restores
               && restore_secret(T, S, &shares[2 * (S + 1)], restored) == 0
               && memcmp(restored, secret, S) == 0;
    demos_testing_take_field_operations(&ignored);
  }

  unsigned int wrong = 0;
  for (unsigned int k = 0; k < 3; k++)
  {
    const unsigned long S = lengths[k];
    if (split[k].multiplications != 0 || split[k].inversions != 0
        || split[k].public_multiplications != N * S * (T - 1))
      wrong++;
    if (drawn[k].multiplications != 0 || drawn[k].inversions != 0
        || drawn[k].public_multiplications != N * S * (T - 1)
        || (DRAWS_COUNTED && draws[k] != 1))
      wrong++;
    if (restore[k].inversions != T
        || restore[k].multiplications != restore[0].multiplications
        || restore[k].public_multiplications != T * S)
      wrong++;
  }

  CHECK(wrong == 0 && restores,
        "restoring %u, %u and %u bytes from %u shares takes %lu, %lu and %lu "
        "inversions and %lu, %lu and %lu general multiplications, and one "
        "multiplication by a prepared weight per share and byte (%lu, %lu, "
        "%lu); splitting into %u shares makes %lu, %lu and %lu general "
        "multiplications and %u per share byte by a prepared index (%lu, %lu, "
        "%lu); split_secret makes the same and draws its coefficients in "
        "%lu, %lu and %lu calls to the generator%s, and its shares restore "
        "(%s) (%u wrong)",
        lengths[0], lengths[1], lengths[2], T, restore[0].inversions,
        restore[1].inversions, restore[2].inversions,
        restore[0].multiplications, restore[1].multiplications,
        restore[2].multiplications, restore[0].public_multiplications,
        restore[1].public_multiplications, restore[2].public_multiplications, N,
        split[0].multiplications, split[1].multiplications,
        split[2].multiplications, T - 1, split[0].public_multiplications,
        split[1].public_multiplications, split[2].public_multiplications,
        draws[0], draws[1], draws[2],
        DRAWS_COUNTED ? "" : " (not counted under Emscripten)",
        restores ? "yes" : "no", wrong);
}

int
main(void)
{
  uint8_t sender_pk[crypto_sign_ed25519_PUBLICKEYBYTES];
  uint8_t sender_sk[crypto_sign_ed25519_SECRETKEYBYTES];
  uint8_t receiver_pk[crypto_sign_ed25519_PUBLICKEYBYTES];
  uint8_t receiver_sk[crypto_sign_ed25519_SECRETKEYBYTES];
  keypair(sender_pk, sender_sk);
  keypair(receiver_pk, receiver_sk);

  check_asymmetric_encryption_faults(sender_pk, sender_sk, receiver_pk,
                                     receiver_sk);
  check_symmetric_encryption_needs_no_allocation();
  check_secrets_are_wiped(sender_pk, sender_sk, receiver_pk, receiver_sk);
  check_no_allocation_is_kept(sender_pk, sender_sk, receiver_pk, receiver_sk);
  check_field_work();

  return check_summary("fault injection");
}
