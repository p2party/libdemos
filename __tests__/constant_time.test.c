#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include <valgrind/memcheck.h>

#include "../include/demos.h"
#include "../src/shamir/ring.c"
#include "check.h"

/* Constant time, checked by valgrind's memcheck (the method of ctgrind and
 * TIMECOP). Each check marks its secret inputs undefined; memcheck then
 * reports every conditional jump or move and every memory address that
 * depends on them, which is what a timing or cache attacker can observe.
 * A check passes when its call adds no report. The outputs depend on the
 * secrets too, so they are marked defined again before the test reads
 * them.
 *
 * Covered: the field arithmetic itself (included from src/shamir/ring.c),
 * the three Shamir entry points, and the library functions on the same
 * path whose secrets reach only constant-time code: SHA-512, Ed25519 key
 * derivation and signing, symmetric encryption, the commitment ladder and
 * commit. Not covered, because their outcome legitimately branches on a
 * value derived from a secret: decryption (whether the tag verifies),
 * asymmetric encryption and decryption (libsodium rejects an all-zero
 * shared secret), generate_proof (whether the identities open the
 * commit) and Argon2id (its second half addresses memory by data, by
 * design).
 *
 * The last check is a control: a table read at a secret index must be
 * reported, so a run where memcheck saw nothing proves something. */

#define SECRET(buffer, len) VALGRIND_MAKE_MEM_UNDEFINED((buffer), (len))
#define PUBLIC(buffer, len) VALGRIND_MAKE_MEM_DEFINED((buffer), (len))

static unsigned long
reports(void)
{
  return (unsigned long)VALGRIND_COUNT_ERRORS;
}

static void
check_quiet(const char *call, const unsigned long before, const int correct)
{
  const unsigned long added = reports() - before;

  CHECK(added == 0 && correct,
        "%s: no branch or address depends on a secret (%lu memcheck "
        "reports), and the result is right (%s)",
        call, added, correct ? "yes" : "no");
}

static void
check_field_arithmetic(void)
{
  unsigned int a = 0xc5, b = 0x3a;
  uint8_t multiples[8];
  unsigned int out[6];

  SECRET(&a, sizeof a);
  SECRET(&b, sizeof b);
  const unsigned long before = reports();
  ring_multiples(b, multiples);
  out[0] = multiply(a, b);
  out[1] = multiply_by(a, multiples);
  out[2] = inverse(b);
  out[3] = divide(a, b);
  out[4] = add(a, b);
  out[5] = subtract(a, b);
  PUBLIC(out, sizeof out);
  PUBLIC(&a, sizeof a);
  PUBLIC(&b, sizeof b);

  check_quiet(
      "multiply, ring_multiples, multiply_by, inverse, divide, add", before,
      out[0] == out[1] && multiply(out[2], b) == 1 && multiply(out[3], b) == a
          && out[4] == (a ^ b) && out[5] == (a ^ b));
}

static void
check_shamir(void)
{
  enum
  {
    N = 5,
    T = 3,
    S = 32
  };
  uint8_t secret[S], coefficients[S * T], shares[N * (S + 1)], restored[S];

  random_bytes(sizeof secret, secret);
  random_bytes(sizeof coefficients, coefficients);

  SECRET(secret, sizeof secret);
  SECRET(coefficients, sizeof coefficients);
  unsigned long before = reports();
  int res = split_secret_with_randomness(N, T, S, secret, sizeof coefficients,
                                         coefficients, shares);
  PUBLIC(shares, sizeof shares);
  check_quiet("split_secret_with_randomness (secret and coefficients)", before,
              res == 0);

  /* Every byte of a share but its x coordinate is secret. */
  for (unsigned int j = 0; j < N; j++)
    SECRET(&shares[j * (S + 1)], S);
  before = reports();
  res = restore_secret(T, S, &shares[2 * (S + 1)], restored);
  PUBLIC(restored, sizeof restored);
  PUBLIC(secret, sizeof secret);
  check_quiet("restore_secret (the shares' bytes)", before,
              res == 0 && memcmp(restored, secret, S) == 0);

  /* split_secret draws its coefficients inside the call, and memcheck takes
   * the generator's output as defined, so only the secret byte is checked
   * here; split_secret_with_randomness above covers the same evaluation
   * with every coefficient secret. */
  SECRET(secret, sizeof secret);
  before = reports();
  res = split_secret(N, T, S, secret, shares);
  PUBLIC(shares, sizeof shares);
  PUBLIC(secret, sizeof secret);
  const int restores = restore_secret(T, S, shares, restored) == 0
                       && memcmp(restored, secret, S) == 0;
  check_quiet("split_secret (secret)", before, res == 0 && restores);
}

static void
check_signatures_and_hashing(void)
{
  uint8_t seed[crypto_sign_ed25519_SEEDBYTES];
  uint8_t pk[crypto_sign_ed25519_PUBLICKEYBYTES];
  uint8_t sk[crypto_sign_ed25519_SECRETKEYBYTES];
  uint8_t signature[crypto_sign_ed25519_BYTES];
  uint8_t hash[crypto_hash_sha512_BYTES];
  static const uint8_t message[] = "constant-time test";

  random_bytes(sizeof seed, seed);

  SECRET(seed, sizeof seed);
  unsigned long before = reports();
  int res = sha512(sizeof seed, seed, hash);
  PUBLIC(hash, sizeof hash);
  check_quiet("sha512 (data)", before, res == 0);

  before = reports();
  res = keypair_from_seed(pk, sk, seed);
  PUBLIC(pk, sizeof pk);
  check_quiet("keypair_from_seed (seed)", before, res == 0);

  /* The secret key's first half is the seed; its second half is the public
   * key, which keypair_from_seed derived from the seed and is public. */
  PUBLIC(sk, sizeof sk);
  SECRET(sk, crypto_sign_ed25519_SEEDBYTES);
  before = reports();
  res = sign(sizeof message, message, sk, signature);
  PUBLIC(signature, sizeof signature);
  check_quiet("sign (secret key)", before,
              res == 0 && verify(sizeof message, message, pk, signature) == 0);
}

static void
check_encryption(void)
{
  uint8_t key[crypto_aead_xchacha20poly1305_ietf_KEYBYTES];
  uint8_t message[64], encrypted[64 + 40], decrypted[64];

  random_bytes(sizeof key, key);
  memset(message, 0x42, sizeof message);

  SECRET(key, sizeof key);
  SECRET(message, sizeof message);
  const unsigned long before = reports();
  const int res = encrypt_chachapoly_symmetric(sizeof message, message, key, 0,
                                               NULL, encrypted);
  PUBLIC(encrypted, sizeof encrypted);
  PUBLIC(key, sizeof key);
  PUBLIC(message, sizeof message);
  const int opens = decrypt_chachapoly_symmetric(sizeof encrypted, encrypted,
                                                 key, 0, NULL, decrypted)
                        == 0
                    && memcmp(decrypted, message, sizeof message) == 0;
  check_quiet("encrypt_chachapoly_symmetric (key and message)", before,
              res == 0 && opens);
}

static void
check_commitments(void)
{
  enum
  {
    N = 3
  };
  uint8_t nonces[N * crypto_auth_hmacsha512_KEYBYTES];
  uint8_t pks[N * crypto_sign_ed25519_PUBLICKEYBYTES];
  uint8_t sks[N * crypto_sign_ed25519_SECRETKEYBYTES];
  uint8_t details[crypto_auth_hmacsha512_BYTES];
  uint8_t previous[crypto_hash_sha512_BYTES], current[crypto_hash_sha512_BYTES];

  generate_identities(N, nonces, pks, sks);
  random_bytes(sizeof previous, previous);

  SECRET(nonces, sizeof nonces);
  unsigned long before = reports();
  int res = generate_commit_details(N, nonces, pks, details);
  check_quiet("generate_commit_details (nonces)", before, res == 0);

  before = reports();
  res = commit(current, previous, details);
  PUBLIC(current, sizeof current);
  check_quiet("commit (details)", before, res == 0);
}

/* A table read at a secret index, which memcheck must report. */
static void
check_control(void)
{
  static const uint8_t table[256] = { 1, 2, 3 };
  uint8_t index = 2;
  volatile uint8_t read;

  SECRET(&index, sizeof index);
  const unsigned long before = reports();
  read = table[index];
  const unsigned long added = reports() - before;
  (void)read;

  CHECK(added > 0,
        "control: a table read at a secret index is reported (%lu memcheck "
        "reports)",
        added);
}

int
main(void)
{
  if (!RUNNING_ON_VALGRIND)
  {
    printf("FAIL: run this test under valgrind --tool=memcheck\n");
    return 1;
  }

  check_field_arithmetic();
  check_shamir();
  check_signatures_and_hashing();
  check_encryption();
  check_commitments();
  check_control();

  return check_summary("constant-time");
}
