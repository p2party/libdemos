#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include <valgrind/memcheck.h>

#include "../include/demos.h"
#include "../libsodium/src/libsodium/include/sodium/randombytes.h"
#include "../libsodium/src/libsodium/include/sodium/randombytes_sysrandom.h"
#include "../src/shamir/ring.c"
#include "check.h"

/* Constant time, checked by valgrind's memcheck (the method of ctgrind and
 * TIMECOP). Each check marks its secret inputs undefined; memcheck then
 * reports every conditional jump or move and every memory address that
 * depends on them, which is what a timing or cache attacker can observe.
 * A check passes when its call adds no report and its result is right:
 * equal to a known answer where the function is deterministic, and
 * otherwise restored, verified or decrypted. The outputs depend on the
 * secrets too, so they are marked defined again before the test reads
 * them.
 *
 * Secrets that a function draws inside the call (split_secret's
 * coefficients, the seeds of keypair and generate_identities, their
 * nonces) come from libsodium's generator, whose output memcheck takes as
 * defined. Around those calls the test installs a generator that marks its
 * output undefined (drawing_secrets), and puts the system generator back
 * afterwards; after each such call a check confirms that the system
 * generator is back. Symmetric encryption draws only its nonce, which is
 * public.
 *
 * Covered: the field arithmetic itself (included from src/shamir/ring.c),
 * the three Shamir entry points, and the library functions on the same
 * path whose secrets reach only constant-time code: SHA-512, Ed25519 key
 * generation (keypair, keypair_from_seed, keypair_from_secret_key,
 * generate_identities) and signing, symmetric encryption, the commitment
 * ladder and commit. Not covered, because their outcome legitimately
 * branches on a value derived from a secret: decryption (whether the tag
 * verifies), asymmetric encryption and decryption (libsodium rejects an
 * all-zero shared secret), generate_proof (whether the identities open the
 * commit) and Argon2id (its second half addresses memory by data, by
 * design). random_bytes is not a check: nothing in it reads the bytes it
 * draws, so memcheck could not report anything there.
 *
 * Three controls come last, and each must be reported: a table read at an
 * index marked secret, a table read at an index drawn through the marking
 * generator, and a branch on a byte marked secret. So a run in which the
 * checks saw nothing proves something. Finally the total number of reports
 * in the run must equal the controls' reports, so a report outside every
 * measured call fails the test too. */

#define SECRET(buffer, len) VALGRIND_MAKE_MEM_UNDEFINED((buffer), (len))
#define PUBLIC(buffer, len) VALGRIND_MAKE_MEM_DEFINED((buffer), (len))

/* The system generator's bytes, marked undefined: every byte the library
 * draws through this generator is treated as a secret. */
static void
marked_buf(void *const buffer, const size_t size)
{
  randombytes_sysrandom_implementation.buf(buffer, size);
  SECRET(buffer, size);
}

static const char *
marked_name(void)
{
  return "memcheck-marked";
}

static uint32_t
marked_random(void)
{
  return randombytes_sysrandom_implementation.random();
}

static const randombytes_implementation marked_generator
    = { marked_name, marked_random, NULL, NULL, marked_buf, NULL };

/* Installs the marking generator. */
static void
drawing_secrets(void)
{
  randombytes_set_implementation(&marked_generator);
}

/* Puts the system generator back after the marked call named by call, and
 * checks that it is back. */
static void
drawn_secrets(const char *call)
{
  randombytes_set_implementation(&randombytes_sysrandom_implementation);
  CHECK(strcmp(randombytes_implementation_name(), "sysrandom") == 0,
        "the system generator is back after %s (%s)", call,
        randombytes_implementation_name());
}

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

/* 1 if the LEN bytes of value are the hexadecimal known answer. */
static int
known(const uint8_t *value, const size_t len, const char *hex)
{
  if (strlen(hex) != 2 * len) return 0;

  for (size_t i = 0; i < len; i++)
  {
    unsigned int byte;
    if (sscanf(&hex[2 * i], "%2x", &byte) != 1 || value[i] != byte) return 0;
  }

  return 1;
}

/* 1 if the Ed25519 secret key's first half, its seed, gives this public key
 * and this secret key. Both must be marked public. */
static int
same_key_pair(const uint8_t *public_key, const uint8_t *secret_key)
{
  uint8_t pk[crypto_sign_ed25519_PUBLICKEYBYTES];
  uint8_t sk[crypto_sign_ed25519_SECRETKEYBYTES];

  return keypair_from_seed(pk, sk, secret_key) == 0
         && memcmp(pk, public_key, sizeof pk) == 0
         && memcmp(sk, secret_key, sizeof sk) == 0;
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

  /* split_secret draws its coefficients inside the call, through the
   * marking generator, so they are secret like the secret byte. */
  SECRET(secret, sizeof secret);
  drawing_secrets();
  before = reports();
  res = split_secret(N, T, S, secret, shares);
  const unsigned long split_reports = reports() - before;
  drawn_secrets("split_secret");
  PUBLIC(shares, sizeof shares);
  PUBLIC(secret, sizeof secret);
  const int restores = restore_secret(T, S, shares, restored) == 0
                       && memcmp(restored, secret, S) == 0;
  CHECK(split_reports == 0 && res == 0 && restores,
        "split_secret (secret and the coefficients it draws): no branch or "
        "address depends on a secret (%lu memcheck reports), and the result "
        "is right (%s)",
        split_reports, res == 0 && restores ? "yes" : "no");
}

/* RFC 8032, section 7.1, test 1: the seed, its public key and the signature
 * of the empty message. */
#define RFC8032_SEED                                                           \
  "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"
#define RFC8032_PUBLIC_KEY                                                     \
  "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
#define RFC8032_SIGNATURE                                                      \
  "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"           \
  "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
/* SHA-512 of the 32 bytes 0x00 to 0x1f (Python's hashlib). */
#define SHA512_OF_0_TO_31                                                      \
  "3d94eea49c580aef816935762be049559d6d1440dede12e6a125f1841fff8e6f"           \
  "a9d71862a3e5746b571be3d187b0041046f52ebd850c7cbd5fde8ee38473b649"

static void
check_signatures_and_hashing(void)
{
  uint8_t seed[crypto_sign_ed25519_SEEDBYTES];
  uint8_t pk[crypto_sign_ed25519_PUBLICKEYBYTES];
  uint8_t sk[crypto_sign_ed25519_SECRETKEYBYTES];
  uint8_t signature[crypto_sign_ed25519_BYTES];
  uint8_t data[32], hash[crypto_hash_sha512_BYTES];

  /* keypair draws the seed; keypair_from_secret_key reads only the public
   * half of the secret key. */
  drawing_secrets();
  unsigned long before = reports();
  const int generated = keypair(pk, sk);
  const unsigned long keypair_reports = reports() - before;
  drawn_secrets("keypair");
  PUBLIC(pk, sizeof pk);
  PUBLIC(sk + crypto_sign_ed25519_SEEDBYTES,
         crypto_sign_ed25519_PUBLICKEYBYTES);
  uint8_t pk_again[crypto_sign_ed25519_PUBLICKEYBYTES];
  before = reports();
  int res = keypair_from_secret_key(pk_again, sk);
  check_quiet("keypair_from_secret_key (secret key)", before,
              res == 0 && memcmp(pk_again, pk, sizeof pk) == 0);

  /* The key pair is right when its seed, the secret key's first half,
   * gives it again; the measured calls are over, so the seed is read as
   * public data. */
  PUBLIC(sk, sizeof sk);
  const int derived = same_key_pair(pk, sk);
  CHECK(keypair_reports == 0 && generated == 0 && derived,
        "keypair (the seed it draws): no branch or address depends on a "
        "secret (%lu memcheck reports), and the result is right: its seed "
        "gives the same key pair (%s)",
        keypair_reports, generated == 0 && derived ? "yes" : "no");

  for (unsigned int i = 0; i < sizeof data; i++)
    data[i] = (uint8_t)i;
  SECRET(data, sizeof data);
  before = reports();
  res = sha512(sizeof data, data, hash);
  PUBLIC(hash, sizeof hash);
  check_quiet("sha512 (data)", before,
              res == 0 && known(hash, sizeof hash, SHA512_OF_0_TO_31));

  for (unsigned int i = 0; i < sizeof seed; i++)
  {
    unsigned int byte;
    sscanf(&RFC8032_SEED[2 * i], "%2x", &byte);
    seed[i] = (uint8_t)byte;
  }
  SECRET(seed, sizeof seed);
  before = reports();
  res = keypair_from_seed(pk, sk, seed);
  PUBLIC(pk, sizeof pk);
  check_quiet("keypair_from_seed (seed)", before,
              res == 0 && known(pk, sizeof pk, RFC8032_PUBLIC_KEY));

  /* The secret key's first half is the seed; its second half is the public
   * key, which keypair_from_seed derived from the seed and is public. */
  PUBLIC(sk, sizeof sk);
  SECRET(sk, crypto_sign_ed25519_SEEDBYTES);
  before = reports();
  res = sign(0, NULL, sk, signature);
  PUBLIC(signature, sizeof signature);
  check_quiet("sign (secret key)", before,
              res == 0
                  && known(signature, sizeof signature, RFC8032_SIGNATURE));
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

/* The ladder over three identities whose nonce i is the bytes 32i to
 * 32i + 31 and whose public key i is the bytes 96 + 32i to 127 + 32i, and
 * its commit after a previous commit of 64 bytes 0x5a, computed with
 * Python's hmac and hashlib. */
#define LADDER_DETAILS                                                         \
  "a543ba015c2d5ffa5971c1737331c75b4a6eed125a5433a883c2efa86d7d1c12"           \
  "7c722e243ba1f36593768efd3756b0e128cbffc2a557c37491b32b4316c80731"
#define LADDER_COMMIT                                                          \
  "510b96fe0d68db719a284090c3a79a34ac916a2453d3a2f0e9cc4fc5109f94fb"           \
  "9b2e1a0b089a7dce3843a1298bf5c1929516a4db4be1ddd36584192311c7e5cf"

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

  /* generate_identities draws the nonces and the seeds. */
  drawing_secrets();
  unsigned long before = reports();
  int res = generate_identities(N, nonces, pks, sks);
  const unsigned long identities_reports = reports() - before;
  drawn_secrets("generate_identities");

  /* Each identity's key pair is the one its seed gives. */
  PUBLIC(pks, sizeof pks);
  PUBLIC(sks, sizeof sks);
  int derived = 1;
  for (unsigned int i = 0; i < N; i++)
    derived = derived
              && same_key_pair(&pks[i * crypto_sign_ed25519_PUBLICKEYBYTES],
                               &sks[i * crypto_sign_ed25519_SECRETKEYBYTES]);
  CHECK(identities_reports == 0 && res == 0 && derived,
        "generate_identities (the nonces and seeds it draws): no branch or "
        "address depends on a secret (%lu memcheck reports), and the result "
        "is right: each seed gives its identity's key pair (%s)",
        identities_reports, res == 0 && derived ? "yes" : "no");

  for (unsigned int i = 0; i < sizeof nonces; i++)
    nonces[i] = (uint8_t)i;
  for (unsigned int i = 0; i < sizeof pks; i++)
    pks[i] = (uint8_t)(sizeof nonces + i);
  memset(previous, 0x5a, sizeof previous);

  SECRET(nonces, sizeof nonces);
  before = reports();
  res = generate_commit_details(N, nonces, pks, details);
  PUBLIC(details, sizeof details);
  check_quiet("generate_commit_details (nonces)", before,
              res == 0 && known(details, sizeof details, LADDER_DETAILS));

  /* The details are secret again for commit. */
  SECRET(details, sizeof details);
  before = reports();
  res = commit(current, previous, details);
  PUBLIC(current, sizeof current);
  check_quiet("commit (details)", before,
              res == 0 && known(current, sizeof current, LADDER_COMMIT));
}

/* Each control must be reported; returns the reports they made. */
static unsigned long
check_controls(void)
{
  static const uint8_t table[256] = { 1, 2, 3 };
  uint8_t index = 2, drawn = 0, bit = 1;
  volatile uint8_t read;
  volatile unsigned int taken = 0;

  printf("Expected next: memcheck's reports for the three controls below, "
         "which must make them\n");
  fflush(stdout);

  SECRET(&index, sizeof index);
  unsigned long before = reports();
  read = table[index];
  const unsigned long marked = reports() - before;

  drawing_secrets();
  random_bytes(sizeof drawn, &drawn);
  drawn_secrets("random_bytes in the control");
  before = reports();
  read = table[drawn];
  const unsigned long generated = reports() - before;
  (void)read;

  SECRET(&bit, sizeof bit);
  before = reports();
  if (bit & 1) taken++;
  const unsigned long branched = reports() - before;
  (void)taken;

  CHECK(marked > 0,
        "control: a table read at an index marked secret is reported (%lu "
        "memcheck reports)",
        marked);
  CHECK(generated > 0,
        "control: a table read at an index drawn through the marking "
        "generator is reported (%lu memcheck reports)",
        generated);
  CHECK(branched > 0,
        "control: a branch on a byte marked secret is reported (%lu memcheck "
        "reports)",
        branched);

  return marked + generated + branched;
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
  const unsigned long controls = check_controls();

  const unsigned long total = reports();
  CHECK(total == controls,
        "memcheck reported only in the controls (%lu reports in the run, %lu "
        "in the controls)",
        total, controls);

  return check_summary("constant-time");
}
