#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>

#include "fuzz.h"

/* Writes the seed corpora under the directory given as the only argument:
 * a few valid inputs per harness, so each starts from accepted proofs,
 * shares and ciphertexts. The committed corpora in fuzz/corpus were written
 * by this program. Keys and coefficients are deterministic; encryption
 * nonces are random, so ciphertext seeds differ between runs. */

static int
write_seed(const char *directory, const char *harness, const char *name,
           const uint8_t *data, const size_t size)
{
  char path[4096];
  snprintf(path, sizeof path, "%s/%s", directory, harness);
  if (mkdir(path, 0755) != 0 && errno != EEXIST) return -1;
  snprintf(path, sizeof path, "%s/%s/%s", directory, harness, name);

  FILE *file = fopen(path, "wb");
  if (file == NULL) return -1;
  const size_t written = fwrite(data, 1, size, file);
  fclose(file);

  return written == size ? 0 : -1;
}

static void
store_be(uint8_t *out, uint64_t value, int bytes)
{
  for (int i = bytes - 1; i >= 0; i--)
  {
    out[i] = (uint8_t)value;
    value >>= 8;
  }
}

static int
proof_seeds(const char *directory)
{
  enum
  {
    N = 3,
    R = 1,
    H = 64,
    PROOF_LEN = DEMOS_PROOF_LEN(N - R)
  };
  uint8_t seed[32], nonces[N * 32], pks[N * 32], sks[N * 64];
  uint8_t details[H], previous[H], current[H];
  uint8_t input[1 + 32 + 64 + 8 + H + PROOF_LEN];
  uint8_t *domain = input + 1, *action = domain + 32, *now = action + 64;
  uint8_t *commitment = now + 8, *proof = commitment + H;

  for (int i = 0; i < N; i++)
  {
    memset(seed, 0x30 + i, sizeof seed);
    keypair_from_seed(&pks[i * 32], &sks[i * 64], seed);
    memset(&nonces[i * 32], 0x40 + i, 32);
  }
  memset(previous, 0x50, sizeof previous);
  memset(domain, 0x60, 32);
  memset(action, 0x70, 64);
  generate_commit_details(N, nonces, pks, details);
  commit(current, previous, details);

  input[0] = 0;
  store_be(now, 10, 8);
  memcpy(commitment, current, H);
  if (generate_proof(PROOF_LEN, N, domain, action, 20, current, previous,
                     nonces, pks, &sks[R * 64], proof)
      != 0)
    return -1;

  const uint8_t oracle_a[] = { 1, 0x5a, 0x00, 0x13, 0x37 };
  const uint8_t oracle_b[] = { 1, 0x01, 0x04, 0xff, 0x00, 0x42, 0x42 };
  return write_seed(directory, "proof", "valid-proof", input, sizeof input)
         | write_seed(directory, "proof", "oracle-a", oracle_a, sizeof oracle_a)
         | write_seed(directory, "proof", "oracle-b", oracle_b,
                      sizeof oracle_b);
}

static int
merkle_seeds(const char *directory)
{
  enum
  {
    N = 5,
    INDEX = 3,
    H = 64
  };
  uint8_t leaves[N * H], root[H], proof[DEMOS_MERKLE_MAX_PROOF_BYTES];
  for (int i = 0; i < N; i++)
    memset(&leaves[i * H], 0x10 + i, H);
  get_merkle_root(N, leaves, root);
  const int len = get_merkle_proof(N, leaves, INDEX, proof);
  if (len < 0) return -1;

  uint8_t input[1 + 8 + 2 * H + DEMOS_MERKLE_MAX_PROOF_BYTES];
  input[0] = 0;
  store_be(input + 1, N, 4);
  store_be(input + 5, INDEX, 4);
  memcpy(input + 9, &leaves[INDEX * H], H);
  memcpy(input + 9 + H, root, H);
  memcpy(input + 9 + 2 * H, proof, (size_t)len);

  const uint8_t tree_a[] = { 1, 0x02, 0x00, 0x07 };
  const uint8_t tree_b[] = { 1, 0xfe, 0xff, 0x01, 0x99 };
  return write_seed(directory, "merkle", "valid-proof", input,
                    9 + 2 * H + (size_t)len)
         | write_seed(directory, "merkle", "tree-a", tree_a, sizeof tree_a)
         | write_seed(directory, "merkle", "tree-b", tree_b, sizeof tree_b);
}

static int
shamir_seeds(const char *directory)
{
  enum
  {
    SHARES = 3,
    SECRET = 8
  };
  uint8_t secret[SECRET], coefficients[SECRET * 2];
  uint8_t input[3 + SHARES * (SECRET + 1)];
  memset(secret, 0x5c, sizeof secret);
  memset(coefficients, 0x3a, sizeof coefficients);

  input[0] = 0;
  input[1] = SHARES - 2;
  input[2] = SECRET;
  if (split_secret_with_randomness(SHARES, 2, SECRET, secret,
                                   sizeof coefficients, coefficients, input + 3)
      != 0)
    return -1;

  const uint8_t split_a[] = { 1, 0x00 };
  const uint8_t split_b[] = { 1, 0x31, 0x41, 0x59, 0x26 };
  return write_seed(directory, "shamir", "valid-shares", input, sizeof input)
         | write_seed(directory, "shamir", "split-a", split_a, sizeof split_a)
         | write_seed(directory, "shamir", "split-b", split_b, sizeof split_b);
}

static int
decrypt_seeds(const char *directory)
{
  enum
  {
    OVERHEAD = 40,
    MESSAGE = 16
  };
  uint8_t key[32], seed[32], sender_pk[32], sender_sk[64], receiver_pk[32],
      receiver_sk[64];
  uint8_t message[MESSAGE], symmetric[1 + MESSAGE + OVERHEAD],
      asymmetric[1 + MESSAGE + OVERHEAD];

  /* The keys of decrypt_fuzz.c. */
  memset(seed, 0x11, sizeof seed);
  memcpy(key, seed, sizeof key);
  keypair_from_seed(sender_pk, sender_sk, seed);
  seed[0] = 0x22;
  keypair_from_seed(receiver_pk, receiver_sk, seed);
  memset(message, 0x6d, sizeof message);

  symmetric[0] = 0;
  asymmetric[0] = 0;
  if (encrypt_chachapoly_symmetric(MESSAGE, message, key, 0, NULL,
                                   symmetric + 1)
          != 0
      || encrypt_chachapoly_asymmetric(MESSAGE, message, receiver_pk, sender_sk,
                                       0, NULL, asymmetric + 1)
             != 0)
    return -1;

  const uint8_t round_trip[] = { 1, 'l', 'i', 'b', 'd', 'e', 'm', 'o', 's' };
  return write_seed(directory, "decrypt", "valid-symmetric", symmetric,
                    sizeof symmetric)
         | write_seed(directory, "decrypt", "valid-asymmetric", asymmetric,
                      sizeof asymmetric)
         | write_seed(directory, "decrypt", "round-trip", round_trip,
                      sizeof round_trip);
}

int
main(int argc, char **argv)
{
  if (argc != 2) return 2;
  if (mkdir(argv[1], 0755) != 0 && errno != EEXIST) return 1;

  return proof_seeds(argv[1]) | merkle_seeds(argv[1]) | shamir_seeds(argv[1])
                 | decrypt_seeds(argv[1])
             ? 1
             : 0;
}
