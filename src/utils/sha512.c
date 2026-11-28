#include "./utils.h"

/* SHA-512 of DATA_LEN bytes; data may be NULL when DATA_LEN is 0. Returns 0. */
int
sha512(const unsigned int DATA_LEN, const uint8_t *data,
       uint8_t hash[crypto_hash_sha512_BYTES])
{
  static const uint8_t empty[1] = { 0 };

  return crypto_hash_sha512(hash, DATA_LEN == 0 ? empty : data, DATA_LEN);
}
