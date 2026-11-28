#ifndef demos_fuzz_H
#define demos_fuzz_H

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "../include/demos.h"

/* Shared by the libFuzzer harnesses. A harness calls FUZZ_ASSERT for every
 * property it checks; a violation aborts, which libFuzzer reports as a
 * crash with the input that caused it. */
#define FUZZ_ASSERT(condition)                                                 \
  do                                                                           \
  {                                                                            \
    if (!(condition)) abort();                                                 \
  } while (0)

/* Expands the input into LEN deterministic bytes, so short inputs can
 * describe large structures. */
static void
fuzz_expand(const uint8_t *data, const size_t size, const uint32_t label,
            uint8_t *out, const size_t len)
{
  uint8_t block[crypto_hash_sha512_BYTES];
  crypto_hash_sha512_state state;

  for (size_t done = 0, counter = 0; done < len; counter++)
  {
    const uint8_t header[8]
        = { (uint8_t)(label >> 24),   (uint8_t)(label >> 16),
            (uint8_t)(label >> 8),    (uint8_t)label,
            (uint8_t)(counter >> 24), (uint8_t)(counter >> 16),
            (uint8_t)(counter >> 8),  (uint8_t)counter };
    crypto_hash_sha512_init(&state);
    crypto_hash_sha512_update(&state, header, sizeof header);
    crypto_hash_sha512_update(&state, data, size);
    crypto_hash_sha512_final(&state, block);

    const size_t take = len - done < sizeof block ? len - done : sizeof block;
    memcpy(out + done, block, take);
    done += take;
  }
}

#endif
