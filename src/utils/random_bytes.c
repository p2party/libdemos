#include "utils.h"

#include "../../libsodium/src/libsodium/include/sodium/randombytes.h"

/* Every random byte comes from libsodium's generator: the operating system's
 * on native targets and, under Emscripten, libsodium's JavaScript source,
 * which uses crypto.getRandomValues, then Node's crypto module, and throws
 * "No secure random number generator found" when neither exists. An
 * embedder may supply Module.getRandomValue instead.
 *
 * Fills SIZE bytes. Returns 0, or -1 if libsodium cannot be initialised
 * (array is then untouched). */
int
random_bytes(const unsigned int SIZE, uint8_t *array)
{
  if (demos_init() != 0) return -1;

  if (SIZE > 0) randombytes_buf(array, SIZE);

  return 0;
}
