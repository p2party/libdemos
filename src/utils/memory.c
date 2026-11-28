#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>

#include "../../libsodium/src/libsodium/include/sodium/utils.h"

/* Every heap allocation in the library goes through these two functions.
 * Secret material lives in sodium_malloc memory and is wiped before it is
 * released. Builds with DEMOS_TESTING can make any allocation fail, so the
 * tests reach every allocation-failure path. */

#ifdef DEMOS_TESTING
static long demos_testing_failing_allocation = -1;
static unsigned long demos_testing_allocations = 0;

/* The allocation with this zero-based index, counted from this call, fails.
 * A negative index lets every allocation succeed. */
void
demos_testing_fail_allocation(const long index)
{
  demos_testing_failing_allocation = index;
  demos_testing_allocations = 0;
}

/* Allocations attempted since the last demos_testing_fail_allocation call. */
unsigned long
demos_testing_allocation_count(void)
{
  return demos_testing_allocations;
}
#endif

static void *
demos_secure_alloc(const size_t size)
{
#ifdef DEMOS_TESTING
  const unsigned long index = demos_testing_allocations++;
  if (demos_testing_failing_allocation >= 0
      && index == (unsigned long)demos_testing_failing_allocation)
    return NULL;
#endif

  return sodium_malloc(size);
}

static void
demos_secure_free(void *pointer, const size_t size)
{
  if (pointer == NULL) return;

  sodium_memzero(pointer, size);
  sodium_free(pointer);
}
