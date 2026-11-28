#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>

#include "../../libsodium/src/libsodium/include/sodium/core.h"
#include "../../libsodium/src/libsodium/include/sodium/utils.h"

/* Initialisation, wiping and the library's only heap allocation.
 *
 * demos_init() runs sodium_init() before the first use of the random number
 * generator, the guarded allocator or Argon2. sodium_init() is idempotent and
 * thread-safe, and every entry point that needs it calls it and reports a
 * failure through its return code.
 *
 * demos_wipe() clears secret material with sodium_memzero. Secret material
 * lives on the stack or in sodium_malloc memory and is wiped on every return
 * path.
 *
 * Builds with DEMOS_TESTING can make any allocation fail, count allocations
 * that are not freed, and record which buffers the library wiped (address
 * and length) and where its last allocation was, so the tests reach every
 * failure path and see which secrets are cleared on it. */

#ifdef DEMOS_TESTING
#include "../../__tests__/testing.h"

static long demos_testing_failing_allocation = -1;
static unsigned long demos_testing_allocations = 0;
static long demos_testing_outstanding = 0;
static uintptr_t demos_testing_allocation = 0;
static struct demos_testing_wipe demos_testing_wipes[DEMOS_TESTING_MAX_WIPES];
static size_t demos_testing_wipe_count = 0;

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

/* Allocations made and not yet freed. */
long
demos_testing_outstanding_allocations(void)
{
  return demos_testing_outstanding;
}

/* The address the last allocation returned, 0 if it failed. */
uintptr_t
demos_testing_last_allocation(void)
{
  return demos_testing_allocation;
}

/* Copies the wipes since the last call, oldest first, into wipes (at most
 * DEMOS_TESTING_MAX_WIPES of them) and returns how many there were; clears
 * the record. */
size_t
demos_testing_take_wipes(struct demos_testing_wipe *wipes)
{
  const size_t count = demos_testing_wipe_count;
  for (size_t i = 0; i < count && i < DEMOS_TESTING_MAX_WIPES; i++)
    wipes[i] = demos_testing_wipes[i];
  demos_testing_wipe_count = 0;

  return count;
}
#endif

static int
demos_init(void)
{
  return sodium_init() < 0 ? -1 : 0;
}

/* Wipes size bytes at pointer. A buffer of zero bytes may be NULL, and is
 * not passed on: glibc's explicit_bzero, which sodium_memzero calls there,
 * declares its pointer non-null even for a length of 0. */
static void
demos_wipe(void *const pointer, const size_t size)
{
  if (size == 0) return;

  sodium_memzero(pointer, size);

#ifdef DEMOS_TESTING
  if (demos_testing_wipe_count < DEMOS_TESTING_MAX_WIPES)
  {
    demos_testing_wipes[demos_testing_wipe_count].address = (uintptr_t)pointer;
    demos_testing_wipes[demos_testing_wipe_count].size = size;
  }
  demos_testing_wipe_count++;
#endif
}

static void *
demos_secure_alloc(const size_t size)
{
#ifdef DEMOS_TESTING
  const unsigned long index = demos_testing_allocations++;
  if (demos_testing_failing_allocation >= 0
      && index == (unsigned long)demos_testing_failing_allocation)
  {
    demos_testing_allocation = 0;
    return NULL;
  }
#endif

  void *pointer = sodium_malloc(size);

#ifdef DEMOS_TESTING
  if (pointer != NULL) demos_testing_outstanding++;
  demos_testing_allocation = (uintptr_t)pointer;
#endif

  return pointer;
}

static void
demos_secure_free(void *pointer, const size_t size)
{
  if (pointer == NULL) return;

  demos_wipe(pointer, size);
  sodium_free(pointer);

#ifdef DEMOS_TESTING
  demos_testing_outstanding--;
#endif
}
