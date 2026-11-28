#ifndef demos_testing_H
#define demos_testing_H

#include <stddef.h>
#include <stdint.h>

/* Test-only hooks compiled into demos_static_test (DEMOS_TESTING). They are
 * not part of the library's API and are absent from the shipped libraries. */

/* The library allocation with this zero-based index, counted from this call,
 * fails. A negative index lets every allocation succeed. */
void demos_testing_fail_allocation(const long index);

/* Allocations attempted since the last demos_testing_fail_allocation call. */
unsigned long demos_testing_allocation_count(void);

/* Allocations made and not yet freed. */
long demos_testing_outstanding_allocations(void);

/* The address the last allocation returned, 0 if it failed. */
uintptr_t demos_testing_last_allocation(void);

/* One buffer the library wiped: its address and length. A wipe of zero
 * bytes touches nothing and is not recorded. */
struct demos_testing_wipe
{
  uintptr_t address;
  size_t size;
};

#define DEMOS_TESTING_MAX_WIPES 16

/* Copies the wipes since the last call, oldest first, into wipes (at most
 * DEMOS_TESTING_MAX_WIPES of them) and returns how many there were; clears
 * the record. */
size_t demos_testing_take_wipes(struct demos_testing_wipe *wipes);

/* The field operations since the last call: general multiplications,
 * multiplications by a public value prepared once (multiply_by) and
 * inversions. Clears the counts. */
struct demos_testing_field_operations
{
  unsigned long multiplications;
  unsigned long public_multiplications;
  unsigned long inversions;
};

void demos_testing_take_field_operations(
    struct demos_testing_field_operations *counts);

#endif
