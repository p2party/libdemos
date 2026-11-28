#ifndef demos_testing_H
#define demos_testing_H

/* Test-only hooks compiled into demos_static_test (DEMOS_TESTING). They are
 * not part of the library's API and are absent from the shipped libraries. */

/* The library allocation with this zero-based index, counted from this call,
 * fails. A negative index lets every allocation succeed. */
void demos_testing_fail_allocation(const long index);

/* Allocations attempted since the last demos_testing_fail_allocation call. */
unsigned long demos_testing_allocation_count(void);

/* Allocations made and not yet freed. */
long demos_testing_outstanding_allocations(void);

/* Bytes of secret material wiped since the last call; resets the count. */
unsigned long demos_testing_take_wiped_bytes(void);

#endif
