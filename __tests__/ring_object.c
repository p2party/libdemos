/* src/shamir/ring.c compiled on its own with the library's options, for the
 * ring_has_no_tables test (scripts/check-no-data-tables.py): the object must
 * hold no data, so no field operation can read a table at an index that
 * depends on a secret. Every operation is reachable from a function with
 * external linkage; otherwise the compiler would drop it together with any
 * data it uses, and the check would pass for the wrong reason. */
#include "../src/shamir/ring.c"

unsigned int demos_ring_add(const unsigned int a, const unsigned int b);
unsigned int demos_ring_subtract(const unsigned int a, const unsigned int b);
unsigned int demos_ring_multiply(const unsigned int a, const unsigned int b);
unsigned int demos_ring_divide(const unsigned int a, const unsigned int b);
unsigned int demos_ring_multiply_by(const unsigned int a, const unsigned int b);

unsigned int
demos_ring_add(const unsigned int a, const unsigned int b)
{
  return add(a, b);
}

unsigned int
demos_ring_subtract(const unsigned int a, const unsigned int b)
{
  return subtract(a, b);
}

unsigned int
demos_ring_multiply(const unsigned int a, const unsigned int b)
{
  return multiply(a, b);
}

unsigned int
demos_ring_divide(const unsigned int a, const unsigned int b)
{
  return divide(a, b);
}

unsigned int
demos_ring_multiply_by(const unsigned int a, const unsigned int b)
{
  uint8_t multiples[8];

  ring_multiples(b, multiples);

  return multiply_by(a, multiples);
}
