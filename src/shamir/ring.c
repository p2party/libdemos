/* Arithmetic in GF(2^8) modulo the AES polynomial x^8 + x^4 + x^3 + x + 1
 * (0x11b). The Shamir functions meet secret bytes (coefficients and shares)
 * only in multiply_by, which multiplies a secret by the prepared multiples
 * of a public value, and in add. multiply, inverse and divide see public
 * values only: the share indices and the Lagrange weights. Still, no
 * function here branches on an operand, indexes memory with one or returns
 * early: each executes the same instructions and touches the same memory for
 * every input, so a caller may pass a secret to any of them. The operands
 * are bytes (0 to 255). */

#include <stdint.h>

#ifdef DEMOS_TESTING
#include "../../__tests__/testing.h"

/* Test builds count the operations, so that a test can show which work
 * grows with the length of the secret. */
static unsigned long demos_testing_multiplications = 0;
static unsigned long demos_testing_public_multiplications = 0;
static unsigned long demos_testing_inversions = 0;

void
demos_testing_take_field_operations(
    struct demos_testing_field_operations *counts)
{
  counts->multiplications = demos_testing_multiplications;
  counts->public_multiplications = demos_testing_public_multiplications;
  counts->inversions = demos_testing_inversions;
  demos_testing_multiplications = 0;
  demos_testing_public_multiplications = 0;
  demos_testing_inversions = 0;
}

#define DEMOS_RING_COUNT(counter) ((counter)++)
#else
#define DEMOS_RING_COUNT(counter) ((void)0)
#endif

/* Returns mask unchanged. The empty assembly statement hides the value from
 * the optimiser, so that it cannot prove the mask is all zeros or all ones
 * and turn the AND that uses it back into a branch or a conditional move.
 * Without GNU inline assembly the mask is used as computed. */
static unsigned int
ring_mask(unsigned int mask)
{
#if defined(__GNUC__) || defined(__clang__)
  __asm__("" : "+r"(mask));
#endif

  return mask;
}

// XOR
static unsigned int
add(const unsigned int a, const unsigned int b)
{
  return a ^ b;
}

static unsigned int
subtract(const unsigned int a, const unsigned int b)
{
  return add(a, b);
}

/* Carry-less multiplication reduced as it goes, in eight rounds: round k
 * adds a * x^k to the product when bit k of b is set, then multiplies a * x^k
 * by x and reduces it by 0x11b when its top bit was set. Both choices are
 * masks of all ones or all zeros. */
static unsigned int
multiply(const unsigned int a, const unsigned int b)
{
  unsigned int product = 0;
  unsigned int term = a & 0xffu;

  DEMOS_RING_COUNT(demos_testing_multiplications);

  for (unsigned int k = 0; k < 8; k++)
  {
    const unsigned int take = ring_mask(0u - ((b >> k) & 1u));
    const unsigned int reduce = ring_mask(0u - (term >> 7));

    product ^= term & take;
    term = ((term << 1) ^ (reduce & 0x1bu)) & 0xffu;
  }

  return product;
}

/* The multiples b, b * x, ..., b * x^7 of a public b: the doublings that
 * multiply recomputes for every product. multiply_by uses them to multiply
 * many secret bytes by the same public b. */
static void
ring_multiples(const unsigned int b, uint8_t multiples[8])
{
  unsigned int term = b & 0xffu;

  for (unsigned int k = 0; k < 8; k++)
  {
    const unsigned int reduce = ring_mask(0u - (term >> 7));

    multiples[k] = (uint8_t)term;
    term = ((term << 1) ^ (reduce & 0x1bu)) & 0xffu;
  }
}

/* a * b for a secret a and the multiples of a public b (ring_multiples):
 * bit k of a adds b * x^k, chosen by a mask. Every multiple is read, in
 * order, whatever a is. */
static unsigned int
multiply_by(const unsigned int a, const uint8_t multiples[8])
{
  unsigned int product = 0;

  DEMOS_RING_COUNT(demos_testing_public_multiplications);
  for (unsigned int k = 0; k < 8; k++)
  {
    const unsigned int take = ring_mask(0u - ((a >> k) & 1u));

    product ^= multiples[k] & take;
  }

  return product;
}

/* b^254 by a fixed chain of seven squarings and four multiplications. Since
 * b^255 = 1 for every non-zero b, this is the inverse of b; for b = 0 it is
 * 0, which has no inverse. */
static unsigned int
inverse(const unsigned int b)
{
  DEMOS_RING_COUNT(demos_testing_inversions);

  const unsigned int b2 = multiply(b, b);
  const unsigned int b3 = multiply(b2, b);
  const unsigned int b6 = multiply(b3, b3);
  const unsigned int b12 = multiply(b6, b6);
  const unsigned int b15 = multiply(b12, b3);
  const unsigned int b30 = multiply(b15, b15);
  const unsigned int b60 = multiply(b30, b30);
  const unsigned int b120 = multiply(b60, b60);
  const unsigned int b240 = multiply(b120, b120);
  const unsigned int b252 = multiply(b240, b12);

  return multiply(b252, b2);
}

/* a / b = a * b^254. Dividing by 0 returns 0, as the table arithmetic did.
 * The only caller, lagrange_weights (polynomial.c), divides the product of
 * the terms 0 - x_j by the product of the differences x_i - x_j, over every
 * j other than i, for the x coordinates of the shares. Those are public, and
 * restore_secret has checked that they are non-zero and distinct, so every
 * difference is non-zero and so is their product (GF(2^8) has no zero
 * divisors): no caller divides by 0 or by a secret. */
static unsigned int
divide(const unsigned int a, const unsigned int b)
{
  return multiply(a, inverse(b));
}
