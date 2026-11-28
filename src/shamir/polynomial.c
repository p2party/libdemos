#include "shamir.h"

#include "ring.c"

/* The Lagrange weights at x = 0 of the SHARES_LEN distinct, non-zero x
 * coordinates, w_i = prod_{j != i} (0 - x_j) / (x_i - x_j), each written as
 * its multiples (ring_multiples). The numerator and denominator are
 * multiplied out first, so each weight costs one inversion. The x
 * coordinates are public share indices and so are the weights, which
 * depend on nothing else: restore_secret computes them once for every byte
 * of the secret. */
static void
lagrange_weights(const size_t SHARES_LEN, const uint8_t *x,
                 uint8_t multiples[][8])
{
  for (size_t i = 0; i < SHARES_LEN; i++)
  {
    unsigned int numerator = 1, denominator = 1;

    for (size_t j = 0; j < SHARES_LEN; j++)
    {
      if (i == j) continue;

      numerator = multiply(numerator, subtract(0, x[j]));
      denominator = multiply(denominator, subtract(x[i], x[j]));
    }

    ring_multiples(divide(numerator, denominator), multiples[i]);
  }
}

/* One byte of the secret, sum_i w_i * y_i, from the byte y_i of each share
 * (STRIDE bytes apart from one share to the next) and the multiples of each
 * public weight: one multiply_by per share. */
static unsigned int
interpolate(const size_t SHARES_LEN, const uint8_t *y, const size_t STRIDE,
            const uint8_t multiples[][8])
{
  unsigned int result = 0;

  for (size_t i = 0; i < SHARES_LEN; i++)
    result = add(result, multiply_by(y[i * STRIDE], multiples[i]));

  return result;
}

/* Compute y = c[0] + c[1] x + ... + c[T-1] x^(T-1) by Horner's rule, starting
 * from the top coefficient: THRESHOLD - 1 multiplications for THRESHOLD >= 2,
 * which every caller has checked. Zero high coefficients are evaluated like
 * any other, so the work does not depend on the secret polynomial's degree.
 * x is a public share index, given by its multiples (ring_multiples), which
 * the caller prepares once per split. */
static unsigned int
evaluate(const size_t THRESHOLD, const uint8_t coefficients[THRESHOLD],
         const uint8_t multiples[8])
{
  unsigned int y = coefficients[THRESHOLD - 1];

  for (ptrdiff_t i = (ptrdiff_t)THRESHOLD - 2; i >= 0; i--)
  {
    y = add(multiply_by(y, multiples), coefficients[i]);
  }

  return y;
}
