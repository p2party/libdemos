#include "shamir.h"

#include "ring.c"

static unsigned int
interpolate(const size_t SHARES_LEN, const uint8_t points[SHARES_LEN][2])
{
  size_t i, j;

  const unsigned int x = 0;

  unsigned int result = 0;

  for (i = 0; i < SHARES_LEN; i++)
  {
    unsigned int weight = 1;

    const unsigned int aX = points[i][0];
    const unsigned int aY = points[i][1];

    for (j = 0; j < SHARES_LEN; j++)
    {
      if (i == j) continue;

      const unsigned int bX = points[j][0];

      weight = multiply(weight, divide(subtract(x, bX), subtract(aX, bX)));
    }

    result = add(result, multiply(aY, weight));
  }

  return result;
};

/* Compute y = c[0] + c[1] x + ... + c[T-1] x^(T-1) by Horner's rule over
 * every coefficient. Zero high coefficients are evaluated like any other, so
 * the work does not depend on the secret polynomial's degree. */
static unsigned int
evaluate(const size_t THRESHOLD, const uint8_t coefficients[THRESHOLD],
         const unsigned int x)
{
  unsigned int y = 0;

  for (ptrdiff_t i = (ptrdiff_t)THRESHOLD - 1; i >= 0; i--)
  {
    y = add(multiply(y, x), coefficients[i]);
  }

  return y;
}
