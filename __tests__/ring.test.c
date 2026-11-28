#include <stdint.h>
#include <stdio.h>

#include "../src/shamir/ring.c"
#include "check.h"
#include "gf256_model.h"

/* The library's field arithmetic, included here so that its static
 * functions can be called, against the table arithmetic it replaced
 * (gf256_model.h): every product, every quotient and every inverse. */
int
main(void)
{
  unsigned int wrong_sums = 0, wrong_products = 0, wrong_public = 0,
               wrong_quotients = 0, wrong_by_zero = 0;
  for (unsigned int a = 0; a < 256; a++)
  {
    for (unsigned int b = 0; b < 256; b++)
    {
      uint8_t multiples[8];
      ring_multiples(b, multiples);

      if (add(a, b) != (a ^ b) || subtract(a, b) != (a ^ b)) wrong_sums++;
      if (multiply(a, b) != model_multiply(a, b)) wrong_products++;
      if (multiply_by(a, multiples) != model_multiply(a, b)) wrong_public++;
      if (b != 0 && divide(a, b) != model_divide(a, b)) wrong_quotients++;
      if (b == 0 && (divide(a, b) != 0 || model_divide(a, b) != 0))
        wrong_by_zero++;
    }
  }

  unsigned int wrong_inverses = 0;
  for (unsigned int b = 1; b < 256; b++)
    if (multiply(b, inverse(b)) != 1 || inverse(b) != model_divide(1, b))
      wrong_inverses++;

  CHECK(wrong_sums == 0, "all 65,536 sums and differences are XOR (%u differ)",
        wrong_sums);
  CHECK(wrong_products == 0,
        "all 65,536 products a * b equal the table model (%u differ)",
        wrong_products);
  CHECK(wrong_public == 0,
        "all 65,536 products a * b through the multiples of b equal the "
        "table model (%u differ)",
        wrong_public);
  CHECK(wrong_quotients == 0,
        "all 256 x 255 quotients a / b with b != 0 equal the table model (%u "
        "differ)",
        wrong_quotients);
  CHECK(wrong_by_zero == 0,
        "dividing any of the 256 values by 0 gives 0, as in the table model "
        "(%u differ)",
        wrong_by_zero);
  CHECK(wrong_inverses == 0 && inverse(0) == 0,
        "b^254 is the inverse of each of the 255 non-zero b (%u wrong) and 0 "
        "for b = 0 (%u)",
        wrong_inverses, inverse(0));

  return check_summary("field arithmetic");
}
