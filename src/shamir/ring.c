/* Arithmetic in GF(2^8) modulo the AES polynomial x^8 + x^4 + x^3 + x + 1
 * (0x11b). The operands of multiply are secret bytes (coefficients and
 * shares), so no function here branches on an operand, indexes memory with
 * one or returns early: each executes the same instructions and touches the
 * same memory for every input. The operands are bytes (0 to 255). */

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

  for (unsigned int k = 0; k < 8; k++)
  {
    const unsigned int take = ring_mask(0u - ((b >> k) & 1u));
    const unsigned int reduce = ring_mask(0u - (term >> 7));

    product ^= term & take;
    term = ((term << 1) ^ (reduce & 0x1bu)) & 0xffu;
  }

  return product;
}

/* b^254 by a fixed chain of seven squarings and four multiplications. Since
 * b^255 = 1 for every non-zero b, this is the inverse of b; for b = 0 it is
 * 0, which has no inverse. */
static unsigned int
inverse(const unsigned int b)
{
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
 * The only caller, interpolate, divides by aX - bX for two x coordinates of
 * the shares, which are public and, as restore_secret checks, distinct, so
 * the divisor is never 0. */
static unsigned int
divide(const unsigned int a, const unsigned int b)
{
  return multiply(a, inverse(b));
}
