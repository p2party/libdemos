#ifndef split_H
#define split_H

#include <limits.h>
#include <stddef.h>
#include <stdint.h>

#define FIELD 256

/* Every caller sizes the shares of one split, SHARES_LEN * (SECRET_LEN + 1)
 * bytes, as an unsigned int; larger requests are rejected before any byte is
 * read or written. */
static int
shamir_sizes_fit(const unsigned int SHARES_LEN, const unsigned int SECRET_LEN)
{
  return (uint64_t)SHARES_LEN * ((uint64_t)SECRET_LEN + 1) <= UINT_MAX;
}

#endif
