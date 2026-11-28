#ifndef split_H
#define split_H

#include <stddef.h>
#include <stdint.h>

#define FIELD 256

unsigned int interpolate(const size_t SHARES_LEN,
                         const uint8_t points[2][SHARES_LEN]);
// const uint8_t points[SHARES_LEN * 2]);

unsigned int evaluate(const size_t THRESHOLD,
                      const uint8_t coefficients[THRESHOLD],
                      const unsigned int x);

#endif
