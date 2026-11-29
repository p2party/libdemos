#include <stdio.h>
#include <stdlib.h>

#include "files.h"

char *
test_read_file(const char *path, size_t *len)
{
  FILE *f = fopen(path, "rb");
  char *bytes = NULL;
  size_t capacity = 0;

  *len = 0;
  if (f == NULL) return NULL;
  for (;;)
  {
    if (*len == capacity)
    {
      capacity = capacity ? 2 * capacity : 1 << 20;
      char *grown = realloc(bytes, capacity);
      if (grown == NULL)
      {
        free(bytes);
        fclose(f);
        *len = 0;
        return NULL;
      }
      bytes = grown;
    }
    const size_t n = fread(&bytes[*len], 1, capacity - *len, f);
    *len += n;
    if (n == 0) break;
  }
  const int failed = ferror(f);
  fclose(f);
  if (failed)
  {
    free(bytes);
    *len = 0;
    return NULL;
  }
  return bytes;
}
