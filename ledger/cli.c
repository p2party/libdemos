/* demos-ledger: prints the rules digest of the verifier it links, so that two
 * builds can be compared by one value.
 *
 *   demos-ledger --rules     the rules digest, 128 hexadecimal digits
 *   demos-ledger --version   the format and rules versions */

#include <stdio.h>
#include <string.h>

#include "../include/demos_ledger.h"

int
main(int argc, char **argv)
{
  if (argc == 2 && strcmp(argv[1], "--rules") == 0)
  {
    uint8_t digest[DEMOS_LEDGER_HASH_BYTES];

    if (demos_ledger_rules_digest(digest) != 0) return 2;
    for (size_t i = 0; i < sizeof digest; i++)
      printf("%02x", digest[i]);
    printf("\n");
    return fflush(stdout) == 0 ? 0 : 2;
  }
  if (argc == 2 && strcmp(argv[1], "--version") == 0)
  {
    printf("demos-ledger: move format %d, %s\n", DEMOS_LEDGER_FORMAT_VERSION,
           DEMOS_LEDGER_RULES_VERSION);
    return fflush(stdout) == 0 ? 0 : 2;
  }

  fprintf(stderr, "usage: %s --rules | --version\n", argv[0]);
  return 2;
}
