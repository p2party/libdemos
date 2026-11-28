#ifndef DEMOS_LEDGER_CODES_H
#define DEMOS_LEDGER_CODES_H

/* The names of demos_ledger_check_move's results, as the vectors file
 * writes them. */

#include <string.h>

#include "../../include/demos_ledger.h"

#define CODE(name) { name, #name }

static const struct
{
  int code;
  const char *name;
} demos_ledger_codes[] = {
  CODE(DEMOS_LEDGER_OK),
  CODE(DEMOS_LEDGER_E_ARGUMENT),
  CODE(DEMOS_LEDGER_E_POLICY),
  CODE(DEMOS_LEDGER_E_SIZE),
  CODE(DEMOS_LEDGER_E_TRUNCATED),
  CODE(DEMOS_LEDGER_E_TRAILING),
  CODE(DEMOS_LEDGER_E_MAGIC),
  CODE(DEMOS_LEDGER_E_VERSION),
  CODE(DEMOS_LEDGER_E_KIND_UNKNOWN),
  CODE(DEMOS_LEDGER_E_KIND_DISABLED),
  CODE(DEMOS_LEDGER_E_KIND_UNSUPPORTED),
  CODE(DEMOS_LEDGER_E_CHAIN),
  CODE(DEMOS_LEDGER_E_TOO_MANY_INPUTS),
  CODE(DEMOS_LEDGER_E_TOO_MANY_OUTPUTS),
  CODE(DEMOS_LEDGER_E_EXTRA_TOO_LONG),
  CODE(DEMOS_LEDGER_E_NO_INPUTS),
  CODE(DEMOS_LEDGER_E_NO_OUTPUTS),
  CODE(DEMOS_LEDGER_E_EXTRA),
  CODE(DEMOS_LEDGER_E_SUITE_UNKNOWN),
  CODE(DEMOS_LEDGER_E_SUITE_NOT_LEDGER),
  CODE(DEMOS_LEDGER_E_SPEND_SUITE_DISABLED),
  CODE(DEMOS_LEDGER_E_RECEIVE_SUITE_DISABLED),
  CODE(DEMOS_LEDGER_E_OUTPUT_TYPE),
  CODE(DEMOS_LEDGER_E_AMOUNT),
  CODE(DEMOS_LEDGER_E_AMOUNT_RULE),
  CODE(DEMOS_LEDGER_E_DUPLICATE_INPUT),
  CODE(DEMOS_LEDGER_E_DUPLICATE_OUTPUT),
  CODE(DEMOS_LEDGER_E_EXPIRY_ZERO),
  CODE(DEMOS_LEDGER_E_EXPIRED),
  CODE(DEMOS_LEDGER_E_EXPIRY_TOO_FAR),
  CODE(DEMOS_LEDGER_E_AUTH_COUNT),
  CODE(DEMOS_LEDGER_E_AUTH_MISMATCH),
  CODE(DEMOS_LEDGER_E_AUTH_AMOUNT),
  CODE(DEMOS_LEDGER_E_CONSERVATION),
  CODE(DEMOS_LEDGER_E_OPENING),
  CODE(DEMOS_LEDGER_E_SIGNATURE),
  CODE(DEMOS_LEDGER_E_PROVIDER),
};

#undef CODE

#define DEMOS_LEDGER_CODE_COUNT                                                \
  (sizeof demos_ledger_codes / sizeof demos_ledger_codes[0])

static inline const char *
code_name(const int code)
{
  for (size_t i = 0; i < DEMOS_LEDGER_CODE_COUNT; i++)
    if (demos_ledger_codes[i].code == code) return demos_ledger_codes[i].name;
  return "unknown";
}

/* 1 and the code of a name, or 0. */
static inline int
code_of(const char *name, int *code)
{
  for (size_t i = 0; i < DEMOS_LEDGER_CODE_COUNT; i++)
    if (strcmp(demos_ledger_codes[i].name, name) == 0)
    {
      *code = demos_ledger_codes[i].code;
      return 1;
    }
  return 0;
}

#endif
