/* libdemos is compiled as this one translation unit. The public header
 * comes first, so every API definition below inherits DEMOS_PUBLIC and
 * everything else keeps the hidden default visibility. */
#include "../include/demos.h"

#include "./utils/memory.c"
#include "./chacha20poly1305/chacha20poly1305.c"
#include "./merkle/merkle.c"
#include "./shamir/shamir.c"
#include "./utils/utils.c"
#include "commit.c"
#include "commit_details.c"
#include "identities.c"
#include "proof_message.c"
#include "proof.c"
#include "verify.c"
