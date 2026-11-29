/* RECLAIM: a position's owner names a destination for the position's value
 * (include/demos_ledger.h). Its extra data is
 *
 *   position ID 64 || owner suite 1 || SHA-512(owner nonce) 64 || owner
 *   public key || destination suite 1 || destination commitment 64
 *
 * and its one authorizer is the owner, whose key and nonce hash open the
 * position's return commitment, taken from the caller's POSITION record. */

#include <string.h>

#include "move_internal.h"

#define HASH DEMOS_LEDGER_HASH_BYTES

/* Step 18. */
int
demos_ledger_reclaim_decode(demos_ledger_decoded *d)
{
  demos_ledger_decoded_reclaim *x = &d->reclaim;
  demos_ledger_reader r = { d->extra, d->extra_len };
  const uint8_t *suite;
  int usable;

  if ((x->position_id = demos_ledger_take(&r, HASH)) == NULL
      || (suite = demos_ledger_take(&r, 1)) == NULL)
    return DEMOS_LEDGER_E_EXTRA_LENGTH;
  if ((usable = demos_ledger_suite_in_moves(*suite)) != 0) return usable;
  x->owner_suite = *suite;
  x->owner_public_key_len = demos_ledger_suite(*suite)->public_key_bytes;
  if ((x->owner_nonce_hash = demos_ledger_take(&r, HASH)) == NULL
      || (x->owner_public_key = demos_ledger_take(&r, x->owner_public_key_len))
             == NULL
      || (suite = demos_ledger_take(&r, 1)) == NULL)
    return DEMOS_LEDGER_E_EXTRA_LENGTH;
  if ((usable = demos_ledger_suite_in_moves(*suite)) != 0) return usable;
  x->dest_suite = *suite;
  if ((x->dest_commitment = demos_ledger_take(&r, HASH)) == NULL || r.left != 0)
    return DEMOS_LEDGER_E_EXTRA_LENGTH;

  d->has_authorizer = 1;
  d->authorizer_suite = x->owner_suite;
  return 0;
}

/* Step 23: the owner signs as a spender, the destination receives. */
int
demos_ledger_reclaim_suites(const demos_ledger_policy *p,
                            const demos_ledger_decoded *d)
{
  if (!demos_ledger_suite_allowed(p->spend_suites, d->reclaim.owner_suite))
    return DEMOS_LEDGER_E_SPEND_SUITE_DISABLED;
  if (!demos_ledger_suite_allowed(p->receive_suites, d->reclaim.dest_suite))
    return DEMOS_LEDGER_E_RECEIVE_SUITE_DISABLED;
  return 0;
}

/* Step 32: a POSITION record for this position and owner suite. */
int
demos_ledger_reclaim_record(const demos_ledger_decoded *d,
                            const demos_ledger_auth *auth)
{
  if (auth->kind != DEMOS_LEDGER_AUTH_POSITION
      || memcmp(auth->id, d->reclaim.position_id, HASH) != 0
      || auth->suite != d->reclaim.owner_suite || !demos_ledger_no_keys(auth))
    return DEMOS_LEDGER_E_AUTH_MISMATCH;
  if (auth->amount < 1 || auth->amount > DEMOS_LEDGER_MAX_AMOUNT)
    return DEMOS_LEDGER_E_AUTH_AMOUNT;
  return 0;
}

/* Step 35: the owner's key and nonce hash open the return commitment. */
int
demos_ledger_reclaim_opening(const demos_ledger_decoded *d,
                             const demos_ledger_auth *auth)
{
  const demos_ledger_decoded_reclaim *x = &d->reclaim;
  uint8_t pk_hash[HASH], commitment[HASH];

  demos_ledger_sha512(x->owner_public_key, x->owner_public_key_len, pk_hash);
  if (demos_ledger_owner_v2(d->chain_id, x->owner_suite, x->owner_nonce_hash,
                            pk_hash, commitment)
          != 0
      || memcmp(commitment, auth->commitment, HASH) != 0)
    return DEMOS_LEDGER_E_OPENING;
  return 0;
}

/* Step 36: current = the return commitment, previous = the position ID. */
int
demos_ledger_reclaim_signature(const demos_ledger_decoded *d,
                               const demos_ledger_auth *auth,
                               const uint8_t move_id[HASH])
{
  const demos_ledger_decoded_reclaim *x = &d->reclaim;
  uint8_t statement[HASH];

  demos_ledger_statement(d->chain_id, x->owner_suite, auth->commitment,
                         x->position_id, move_id, d->expiry_ms, statement);
  return demos_ledger_verify(x->owner_suite, x->owner_public_key,
                             x->owner_public_key_len, DEMOS_LEDGER_CONTEXT_MOVE,
                             statement, d->authorizer_signature,
                             d->authorizer_signature_len);
}
