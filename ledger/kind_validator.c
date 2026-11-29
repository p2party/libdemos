/* VALIDATOR: a validator registers, rotates its consensus key, changes its
 * endpoint or retires (include/demos_ledger.h). Its extra data is its
 * action, then the action's fields. A register reveals its operator key,
 * which signs; the other actions are signed by a key the caller's
 * VALIDATOR record gives: a rotate of signer_role 0 by the current
 * consensus key with the rotate context, every other one by the operator
 * key with the move context. */

#include <string.h>

#include "move_internal.h"

#define HASH DEMOS_LEDGER_HASH_BYTES

/* The input and output counts of each action. No action needs an output. */
static const demos_ledger_action_rule actions[DEMOS_LEDGER_ACTIONS] = {
  { 1, DEMOS_LEDGER_MAX_INPUTS, 0, DEMOS_LEDGER_MAX_OUTPUTS }, /* register */
  { 0, 0, 0, 0 },                                              /* rotate */
  { 1, DEMOS_LEDGER_MAX_INPUTS, 0, DEMOS_LEDGER_MAX_OUTPUTS }, /* endpoint */
  { 0, 0, 0, 0 },                                              /* retire */
};

const demos_ledger_action_rule *
demos_ledger_action(const uint8_t action)
{
  if (action < 1 || action > DEMOS_LEDGER_ACTIONS) return NULL;
  return &actions[action - 1];
}

/* A suite byte and the key of its length after it; 0, EXTRA_LENGTH or the
 * suite's refusal. */
static int
take_key(demos_ledger_reader *r, uint8_t *suite, const uint8_t **key,
         size_t *key_len)
{
  const uint8_t *byte = demos_ledger_take(r, 1);
  int usable;

  if (byte == NULL) return DEMOS_LEDGER_E_EXTRA_LENGTH;
  if ((usable = demos_ledger_suite_in_moves(*byte)) != 0) return usable;
  *suite = *byte;
  *key_len = demos_ledger_suite(*byte)->public_key_bytes;
  if ((*key = demos_ledger_take(r, *key_len)) == NULL)
    return DEMOS_LEDGER_E_EXTRA_LENGTH;
  return 0;
}

/* endpoint_len and the endpoint. */
static int
take_endpoint(demos_ledger_reader *r, demos_ledger_decoded_validator *x)
{
  const uint8_t *len = demos_ledger_take(r, 1);

  if (len == NULL) return DEMOS_LEDGER_E_EXTRA_LENGTH;
  x->endpoint_len = *len;
  if ((x->endpoint = demos_ledger_take(r, x->endpoint_len)) == NULL)
    return DEMOS_LEDGER_E_EXTRA_LENGTH;
  return 0;
}

static int
take_u32(demos_ledger_reader *r, uint32_t *value)
{
  const uint8_t *bytes = demos_ledger_take(r, 4);

  if (bytes == NULL) return DEMOS_LEDGER_E_EXTRA_LENGTH;
  *value = (uint32_t)demos_ledger_load(bytes, 4);
  return 0;
}

/* Step 18: the action, its counts, then its fields in their order. */
int
demos_ledger_validator_decode(demos_ledger_decoded *d)
{
  demos_ledger_decoded_validator *x = &d->validator;
  demos_ledger_reader r = { d->extra, d->extra_len };
  const uint8_t *action = demos_ledger_take(&r, 1);
  int res = 0;

  if (action == NULL) return DEMOS_LEDGER_E_EXTRA_LENGTH;
  const demos_ledger_action_rule *rule = demos_ledger_action(*action);
  if (rule == NULL) return DEMOS_LEDGER_E_VALIDATOR_ACTION;
  x->action = *action;
  if (d->n_inputs < rule->min_inputs) return DEMOS_LEDGER_E_NO_INPUTS;
  if (d->n_inputs > rule->max_inputs) return DEMOS_LEDGER_E_KIND_INPUTS;
  if (d->n_outputs > rule->max_outputs) return DEMOS_LEDGER_E_KIND_OUTPUTS;

  if (x->action == DEMOS_LEDGER_ACTION_REGISTER)
  {
    const uint8_t *commission;

    if ((res = take_key(&r, &x->operator_suite, &x->operator_public_key,
                        &x->operator_public_key_len))
            != 0
        || (res = take_u32(&r, &x->for_epoch)) != 0
        || (res = take_key(&r, &x->consensus_suite, &x->consensus_public_key,
                           &x->consensus_public_key_len))
               != 0
        || (res = take_endpoint(&r, x)) != 0)
      return res;
    if ((commission = demos_ledger_take(&r, 2)) == NULL)
      return DEMOS_LEDGER_E_EXTRA_LENGTH;
    x->commission_bps = (uint16_t)demos_ledger_load(commission, 2);
  }
  else
  {
    if ((x->validator_id = demos_ledger_take(&r, HASH)) == NULL)
      return DEMOS_LEDGER_E_EXTRA_LENGTH;
    if (x->action == DEMOS_LEDGER_ACTION_ROTATE)
    {
      const uint8_t *role = demos_ledger_take(&r, 1);

      if (role == NULL) return DEMOS_LEDGER_E_EXTRA_LENGTH;
      if (*role != DEMOS_LEDGER_SIGNER_CONSENSUS_KEY
          && *role != DEMOS_LEDGER_SIGNER_OPERATOR_KEY)
        return DEMOS_LEDGER_E_SIGNER_ROLE;
      x->signer_role = *role;
      if ((res = take_u32(&r, &x->for_epoch)) != 0
          || (res = take_key(&r, &x->consensus_suite, &x->consensus_public_key,
                             &x->consensus_public_key_len))
                 != 0)
        return res;
    }
    else if (x->action == DEMOS_LEDGER_ACTION_ENDPOINT
             && (res = take_endpoint(&r, x)) != 0)
      return res;
  }
  if (r.left != 0) return DEMOS_LEDGER_E_EXTRA_LENGTH;

  d->has_authorizer = 1;
  d->authorizer_suite
      = x->action == DEMOS_LEDGER_ACTION_REGISTER ? x->operator_suite : 0;
  return 0;
}

/* Step 23: a register's operator key signs as a spender; a register's or
 * rotate's new consensus key must be of a consensus suite. */
int
demos_ledger_validator_suites(const demos_ledger_policy *p,
                              const demos_ledger_decoded *d)
{
  const demos_ledger_decoded_validator *x = &d->validator;

  if (x->action == DEMOS_LEDGER_ACTION_REGISTER
      && !demos_ledger_suite_allowed(p->spend_suites, x->operator_suite))
    return DEMOS_LEDGER_E_SPEND_SUITE_DISABLED;
  if ((x->action == DEMOS_LEDGER_ACTION_REGISTER
       || x->action == DEMOS_LEDGER_ACTION_ROTATE)
      && !demos_ledger_suite_allowed(p->consensus_suites, x->consensus_suite))
    return DEMOS_LEDGER_E_CONSENSUS_SUITE_DISABLED;
  return 0;
}

int
demos_ledger_endpoint_valid(const uint8_t *endpoint, const size_t len)
{
  static const char scheme[] = "https://";
  const size_t scheme_len = sizeof scheme - 1;

  if (len > DEMOS_LEDGER_MAX_ENDPOINT_BYTES || len < scheme_len
      || memcmp(endpoint, scheme, scheme_len) != 0)
    return 0;
  for (size_t i = 0; i < len; i++)
    if (endpoint[i] < 0x21 || endpoint[i] > 0x7e || endpoint[i] == '#')
      return 0;

  size_t end = scheme_len;
  while (end < len && endpoint[end] != '/' && endpoint[end] != '?')
  {
    if (endpoint[end] == '@') return 0;
    end++;
  }
  return end > scheme_len && endpoint[scheme_len] != ':';
}

/* Step 30: the endpoint, then a register's commission. */
int
demos_ledger_validator_rules(const demos_ledger_decoded *d)
{
  const demos_ledger_decoded_validator *x = &d->validator;

  if ((x->action == DEMOS_LEDGER_ACTION_REGISTER
       || x->action == DEMOS_LEDGER_ACTION_ENDPOINT)
      && !demos_ledger_endpoint_valid(x->endpoint, x->endpoint_len))
    return DEMOS_LEDGER_E_ENDPOINT;
  if (x->action == DEMOS_LEDGER_ACTION_REGISTER
      && x->commission_bps > DEMOS_LEDGER_MAX_COMMISSION_BPS)
    return DEMOS_LEDGER_E_COMMISSION;
  return 0;
}

int
demos_ledger_validator_takes_record(const demos_ledger_decoded *d)
{
  return d->validator.action != DEMOS_LEDGER_ACTION_REGISTER;
}

/* Step 32: the record of this validator, with every field of a VALIDATOR
 * record present and no amount. */
int
demos_ledger_validator_record(const demos_ledger_decoded *d,
                              const demos_ledger_auth *auth)
{
  if (auth->kind != DEMOS_LEDGER_AUTH_VALIDATOR
      || memcmp(auth->id, d->validator.validator_id, HASH) != 0
      || auth->amount != 0
      || !demos_ledger_key_of_suite(auth->suite, auth->public_key,
                                    auth->public_key_len)
      || !demos_ledger_key_of_suite(auth->consensus_suite,
                                    auth->consensus_public_key,
                                    auth->consensus_public_key_len))
    return DEMOS_LEDGER_E_AUTH_MISMATCH;
  return 0;
}

void
demos_ledger_validator_signer(const demos_ledger_decoded *d,
                              const demos_ledger_auth *auth, uint8_t *suite,
                              const uint8_t **public_key,
                              size_t *public_key_len, const char **context)
{
  if (d->validator.action == DEMOS_LEDGER_ACTION_ROTATE
      && d->validator.signer_role == DEMOS_LEDGER_SIGNER_CONSENSUS_KEY)
  {
    *suite = auth->consensus_suite;
    *public_key = auth->consensus_public_key;
    *public_key_len = auth->consensus_public_key_len;
    *context = DEMOS_LEDGER_CONTEXT_ROTATE;
  }
  else
  {
    *suite = auth->suite;
    *public_key = auth->public_key;
    *public_key_len = auth->public_key_len;
    *context = DEMOS_LEDGER_CONTEXT_MOVE;
  }
}

/* Step 35: the record's operator key hashes to its key hash, and that hash
 * and the operator suite give its validator ID under this chain. */
int
demos_ledger_validator_opening(const demos_ledger_decoded *d,
                               const demos_ledger_auth *auth)
{
  uint8_t key_hash[HASH], validator_id[HASH];

  demos_ledger_sha512(auth->public_key, auth->public_key_len, key_hash);
  if (memcmp(key_hash, auth->commitment, HASH) != 0)
    return DEMOS_LEDGER_E_OPENING;
  demos_ledger_validator_id(d->chain_id, auth->suite, auth->commitment,
                            validator_id);
  if (memcmp(validator_id, auth->id, HASH) != 0) return DEMOS_LEDGER_E_OPENING;
  return 0;
}

/* Step 36: current = the validator ID, previous = 64 zero bytes for a
 * register and the validator ID otherwise. */
int
demos_ledger_validator_signature(const demos_ledger_decoded *d,
                                 const demos_ledger_auth *auth,
                                 const uint8_t move_id[HASH])
{
  static const uint8_t zero[HASH];
  const demos_ledger_decoded_validator *x = &d->validator;
  uint8_t validator_id[HASH], statement[HASH];

  if (x->action == DEMOS_LEDGER_ACTION_REGISTER)
  {
    uint8_t key_hash[HASH];

    demos_ledger_sha512(x->operator_public_key, x->operator_public_key_len,
                        key_hash);
    demos_ledger_validator_id(d->chain_id, x->operator_suite, key_hash,
                              validator_id);
    demos_ledger_statement(d->chain_id, x->operator_suite, validator_id, zero,
                           move_id, d->expiry_ms, statement);
    return demos_ledger_verify(
        x->operator_suite, x->operator_public_key, x->operator_public_key_len,
        DEMOS_LEDGER_CONTEXT_MOVE, statement, d->authorizer_signature,
        d->authorizer_signature_len);
  }

  uint8_t suite = 0;
  const uint8_t *key = NULL;
  size_t key_len = 0;
  const char *context = NULL;
  demos_ledger_validator_signer(d, auth, &suite, &key, &key_len, &context);
  demos_ledger_statement(d->chain_id, suite, x->validator_id, x->validator_id,
                         move_id, d->expiry_ms, statement);
  return demos_ledger_verify(suite, key, key_len, context, statement,
                             d->authorizer_signature,
                             d->authorizer_signature_len);
}
