/* EVIDENCE: two block headers signed by one author, which prove an
 * equivocation or an execution conflict (include/demos_ledger.h and
 * Appendices A.2 and A.6 of the ledger design). Its extra data is
 *
 *   evidence kind 1 || len_a 4 || header a || len_b 4 || header b
 *
 * each header its body and then its signature. The move has no authorizer;
 * the caller's AUTHOR record gives the consensus key of the headers' author
 * in their epoch. Whether that epoch is still within the evidence window
 * and whether the author was a member are the state layer's rules. */

#include <string.h>

#include "move_internal.h"

#define HASH DEMOS_LEDGER_HASH_BYTES

/* One field of a header within its length, or EVIDENCE_HEADER. */
#define TAKE(r, n, out)                                                        \
  do                                                                           \
  {                                                                            \
    if (((out) = demos_ledger_take((r), (n))) == NULL)                         \
      return DEMOS_LEDGER_E_EVIDENCE_HEADER;                                   \
  } while (0)

/* A header of len bytes, field by field (step 18). */
static int
decode_header(const uint8_t *bytes, const size_t len,
              demos_ledger_decoded_header *h)
{
  demos_ledger_reader r = { bytes, len };
  const uint8_t *field;
  int usable;

  TAKE(&r, 1, field);
  if (*field != DEMOS_LEDGER_BLOCK_VERSION)
    return DEMOS_LEDGER_E_EVIDENCE_HEADER;
  TAKE(&r, DEMOS_LEDGER_CHAIN_ID_BYTES, h->chain_id);
  TAKE(&r, 4, field);
  h->epoch = (uint32_t)demos_ledger_load(field, 4);
  TAKE(&r, 4, field);
  h->round = (uint32_t)demos_ledger_load(field, 4);
  TAKE(&r, 2, field);
  h->author = (uint16_t)demos_ledger_load(field, 2);
  TAKE(&r, 1, field);
  if ((usable = demos_ledger_suite_in_moves(*field)) != 0) return usable;
  h->suite = *field;
  TAKE(&r, 8, field);
  h->time_ms = demos_ledger_load(field, 8);
  TAKE(&r, 2, field);
  h->n_parents = (size_t)demos_ledger_load(field, 2);
  TAKE(&r, h->n_parents * DEMOS_LEDGER_BLOCK_PARENT_BYTES, h->parents);
  /* Sorted by (round, author), with no two alike. */
  for (size_t i = 1; i < h->n_parents; i++)
  {
    const uint8_t *before
        = &h->parents[(i - 1) * DEMOS_LEDGER_BLOCK_PARENT_BYTES];
    const uint8_t *parent = &h->parents[i * DEMOS_LEDGER_BLOCK_PARENT_BYTES];
    const uint64_t key_before
        = demos_ledger_load(&before[2], 4) << 16 | demos_ledger_load(before, 2);
    const uint64_t key
        = demos_ledger_load(&parent[2], 4) << 16 | demos_ledger_load(parent, 2);
    if (key <= key_before) return DEMOS_LEDGER_E_EVIDENCE_HEADER;
  }
  TAKE(&r, 4, field);
  h->payload_length = (uint32_t)demos_ledger_load(field, 4);
  if (h->payload_length > DEMOS_LEDGER_MAX_PAYLOAD_BYTES)
    return DEMOS_LEDGER_E_EVIDENCE_HEADER;
  TAKE(&r, HASH, h->payload_digest);
  TAKE(&r, 2, field);
  h->move_count = (uint16_t)demos_ledger_load(field, 2);
  if (h->move_count > DEMOS_LEDGER_MAX_BLOCK_MOVES)
    return DEMOS_LEDGER_E_EVIDENCE_HEADER;
  TAKE(&r, DEMOS_LEDGER_EXEC_BYTES, h->exec);
  h->commit_index = demos_ledger_load(h->exec, 8);
  TAKE(&r, HASH, h->fresh_root);
  TAKE(&r, 2, field);
  h->fresh_count = (uint16_t)demos_ledger_load(field, 2);

  h->body = bytes;
  h->body_len = len - r.left;
  /* The rest is the signature: exactly the suite's length. */
  h->signature = r.next;
  h->signature_len = r.left;
  if (h->signature_len != demos_ledger_suite(h->suite)->signature_bytes)
    return DEMOS_LEDGER_E_EVIDENCE_HEADER;
  return 0;
}

#undef TAKE

/* Step 18: the evidence kind, then each header in its length. */
int
demos_ledger_evidence_decode(demos_ledger_decoded *d)
{
  demos_ledger_decoded_evidence *x = &d->evidence;
  demos_ledger_reader r = { d->extra, d->extra_len };
  const uint8_t *kind = demos_ledger_take(&r, 1);

  if (kind == NULL) return DEMOS_LEDGER_E_EXTRA_LENGTH;
  if (*kind != DEMOS_LEDGER_EVIDENCE_EQUIVOCATION
      && *kind != DEMOS_LEDGER_EVIDENCE_EXECUTION_CONFLICT)
    return DEMOS_LEDGER_E_EVIDENCE_KIND;
  x->kind = *kind;

  for (size_t i = 0; i < 2; i++)
  {
    const uint8_t *len_bytes = demos_ledger_take(&r, 4);
    if (len_bytes == NULL) return DEMOS_LEDGER_E_EXTRA_LENGTH;
    const size_t len = (size_t)demos_ledger_load(len_bytes, 4);
    const uint8_t *header = demos_ledger_take(&r, len);
    if (header == NULL) return DEMOS_LEDGER_E_EXTRA_LENGTH;
    const int res = decode_header(header, len, &x->headers[i]);
    if (res != 0) return res;
  }
  if (r.left != 0) return DEMOS_LEDGER_E_EXTRA_LENGTH;

  d->has_authorizer = 0;
  return 0;
}

/* Step 23: both headers are of consensus suites. */
int
demos_ledger_evidence_suites(const demos_ledger_policy *p,
                             const demos_ledger_decoded *d)
{
  for (size_t i = 0; i < 2; i++)
    if (!demos_ledger_suite_allowed(p->consensus_suites,
                                    d->evidence.headers[i].suite))
      return DEMOS_LEDGER_E_CONSENSUS_SUITE_DISABLED;
  return 0;
}

/* Step 30: the offence. Two header bodies have the same digest exactly when
 * they are the same bytes, so the bodies are compared. */
int
demos_ledger_evidence_rules(const demos_ledger_decoded *d)
{
  const demos_ledger_decoded_header *a = &d->evidence.headers[0];
  const demos_ledger_decoded_header *b = &d->evidence.headers[1];

  if (memcmp(a->chain_id, d->chain_id, DEMOS_LEDGER_CHAIN_ID_BYTES) != 0
      || memcmp(b->chain_id, d->chain_id, DEMOS_LEDGER_CHAIN_ID_BYTES) != 0)
    return DEMOS_LEDGER_E_EVIDENCE_CHAIN;
  if (a->epoch != b->epoch || a->author != b->author)
    return DEMOS_LEDGER_E_EVIDENCE_AUTHOR;

  if (d->evidence.kind == DEMOS_LEDGER_EVIDENCE_EQUIVOCATION)
  {
    if (a->round != b->round) return DEMOS_LEDGER_E_EVIDENCE_ROUND;
    if (a->body_len == b->body_len
        && memcmp(a->body, b->body, a->body_len) == 0)
      return DEMOS_LEDGER_E_EVIDENCE_SAME_HEADER;
    return 0;
  }

  if (a->commit_index != b->commit_index)
    return DEMOS_LEDGER_E_EVIDENCE_COMMIT_INDEX;
  if (memcmp(&a->exec[8], &b->exec[8], DEMOS_LEDGER_EXEC_BYTES - 8) == 0)
    return DEMOS_LEDGER_E_EVIDENCE_SAME_EXEC;
  return 0;
}

/* Step 32: an AUTHOR record holds the headers' suite and a key of it, and
 * nothing else. */
int
demos_ledger_evidence_record(const demos_ledger_decoded *d,
                             const demos_ledger_auth *auth)
{
  const uint8_t suite = d->evidence.headers[0].suite;

  if (auth->kind != DEMOS_LEDGER_AUTH_AUTHOR
      || !demos_ledger_all_zero(auth->id, HASH) || auth->amount != 0
      || auth->suite != 0 || !demos_ledger_all_zero(auth->commitment, HASH)
      || auth->public_key != NULL || auth->public_key_len != 0
      || auth->consensus_suite != suite || d->evidence.headers[1].suite != suite
      || !demos_ledger_key_of_suite(auth->consensus_suite,
                                    auth->consensus_public_key,
                                    auth->consensus_public_key_len))
    return DEMOS_LEDGER_E_AUTH_MISMATCH;
  return 0;
}

/* Step 36: each header's signature over TH("p2party/consensus/v2/block",
 * body), with that context string, header a first. */
int
demos_ledger_evidence_signature(const demos_ledger_decoded *d,
                                const demos_ledger_auth *auth)
{
  for (size_t i = 0; i < 2; i++)
  {
    const demos_ledger_decoded_header *h = &d->evidence.headers[i];
    const demos_ledger_part body = { h->body, h->body_len };
    uint8_t message[HASH];

    demos_ledger_tagged_hash(DEMOS_LEDGER_TAG_BLOCK, &body, 1, message);
    const int res = demos_ledger_verify(
        auth->consensus_suite, auth->consensus_public_key,
        auth->consensus_public_key_len, DEMOS_LEDGER_CONTEXT_BLOCK, message,
        h->signature, h->signature_len);
    if (res != 0) return res;
  }
  return 0;
}
