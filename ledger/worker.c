/* Binary stdin/stdout protocol of the native ledger worker. No network I/O. */
#define _POSIX_C_SOURCE 200809L
#include "check_input.h"
#include "worker_keys.h"
#include <openssl/crypto.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

enum
{
  CHECK_MOVE = 1,
  VERIFY_SIG,
  SIGN,
  KEYGEN,
  RULES
};
enum
{
  REJECTED = 0,
  ACCEPTED = 1,
  LOCAL_FAULT = 2
};
enum
{
  MAX_FRAME = 256 * 1024,
  MAX_REPLY = DEMOS_LEDGER_SLH_DSA_SHAKE_256S_SIGNATURE_BYTES,
  KEY_NAME_LIMIT = 255
};
#define HASH DEMOS_LEDGER_HASH_BYTES

struct reply
{
  uint8_t bytes[MAX_REPLY];
  size_t len;
};

static int
reject(struct reply *r, uint8_t reason)
{
  r->bytes[0] = 0;
  r->bytes[1] = reason;
  r->len = 2;
  return REJECTED;
}

static int
move_status(int code, struct reply *r)
{
  switch (code)
  {
  case DEMOS_LEDGER_OK:
    return ACCEPTED;
  case DEMOS_LEDGER_E_PROVIDER:
  case DEMOS_LEDGER_E_ARGUMENT:
  case DEMOS_LEDGER_E_POLICY:
    return LOCAL_FAULT;
  case DEMOS_LEDGER_E_CHAIN:
  case DEMOS_LEDGER_E_EVIDENCE_CHAIN:
    return reject(r, 2);
  case DEMOS_LEDGER_E_KIND_UNKNOWN:
  case DEMOS_LEDGER_E_KIND_DISABLED:
  case DEMOS_LEDGER_E_KIND_UNSUPPORTED:
    return reject(r, 3);
  case DEMOS_LEDGER_E_SUITE_UNKNOWN:
  case DEMOS_LEDGER_E_SUITE_NOT_LEDGER:
  case DEMOS_LEDGER_E_SPEND_SUITE_DISABLED:
  case DEMOS_LEDGER_E_RECEIVE_SUITE_DISABLED:
  case DEMOS_LEDGER_E_CONSENSUS_SUITE_DISABLED:
    return reject(r, 4);
  case DEMOS_LEDGER_E_EXPIRY_ZERO:
  case DEMOS_LEDGER_E_EXPIRED:
  case DEMOS_LEDGER_E_EXPIRY_TOO_FAR:
    return reject(r, 5);
  case DEMOS_LEDGER_E_CONSERVATION:
    return reject(r, 6);
  case DEMOS_LEDGER_E_AMOUNT:
  case DEMOS_LEDGER_E_AMOUNT_RULE:
    return reject(r, 7);
  case DEMOS_LEDGER_E_AUTH_COUNT:
  case DEMOS_LEDGER_E_AUTH_MISMATCH:
  case DEMOS_LEDGER_E_AUTH_AMOUNT:
    return reject(r, 8);
  case DEMOS_LEDGER_E_OPENING:
    return reject(r, 9);
  case DEMOS_LEDGER_E_SIGNATURE:
    return reject(r, 10);
  case DEMOS_LEDGER_E_DUPLICATE_OUTPUT:
    return reject(r, 11);
  case DEMOS_LEDGER_E_SIZE:
    return reject(r, 12);
  case DEMOS_LEDGER_E_TRUNCATED:
  case DEMOS_LEDGER_E_TRAILING:
  case DEMOS_LEDGER_E_MAGIC:
  case DEMOS_LEDGER_E_VERSION:
  case DEMOS_LEDGER_E_TOO_MANY_INPUTS:
  case DEMOS_LEDGER_E_TOO_MANY_OUTPUTS:
  case DEMOS_LEDGER_E_EXTRA_TOO_LONG:
  case DEMOS_LEDGER_E_NO_INPUTS:
  case DEMOS_LEDGER_E_NO_OUTPUTS:
  case DEMOS_LEDGER_E_EXTRA:
  case DEMOS_LEDGER_E_OUTPUT_TYPE:
  case DEMOS_LEDGER_E_DUPLICATE_INPUT:
  case DEMOS_LEDGER_E_KIND_INPUTS:
  case DEMOS_LEDGER_E_KIND_OUTPUTS:
  case DEMOS_LEDGER_E_EXTRA_LENGTH:
  case DEMOS_LEDGER_E_VALIDATOR_ACTION:
  case DEMOS_LEDGER_E_SIGNER_ROLE:
  case DEMOS_LEDGER_E_ENDPOINT:
  case DEMOS_LEDGER_E_COMMISSION:
  case DEMOS_LEDGER_E_EVIDENCE_KIND:
  case DEMOS_LEDGER_E_EVIDENCE_HEADER:
  case DEMOS_LEDGER_E_EVIDENCE_AUTHOR:
  case DEMOS_LEDGER_E_EVIDENCE_ROUND:
  case DEMOS_LEDGER_E_EVIDENCE_SAME_HEADER:
  case DEMOS_LEDGER_E_EVIDENCE_COMMIT_INDEX:
  case DEMOS_LEDGER_E_EVIDENCE_SAME_EXEC:
    return reject(r, 1);
  default:
    return LOCAL_FAULT;
  }
}

static int
check_move(const uint8_t *p, size_t len, struct reply *r)
{
  struct demos_check_input in;
  if (!demos_check_input_read(p, len, &in) || in.wire_len < 4
      || demos_ledger_load(in.wire, 4) != in.wire_len - 4)
    return LOCAL_FAULT;
  demos_ledger_result move;
  int code
      = demos_ledger_check_move(&in.policy, in.auths, in.n_auths, in.wire + 4,
                                in.wire_len - 4, in.now_ms, &move);
  if (code != DEMOS_LEDGER_OK) return move_status(code, r);
  memcpy(r->bytes, move.move_id, HASH);
  memcpy(r->bytes + HASH, move.witness_hash, HASH);
  r->bytes[2 * HASH] = (uint8_t)move.n_outputs;
  r->len = 2 * HASH + 1;
  for (size_t i = 0; i < move.n_outputs; i++)
  {
    memcpy(r->bytes + r->len, move.outputs[i].id, HASH);
    r->len += HASH;
  }
  return ACCEPTED;
}

/* A length-prefixed byte string within the current frame. */
static const uint8_t *
field(demos_ledger_reader *rd, size_t width, size_t *len)
{
  const uint8_t *prefix = demos_ledger_take(rd, width);
  if (!prefix) return NULL;
  *len = (size_t)demos_ledger_load(prefix, width);
  return demos_ledger_take(rd, *len);
}

static int
verify_sig(demos_ledger_reader *rd, struct reply *reply)
{
  size_t clen = 0, plen = 0, slen = 0;
  const uint8_t *suite = demos_ledger_take(rd, 1);
  const uint8_t *ctx = field(rd, 1, &clen);
  const uint8_t *msg = demos_ledger_take(rd, HASH);
  const uint8_t *pk = field(rd, 2, &plen);
  const uint8_t *sig = field(rd, 2, &slen);
  if (!suite || !ctx || !msg || !pk || !sig || rd->left) return LOCAL_FAULT;
  const demos_ledger_suite_info *info = demos_ledger_suite(*suite);
  if (!info) return reject(reply, 4);
  if (plen != info->public_key_bytes || slen != info->signature_bytes)
    return reject(reply, 1);
  return move_status(
      demos_ledger_verify_context(*suite, pk, plen, ctx, clen, msg, sig, slen),
      reply);
}

/* Names in the private directory never denote parent directories or other
 * paths. */
static int
key_name(demos_ledger_reader *rd, char name[KEY_NAME_LIMIT + 1])
{
  size_t len = 0;
  const uint8_t *p = field(rd, 2, &len);
  if (!p || !len || len > KEY_NAME_LIMIT || p[0] == '.') return 0;
  for (size_t i = 0; i < len; i++)
  {
    uint8_t c = p[i];
    if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
          || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.'))
      return 0;
  }
  memcpy(name, p, len);
  name[len] = 0;
  return 1;
}

static const char *
sign_context(uint8_t role, const uint8_t *ctx, size_t len)
{
  static const struct
  {
    uint8_t role;
    const char *name;
  } allowed[] = { { DEMOS_KEY_SPENDING, DEMOS_LEDGER_CONTEXT_MOVE },
                  { DEMOS_KEY_CONSENSUS, DEMOS_LEDGER_CONTEXT_BLOCK },
                  { DEMOS_KEY_CONSENSUS, DEMOS_LEDGER_CONTEXT_ROTATE },
                  { DEMOS_KEY_CONSENSUS, "p2party/consensus/v2/link" } };
  for (size_t i = 0; i < sizeof allowed / sizeof allowed[0]; i++)
    if (role == allowed[i].role && len == strlen(allowed[i].name)
        && memcmp(ctx, allowed[i].name, len) == 0)
      return allowed[i].name;
  return NULL;
}

static int
key_command(int dir, uint8_t op, demos_ledger_reader *rd, struct reply *reply)
{
  char name[KEY_NAME_LIMIT + 1];
  if (!key_name(rd, name)) return LOCAL_FAULT;
  if (op == KEYGEN)
  {
    size_t len = 0;
    const uint8_t *role = demos_ledger_take(rd, 1),
                  *suite = demos_ledger_take(rd, 1);
    const uint8_t *seed = field(rd, 1, &len);
    if (!role || !suite || !seed || rd->left) return LOCAL_FAULT;
    if (dir < 0
        || (*role != DEMOS_KEY_SPENDING && *role != DEMOS_KEY_CONSENSUS))
      return reject(reply, 13);
    if (demos_ledger_suite_in_moves(*suite) != 0) return reject(reply, 4);
    if (len && len != demos_key_seed_bytes(*suite)) return reject(reply, 1);
    size_t pub_len = sizeof reply->bytes;
    if (!demos_worker_keygen(dir, name, *role, *suite, seed, len, reply->bytes,
                             &pub_len))
      return LOCAL_FAULT;
    reply->len = pub_len;
    return ACCEPTED;
  }
  size_t len = 0;
  const uint8_t *ctx = field(rd, 1, &len), *msg = demos_ledger_take(rd, HASH);
  if (!ctx || !msg || rd->left) return LOCAL_FAULT;
  if (dir < 0) return reject(reply, 13);
  uint8_t role = 0, suite = 0;
  EVP_PKEY *key = demos_worker_load_key(dir, name, &role, &suite);
  if (!key) return LOCAL_FAULT;
  const char *allowed = sign_context(role, ctx, len);
  int status;
  if (!allowed) status = reject(reply, 13);
  else
    status = demos_sign_digest(key, suite, allowed, msg, 1, reply->bytes,
                               sizeof reply->bytes, &reply->len)
                 ? ACCEPTED
                 : LOCAL_FAULT;
  EVP_PKEY_free(key);
  return status;
}

static int
dispatch(int dir, const uint8_t *body, size_t len, struct reply *reply)
{
  reply->len = 0;
  uint8_t op = body[0];
  demos_ledger_reader rd = { body + 1, len - 1 };
  switch (op)
  {
  case CHECK_MOVE:
    return check_move(rd.next, rd.left, reply);
  case VERIFY_SIG:
    return verify_sig(&rd, reply);
  case SIGN:
  case KEYGEN:
    return key_command(dir, op, &rd, reply);
  case RULES:
    if (rd.left || demos_ledger_rules_digest(reply->bytes) != 0)
      return LOCAL_FAULT;
    reply->len = HASH;
    return ACCEPTED;
  default:
    return LOCAL_FAULT;
  }
}

static int
write_frame(int status, const struct reply *r)
{
  size_t payload = status == LOCAL_FAULT ? 0 : r->len;
  uint32_t len = (uint32_t)(payload + 1);
  uint8_t header[5] = { (uint8_t)(len >> 24), (uint8_t)(len >> 16),
                        (uint8_t)(len >> 8), (uint8_t)len, (uint8_t)status };
  return fwrite(header, 1, sizeof header, stdout) == sizeof header
         && (!payload || fwrite(r->bytes, 1, payload, stdout) == payload)
         && fflush(stdout) == 0;
}

int
main(int argc, char **argv)
{
  if (argc == 2 && strcmp(argv[1], "--rules") == 0)
  {
    uint8_t digest[HASH];
    if (demos_ledger_rules_digest(digest) != 0) return 2;
    for (size_t i = 0; i < HASH; i++)
      printf("%02x", digest[i]);
    return puts("") >= 0 && fflush(stdout) == 0 ? 0 : 2;
  }
  int dir = -1;
  if (argc == 3 && strcmp(argv[1], "--key-dir") == 0)
  {
    dir = demos_open_key_directory(argv[2]);
    if (dir < 0)
    {
      fputs("Cannot open a private key directory.\n", stderr);
      return 2;
    }
  }
  else if (argc != 1)
  {
    fputs("usage: demos-ledger-worker [--rules | --key-dir DIRECTORY]\n",
          stderr);
    return 2;
  }
  if (setvbuf(stdin, NULL, _IONBF, 0) != 0) return 2;
  uint8_t *frame = malloc(MAX_FRAME);
  struct reply reply;
  int code = 0;
  if (!frame) return 2;
  for (;;)
  {
    uint8_t header[4];
    size_t have = fread(header, 1, sizeof header, stdin);
    if (!have && feof(stdin) && !ferror(stdin)) break;
    size_t len = have == 4 ? (size_t)demos_ledger_load(header, 4) : 0;
    size_t got = len && len <= MAX_FRAME ? fread(frame, 1, len, stdin) : 0;
    reply.len = 0;
    int status
        = got && got == len ? dispatch(dir, frame, len, &reply) : LOCAL_FAULT;
    OPENSSL_cleanse(frame, got);
    if (!write_frame(status, &reply) || status == LOCAL_FAULT)
    {
      code = 2;
      break;
    }
  }
  free(frame);
  if (dir >= 0) close(dir);
  return code;
}
