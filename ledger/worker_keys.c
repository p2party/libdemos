/* Custody is opt-in and confined to a private directory descriptor. */
#ifdef __APPLE__
#define _DARWIN_C_SOURCE
#endif
#define _POSIX_C_SOURCE 200809L
#include "worker_keys.h"
#include "move_internal.h"
#include <errno.h>
#include <fcntl.h>
#include <openssl/crypto.h>
#include <openssl/rand.h>
#include <openssl/x509.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define MAX_KEY_DER 512
#define MAX_SEED 96

static const char *const purposes[]
    = { NULL, "p2party-consensus-v2", "p2party-spending-v2" };

int
demos_open_key_directory(const char *path)
{
  struct stat st;
  int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_DIRECTORY);
  if (fd < 0) return -1;
  if (fstat(fd, &st) || st.st_uid != geteuid() || (st.st_mode & 077) != 0)
  {
    close(fd);
    return -1;
  }
  return fd;
}

/* Publish only complete, synced keys. A concurrent creation cannot replace
 * the winner. A process killed before publication can leave a private,
 * hidden temporary file; it cannot leave a partially written named key. */
static int
publish_key(int dir, const char *name, const uint8_t *der, size_t len)
{
  uint8_t random[16];
  char tmp[5 + sizeof random * 2 + 1] = ".tmp-";
  static const char hex[] = "0123456789abcdef";
  if (RAND_bytes(random, sizeof random) != 1) return 0;
  for (size_t i = 0; i < sizeof random; i++)
  {
    tmp[5 + 2 * i] = hex[random[i] >> 4];
    tmp[6 + 2 * i] = hex[random[i] & 15];
  }
  int fd = openat(dir, tmp,
                  O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
  if (fd < 0) return 0;
  size_t at = 0;
  while (at < len)
  {
    ssize_t n = write(fd, der + at, len - at);
    if (n < 0 && errno == EINTR) continue;
    if (n <= 0) break;
    at += (size_t)n;
  }
  int complete = at == len && fchmod(fd, 0600) == 0 && fsync(fd) == 0;
  if (close(fd)) complete = 0;
  int linked = complete && linkat(dir, tmp, dir, name, 0) == 0;
  int removed = unlinkat(dir, tmp, 0) == 0;
  return linked && removed && fsync(dir) == 0;
}

static int
save_key(int dir, const char *name, uint8_t purpose, uint8_t suite,
         EVP_PKEY *key, const uint8_t *seed, size_t seed_len)
{
  uint8_t secret[128], der[MAX_KEY_DER];
  size_t len = sizeof secret;
  int ok = 0;
  if (seed_len == 32)
  {
    /* RFC 9881, section 6. ML-DSA's seed is the implicitly tagged [0] choice.
     */
    secret[0] = 0x80;
    secret[1] = 32;
    memcpy(secret + 2, seed, 32);
    len = 34;
  }
  else if (EVP_PKEY_get_raw_private_key(key, secret, &len) != 1
           || len != 4 * (seed_len / 3))
  {
    OPENSSL_cleanse(secret, sizeof secret);
    return 0;
  }
  const demos_ledger_suite_info *info = demos_ledger_suite(suite);
  int nid = OBJ_txt2nid(info->algorithm);
  PKCS8_PRIV_KEY_INFO *p8 = PKCS8_PRIV_KEY_INFO_new();
  uint8_t *owned = OPENSSL_memdup(secret, len);
  if (p8 && owned && nid != NID_undef
      && PKCS8_pkey_set0(p8, OBJ_nid2obj(nid), 0, V_ASN1_UNDEF, NULL, owned,
                         (int)len)
             == 1)
  {
    owned = NULL;
    const char *role = purposes[purpose];
    uint8_t *at = der;
    if (PKCS8_pkey_add1_attr_by_NID(p8, NID_friendlyName, MBSTRING_ASC,
                                    (const unsigned char *)role, -1)
        == 1)
    {
      int count = i2d_PKCS8_PRIV_KEY_INFO(p8, NULL);
      if (count > 0 && (size_t)count <= sizeof der
          && i2d_PKCS8_PRIV_KEY_INFO(p8, &at) == count)
        ok = publish_key(dir, name, der, (size_t)count);
    }
  }
  OPENSSL_clear_free(owned, len);
  PKCS8_PRIV_KEY_INFO_free(p8);
  OPENSSL_cleanse(secret, sizeof secret);
  OPENSSL_cleanse(der, sizeof der);
  return ok;
}

int
demos_worker_keygen(int directory, const char *name, uint8_t purpose,
                    uint8_t suite, const uint8_t *supplied, size_t supplied_len,
                    uint8_t *pub, size_t *pub_len)
{
  uint8_t seed[MAX_SEED];
  size_t len = demos_key_seed_bytes(suite);
  if (directory < 0
      || !(purpose == DEMOS_KEY_CONSENSUS || purpose == DEMOS_KEY_SPENDING)
      || !len || len > sizeof seed || (supplied_len && supplied_len != len))
    return 0;
  if (supplied_len) memcpy(seed, supplied, len);
  else if (RAND_priv_bytes(seed, (int)len) != 1)
  {
    OPENSSL_cleanse(seed, sizeof seed);
    return 0;
  }
  EVP_PKEY *key = demos_key_from_seed(suite, seed, len);
  int ok = key && EVP_PKEY_get_raw_public_key(key, pub, pub_len) == 1
           && *pub_len == demos_ledger_suite(suite)->public_key_bytes
           && save_key(directory, name, purpose, suite, key, seed, len);
  EVP_PKEY_free(key);
  OPENSSL_cleanse(seed, sizeof seed);
  return ok;
}

static uint8_t
key_purpose(const PKCS8_PRIV_KEY_INFO *p8)
{
  const STACK_OF(X509_ATTRIBUTE) *attrs = PKCS8_pkey_get0_attrs(p8);
  if (!attrs || sk_X509_ATTRIBUTE_num(attrs) != 1) return 0;
  X509_ATTRIBUTE *a = sk_X509_ATTRIBUTE_value(attrs, 0);
  if (OBJ_obj2nid(X509_ATTRIBUTE_get0_object(a)) != NID_friendlyName
      || X509_ATTRIBUTE_count(a) != 1)
    return 0;
  const ASN1_TYPE *value = X509_ATTRIBUTE_get0_type(a, 0);
  if (!value || ASN1_TYPE_get(value) != V_ASN1_BMPSTRING) return 0;
  unsigned char *text = NULL;
  int len = ASN1_STRING_to_UTF8(&text, value->value.bmpstring);
  uint8_t role = 0;
  for (uint8_t i = 1; i <= 2; i++)
    if (len > 0 && (size_t)len == strlen(purposes[i])
        && memcmp(text, purposes[i], (size_t)len) == 0)
      role = i;
  OPENSSL_free(text);
  return role;
}

static EVP_PKEY *
decode_key(const uint8_t *der, size_t len, uint8_t *purpose, uint8_t *suite)
{
  const uint8_t *at = der, *secret = NULL;
  const ASN1_OBJECT *oid = NULL;
  const X509_ALGOR *alg = NULL;
  int secret_len = 0, param_type = 0, nid = NID_undef;
  PKCS8_PRIV_KEY_INFO *p8 = d2i_PKCS8_PRIV_KEY_INFO(NULL, &at, (long)len);
  EVP_PKEY *key = NULL;
  if (!p8 || at != der + len || !(*purpose = key_purpose(p8))
      || PKCS8_pkey_get0(&oid, &secret, &secret_len, &alg, p8) != 1)
    goto done;
  X509_ALGOR_get0(NULL, &param_type, NULL, alg);
  if (param_type != V_ASN1_UNDEF || secret_len <= 0) goto done;
  nid = OBJ_obj2nid(oid);
  for (uint8_t i = 1; i <= DEMOS_LEDGER_SUITES; i++)
  {
    const demos_ledger_suite_info *info = demos_ledger_suite(i);
    if (nid == NID_undef || OBJ_txt2nid(info->algorithm) != nid
        || !info->in_moves)
      continue;
    size_t n = demos_key_seed_bytes(i);
    if (n == 32)
    {
      if (secret_len == 34 && secret[0] == 0x80 && secret[1] == 32)
        key = demos_key_from_seed(i, secret + 2, 32);
    }
    else if ((size_t)secret_len == 4 * (n / 3))
    {
      /* RFC 9909, contains three seeds and the public root.
       * Check that root when reconstructing the key from its seeds. */
      uint8_t pub[64];
      size_t pub_len = sizeof pub;
      key = demos_key_from_seed(i, secret, n);
      if (key
          && (EVP_PKEY_get_raw_public_key(key, pub, &pub_len) != 1
              || pub_len != 2 * (n / 3)
              || CRYPTO_memcmp(pub, secret + 2 * (n / 3), pub_len) != 0))
      {
        EVP_PKEY_free(key);
        key = NULL;
      }
    }
    if (key) *suite = i;
    break;
  }
done:
  PKCS8_PRIV_KEY_INFO_free(p8);
  return key;
}

EVP_PKEY *
demos_worker_load_key(int directory, const char *name, uint8_t *purpose,
                      uint8_t *suite)
{
  struct stat st;
  uint8_t der[MAX_KEY_DER + 1];
  size_t used = 0;
  EVP_PKEY *key = NULL;
  int fd
      = openat(directory, name, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
  if (fd < 0) return NULL;
  if (fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && st.st_uid == geteuid()
      && (st.st_mode & 0777) == 0600 && st.st_size > 0
      && (uintmax_t)st.st_size <= MAX_KEY_DER)
  {
    ssize_t n = -1;
    while (used < sizeof der)
    {
      n = read(fd, der + used, sizeof der - used);
      if (n < 0 && errno == EINTR) continue;
      if (n <= 0) break;
      used += (size_t)n;
    }
    if (used < sizeof der && n == 0 && used == (size_t)st.st_size)
      key = decode_key(der, used, purpose, suite);
  }
  close(fd);
  OPENSSL_cleanse(der, sizeof der);
  return key;
}
