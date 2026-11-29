#ifndef DEMOS_LEDGER_JSON_H
#define DEMOS_LEDGER_JSON_H

/* A small JSON reader for the vectors file: objects, arrays, strings
 * without escapes, integers, true, false and null, nested at most 16 deep.
 * Test code only; it rejects what it does not understand. */

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

enum json_type
{
  JSON_NULL,
  JSON_BOOL,
  JSON_NUMBER,
  JSON_STRING,
  JSON_ARRAY,
  JSON_OBJECT
};

struct json
{
  enum json_type type;
  const char *key; /* in an object */
  size_t key_len;
  const char *text; /* a string's characters */
  size_t len;
  long long number;
  struct json *child; /* first element or member */
  struct json *next;
};

struct json_parser
{
  const char *at, *end;
};

static inline void
json_free(struct json *node)
{
  while (node != NULL)
  {
    struct json *next = node->next;
    json_free(node->child);
    free(node);
    node = next;
  }
}

static inline void
json_space(struct json_parser *p)
{
  while (
      p->at < p->end
      && (*p->at == ' ' || *p->at == '\n' || *p->at == '\r' || *p->at == '\t'))
    p->at++;
}

/* A string's characters, after its opening quote. */
static inline int
json_string(struct json_parser *p, const char **text, size_t *len)
{
  if (p->at >= p->end || *p->at != '"') return 0;
  const char *start = ++p->at;
  while (p->at < p->end && *p->at != '"')
  {
    if (*p->at == '\\' || (unsigned char)*p->at < 0x20) return 0;
    p->at++;
  }
  if (p->at >= p->end) return 0;
  *text = start;
  *len = (size_t)(p->at - start);
  p->at++;
  return 1;
}

static inline struct json *json_value(struct json_parser *p, int depth);

static inline struct json *
json_list(struct json_parser *p, const int depth, const int object)
{
  struct json *node = calloc(1, sizeof *node), **last = NULL;

  if (node == NULL) return NULL;
  node->type = object ? JSON_OBJECT : JSON_ARRAY;
  last = &node->child;
  p->at++;
  json_space(p);
  if (p->at < p->end && *p->at == (object ? '}' : ']'))
  {
    p->at++;
    return node;
  }
  for (;;)
  {
    const char *key = NULL;
    size_t key_len = 0;

    json_space(p);
    if (object)
    {
      if (!json_string(p, &key, &key_len)) break;
      json_space(p);
      if (p->at >= p->end || *p->at != ':') break;
      p->at++;
    }
    struct json *item = json_value(p, depth + 1);
    if (item == NULL) break;
    item->key = key;
    item->key_len = key_len;
    *last = item;
    last = &item->next;
    json_space(p);
    if (p->at < p->end && *p->at == ',')
    {
      p->at++;
      continue;
    }
    if (p->at < p->end && *p->at == (object ? '}' : ']'))
    {
      p->at++;
      return node;
    }
    break;
  }
  json_free(node);
  return NULL;
}

static inline struct json *
json_value(struct json_parser *p, const int depth)
{
  struct json *node = NULL;

  json_space(p);
  if (depth > 16 || p->at >= p->end) return NULL;
  if (*p->at == '{' || *p->at == '[') return json_list(p, depth, *p->at == '{');
  if ((node = calloc(1, sizeof *node)) == NULL) return NULL;
  if (*p->at == '"')
  {
    node->type = JSON_STRING;
    if (json_string(p, &node->text, &node->len)) return node;
  }
  else if (*p->at == '-' || (*p->at >= '0' && *p->at <= '9'))
  {
    const int negative = *p->at == '-';
    if (negative) p->at++;
    node->type = JSON_NUMBER;
    while (p->at < p->end && *p->at >= '0' && *p->at <= '9'
           && node->number < 100000000000000LL)
      node->number = node->number * 10 + (*p->at++ - '0');
    if (negative) node->number = -node->number;
    if (p->at < p->end && !(*p->at >= '0' && *p->at <= '9')) return node;
  }
  else
  {
    static const char *const words[3] = { "null", "true", "false" };
    for (int w = 0; w < 3; w++)
    {
      const size_t n = strlen(words[w]);
      if ((size_t)(p->end - p->at) >= n && memcmp(p->at, words[w], n) == 0)
      {
        p->at += n;
        node->type = w == 0 ? JSON_NULL : JSON_BOOL;
        node->number = w == 1;
        return node;
      }
    }
  }
  free(node);
  return NULL;
}

static inline struct json *
json_parse(const char *text, const size_t len)
{
  struct json_parser p = { text, text + len };
  struct json *root = json_value(&p, 0);

  json_space(&p);
  if (root != NULL && p.at != p.end)
  {
    json_free(root);
    return NULL;
  }
  return root;
}

static inline const struct json *
json_get(const struct json *object, const char *key)
{
  if (object == NULL || object->type != JSON_OBJECT) return NULL;
  for (const struct json *m = object->child; m != NULL; m = m->next)
    if (m->key_len == strlen(key) && memcmp(m->key, key, m->key_len) == 0)
      return m;
  return NULL;
}

static inline size_t
json_count(const struct json *array)
{
  size_t n = 0;
  if (array == NULL || array->type != JSON_ARRAY) return 0;
  for (const struct json *m = array->child; m != NULL; m = m->next)
    n++;
  return n;
}

static inline const struct json *
json_item(const struct json *array, size_t i)
{
  if (array == NULL || array->type != JSON_ARRAY) return NULL;
  const struct json *m = array->child;
  while (m != NULL && i-- > 0)
    m = m->next;
  return m;
}

static inline int
json_hex_digit(const char c)
{
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return c - 'a' + 10;
  return -1;
}

/* A string of exactly 2 * len lowercase hexadecimal digits, into out. */
static inline int
json_hex(const struct json *s, uint8_t *out, const size_t len)
{
  if (s == NULL || s->type != JSON_STRING || s->len != 2 * len) return 0;
  for (size_t i = 0; i < len; i++)
  {
    const int high = json_hex_digit(s->text[2 * i]);
    const int low = json_hex_digit(s->text[2 * i + 1]);
    if (high < 0 || low < 0) return 0;
    out[i] = (uint8_t)(high << 4 | low);
  }
  return 1;
}

/* A hexadecimal string into a new buffer of exactly its length (at least 1
 * byte is allocated, so that an empty string has a buffer). */
static inline uint8_t *
json_hex_alloc(const struct json *s, size_t *len)
{
  if (s == NULL || s->type != JSON_STRING || s->len % 2 != 0) return NULL;
  uint8_t *out = malloc(s->len / 2 ? s->len / 2 : 1);
  if (out != NULL && !json_hex(s, out, s->len / 2))
  {
    free(out);
    return NULL;
  }
  *len = s->len / 2;
  return out;
}

/* A decimal string (the vectors write 64-bit values as strings). */
static inline int
json_u64(const struct json *s, uint64_t *value)
{
  if (s == NULL || s->type != JSON_STRING || s->len == 0 || s->len > 20)
    return 0;
  uint64_t v = 0;
  for (size_t i = 0; i < s->len; i++)
  {
    const int digit = s->text[i] - '0';
    if (digit < 0 || digit > 9 || v > (UINT64_MAX - (uint64_t)digit) / 10)
      return 0;
    v = v * 10 + (uint64_t)digit;
  }
  *value = v;
  return 1;
}

static inline long long
json_int(const struct json *n)
{
  return n != NULL && n->type == JSON_NUMBER ? n->number : -1000000;
}

#endif
