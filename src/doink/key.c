#include "key.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <stdio.h>
#include <string.h>

#define DK_HEAD "dk_a"
#define DK_HEAD_LEN 4
#define DK_ID_LEN 32
#define DK_SIG_LEN 22
#define DK_LEN (DK_HEAD_LEN + DK_ID_LEN + DK_SIG_LEN)

#define HS_LEN 64
#define HS_VERSION_5 5
#define HS_CONCLUSION 0xFFFFFFFFu
#define HS_EXT_SID 5

static unsigned char secret[64];
static size_t secret_len;

static int key_char(char c) {
  return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-';
}

int doink_key_load(const char *path) {
  FILE *f = fopen(path, "r");
  if (!f) return -1;
  char hex[160];
  size_t n = fread(hex, 1, sizeof hex - 1, f);
  fclose(f);
  while (n && isspace((unsigned char)hex[n - 1])) n--;
  if (n < 64 || n > 128 || n % 2) return -1;
  for (size_t i = 0; i < n; i++) if (!isxdigit((unsigned char)hex[i])) return -1;
  for (size_t i = 0; i < n / 2; i++) {
    char b[3] = {hex[2 * i], hex[2 * i + 1], 0};
    secret[i] = (unsigned char)strtoul(b, NULL, 16);
  }
  secret_len = n / 2;
  return 0;
}

int doink_key_enabled(void) { return secret_len > 0; }

int doink_key_from_streamid(const char *sid, char *out, size_t n) {
  const char *k = NULL;
  size_t len = 0;
  if (!strncmp(sid, "publish:", 8)) { k = sid + 8; len = strlen(k); }
  else if (!strncmp(sid, "#!::", 4)) {
    for (const char *f = sid + 4; *f;) {
      const char *e = strchr(f, ',');
      size_t fl = e ? (size_t)(e - f) : strlen(f);
      if (fl >= 2 && !strncmp(f, "m=", 2) && !(fl == 9 && !strncmp(f, "m=publish", 9))) return 0;
      if (fl > 2 && !strncmp(f, "r=", 2)) { k = f + 2; len = fl - 2; }
      f += fl;
      if (*f == ',') f++;
    }
    if (!k) return 0;
  } else if (!strncmp(sid, "read:", 5)) return 0;
  else { k = sid; len = strlen(k); }
  if (!len || len >= n) return 0;
  if (len < 35 || len > 131 || strncmp(k, "dk_", 3)) return 0;
  for (size_t i = 0; i < len; i++) if (!key_char(k[i])) return 0;
  memcpy(out, k, len);
  out[len] = 0;
  return 1;
}

static void b64url(const unsigned char *in, size_t n, char *out) {
  static const char t[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
  size_t o = 0, i = 0;
  for (; i + 2 < n; i += 3) {
    uint32_t v = (uint32_t)in[i] << 16 | (uint32_t)in[i + 1] << 8 | in[i + 2];
    out[o++] = t[v >> 18 & 63]; out[o++] = t[v >> 12 & 63]; out[o++] = t[v >> 6 & 63]; out[o++] = t[v & 63];
  }
  if (n - i == 1) {
    uint32_t v = (uint32_t)in[i] << 16;
    out[o++] = t[v >> 18 & 63]; out[o++] = t[v >> 12 & 63];
  } else if (n - i == 2) {
    uint32_t v = (uint32_t)in[i] << 16 | (uint32_t)in[i + 1] << 8;
    out[o++] = t[v >> 18 & 63]; out[o++] = t[v >> 12 & 63]; out[o++] = t[v >> 6 & 63];
  }
  out[o] = 0;
}

int doink_key_signed(const char *key) {
  if (!secret_len) return 0;
  if (strlen(key) != DK_LEN || strncmp(key, DK_HEAD, DK_HEAD_LEN)) return 0;
  unsigned char md[EVP_MAX_MD_SIZE];
  unsigned int mdlen = 0;
  if (!HMAC(EVP_sha256(), secret, (int)secret_len, (const unsigned char *)key, DK_HEAD_LEN + DK_ID_LEN, md, &mdlen)) return 0;
  char sig[32];
  b64url(md, 16, sig);
  return CRYPTO_memcmp(sig, key + DK_HEAD_LEN + DK_ID_LEN, DK_SIG_LEN) == 0;
}

int doink_streamid_ok(const char *sid) {
  char key[DOINK_KEY_MAX];
  if (!doink_key_from_streamid(sid, key, sizeof key)) return 0;
  return !secret_len || doink_key_signed(key);
}

static uint32_t be32(const unsigned char *p) { return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3]; }

int doink_hs_streamid(const void *pkt, int n, char *out, size_t outsz) {
  const unsigned char *p = (const unsigned char *)pkt;
  if (n < HS_LEN || p[0] != 0x80 || p[1] != 0x00) return -1;
  if (be32(p + 36) != HS_CONCLUSION) return -1;
  if (be32(p + 16) != HS_VERSION_5) return 0;
  int off = HS_LEN;
  while (off + 4 <= n) {
    unsigned type = (unsigned)p[off] << 8 | p[off + 1];
    size_t words = (size_t)p[off + 2] << 8 | p[off + 3];
    off += 4;
    if (words * 4 > (size_t)(n - off)) return 0;
    if (type == HS_EXT_SID) {
      size_t len = words * 4;
      if (len + 1 > outsz) return 0;
      for (size_t w = 0; w < len; w += 4)
        for (int b = 0; b < 4; b++) out[w + b] = (char)p[off + w + 3 - b];
      out[len] = 0;
      return 1;
    }
    off += (int)(words * 4);
  }
  return 0;
}

int doink_hs_reject(const void *pkt, int n, void *out, uint32_t reason) {
  if (n < HS_LEN) return 0;
  unsigned char *o = (unsigned char *)out;
  memcpy(o, pkt, HS_LEN);
  memcpy(o + 12, o + 40, 4);
  uint32_t r = htonl(1000 + reason);
  memcpy(o + 36, &r, 4);
  memset(o + 40, 0, 4);
  return HS_LEN;
}
