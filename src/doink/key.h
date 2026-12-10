#pragma once

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define DOINK_KEY_MAX 140
#define DOINK_SID_MAX 512

int doink_key_load(const char *path);
int doink_key_enabled(void);
int doink_key_from_streamid(const char *sid, char *out, size_t n);
int doink_key_signed(const char *key);
int doink_streamid_ok(const char *sid);
int doink_hs_streamid(const void *pkt, int n, char *out, size_t outsz);
int doink_hs_reject(const void *pkt, int n, void *out, uint32_t reason);

#ifdef __cplusplus
}
#endif
