#pragma once

#ifdef __cplusplus
extern "C" {
#endif

int doink_srt_start(const char *listen, int udp);
void doink_srt_stop(void);

#ifdef __cplusplus
}
#endif
