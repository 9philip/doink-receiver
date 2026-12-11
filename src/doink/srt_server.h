#pragma once

#ifdef __cplusplus
extern "C" {
#endif

int doink_srt_start(const char *listen, int udp);
void doink_srt_stop(void);
int doink_srt_tag_for(unsigned peer, char *out);

#ifdef __cplusplus
}
#endif
