#pragma once

#include <cstdint>
#include <cstring>
#include <endian.h>

#include "../receiver_config.h"

extern "C" {
#include "../common.h"
}

namespace srtla::protocol {

inline constexpr char kDoinkGroupMagic[] = "doink-srtla/1";
inline constexpr uint64_t kDoinkAckIntervalMs = 20;
inline constexpr int kAckMinEntries = 7;

inline bool is_doink_group_id(const char *id) {
    return std::memcmp(id, kDoinkGroupMagic, sizeof kDoinkGroupMagic - 1) == 0;
}

inline int build_srtla_ack(srtla_ack_pkt &ack, const uint32_t *log, int count) {
    ack.type = htobe32(SRTLA_TYPE_ACK << 16);
    std::memcpy(ack.acks, log, sizeof(uint32_t) * count);
    int entries = count < kAckMinEntries ? kAckMinEntries : count;
    for (int i = count; i < entries; i++) {
        ack.acks[i] = log[count - 1];
    }
    return 4 + 4 * entries;
}

}
