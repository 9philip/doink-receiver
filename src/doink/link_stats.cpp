#include "link_stats.h"

#include <cstdio>
#include <string>

#include "srt_server.h"

extern "C" {
#include "../common.h"
}

namespace doink {

void write_link_stats(const char *path, const srtla::connection::ConnectionRegistry &registry, time_t now) {
    std::string out = "{\"streams\":[";
    bool first_stream = true;
    for (const auto &group : registry.groups()) {
        char tag[11];
        if (!group->downstream_id() || !doink_srt_tag_for(group->downstream_id(), tag)) {
            continue;
        }
        out += first_stream ? "" : ",";
        first_stream = false;
        out += "{\"tag\":\"";
        out += tag;
        out += "\",\"links\":[";
        bool first_link = true;
        for (const auto &conn : group->connections()) {
            const auto &s = conn->stats();
            auto addr = conn->address();
            char line[320];
            std::snprintf(line, sizeof line,
                          "%s{\"addr\":\"%s\",\"bytes\":%llu,\"packets\":%llu,\"lost\":%u,\"weight\":%u,"
                          "\"rtt_ms\":%u,\"bitrate\":%u,\"idle_s\":%lld}",
                          first_link ? "" : ",", print_addr(reinterpret_cast<struct sockaddr *>(&addr)),
                          static_cast<unsigned long long>(s.bytes_received),
                          static_cast<unsigned long long>(s.packets_received), s.packets_lost,
                          static_cast<unsigned>(s.weight_percent), s.rtt_ms, s.sender_bitrate_bps,
                          static_cast<long long>(now - conn->last_received()));
            out += line;
            first_link = false;
        }
        out += "]}";
    }
    out += "]}\n";
    std::string tmp = std::string(path) + ".tmp";
    FILE *f = std::fopen(tmp.c_str(), "w");
    if (!f) {
        return;
    }
    bool ok = std::fwrite(out.data(), 1, out.size(), f) == out.size();
    ok = std::fclose(f) == 0 && ok;
    if (ok) {
        std::rename(tmp.c_str(), path);
    }
}

} // namespace doink
