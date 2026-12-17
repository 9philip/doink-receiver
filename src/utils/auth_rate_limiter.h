#pragma once

#include <ctime>
#include <string>
#include <unordered_map>

#include <sys/socket.h>

namespace srtla::utils {

class AuthRateLimiter {
public:
    void record_failure(const struct sockaddr_storage &addr, time_t now);
    bool is_blocked(const struct sockaddr_storage &addr, time_t now) const;

    std::size_t blocked_count(time_t now) const;

    void cleanup(time_t now);

private:
    struct Entry {
        int failures = 0;
        time_t window_start = 0;
        time_t blocked_until = 0;
    };

    static std::string key_for(const struct sockaddr_storage &addr);

    std::unordered_map<std::string, Entry> entries_;
};

}
