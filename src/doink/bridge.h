#pragma once

#include <netinet/in.h>
#include <sys/uio.h>

#include <atomic>
#include <cstdint>
#include <memory>
#include <mutex>
#include <vector>

extern "C" {
#include "../common.h"
}

namespace doink {

class Bridge {
public:
    struct Packet {
        uint32_t id;
        uint16_t len;
        char data[MTU];
    };

    bool start(int epoll_fd, void *tag);
    int udp_fd() const { return udp_fd_; }

    bool push(uint32_t id, const char *buf, int n);
    std::vector<Packet> &take();

    static uint32_t id_of(const struct sockaddr *addr);
    static void addr_of(uint32_t id, struct sockaddr_in &out);

    int to_srt(struct sockaddr *addr, struct iovec *iov, int iovcnt, int timeout_ms);
    int from_srt(const struct sockaddr *addr, const struct iovec *iov, int iovcnt);

private:
    static constexpr uint32_t kIn = 8192;
    static constexpr size_t kOut = 4096;

    std::unique_ptr<Packet[]> in_;
    alignas(64) std::atomic<uint32_t> in_head_ {0};
    alignas(64) std::atomic<uint32_t> in_tail_ {0};
    alignas(64) std::atomic<int> in_waiting_ {0};

    std::mutex out_lock_;
    std::vector<Packet> out_;
    std::vector<Packet> taken_;

    int udp_fd_ = -1;
    int event_fd_ = -1;
};

} // namespace doink
