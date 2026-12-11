#include "bridge.h"

#include <arpa/inet.h>
#include <linux/futex.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <unistd.h>

#include <algorithm>
#include <cstring>
#include <ctime>

#include <srt/srt.h>

#include "../utils/network_utils.h"

namespace doink {

namespace {

int futex(std::atomic<uint32_t> *addr, int op, uint32_t val, const struct timespec *ts) {
    return static_cast<int>(syscall(SYS_futex, reinterpret_cast<uint32_t *>(addr), op, val, ts, nullptr, 0));
}

int recv_cb(void *opaq, struct sockaddr *addr, struct iovec *iov, int iovcnt, int timeout_ms) {
    return static_cast<Bridge *>(opaq)->to_srt(addr, iov, iovcnt, timeout_ms);
}

int send_cb(void *opaq, const struct sockaddr *addr, const struct iovec *iov, int iovcnt) {
    return static_cast<Bridge *>(opaq)->from_srt(addr, iov, iovcnt);
}

} // namespace

bool Bridge::start(int epoll_fd, void *tag) {
    in_.reset(new Packet[kIn]);
    out_.reserve(kOut);
    taken_.reserve(kOut);
    udp_fd_ = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (udp_fd_ < 0) return false;
    struct sockaddr_in sa {};
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (bind(udp_fd_, reinterpret_cast<struct sockaddr *>(&sa), sizeof sa) != 0) return false;
    event_fd_ = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
    if (event_fd_ < 0) return false;
    if (srtla::utils::NetworkUtils::epoll_add(epoll_fd, event_fd_, EPOLLIN, tag) != 0) return false;
    return srt_ext_channel(udp_fd_, recv_cb, send_cb, this) == 0;
}

uint32_t Bridge::id_of(const struct sockaddr *addr) {
    if (addr->sa_family != AF_INET) return 0;
    auto *in = reinterpret_cast<const struct sockaddr_in *>(addr);
    return (ntohl(in->sin_addr.s_addr) & 0xffff) << 16 | ntohs(in->sin_port);
}

void Bridge::addr_of(uint32_t id, struct sockaddr_in &out) {
    std::memset(&out, 0, sizeof out);
    out.sin_family = AF_INET;
    out.sin_addr.s_addr = htonl(0x7f000000u | id >> 16);
    out.sin_port = htons(static_cast<uint16_t>(id & 0xffff));
}

bool Bridge::push(uint32_t id, const char *buf, int n) {
    if (n <= 0 || n > MTU) return false;
    uint32_t tail = in_tail_.load(std::memory_order_relaxed);
    if (tail - in_head_.load(std::memory_order_acquire) >= kIn) return false;
    Packet &p = in_[tail & (kIn - 1)];
    p.id = id;
    p.len = static_cast<uint16_t>(n);
    std::memcpy(p.data, buf, static_cast<size_t>(n));
    in_tail_.store(tail + 1, std::memory_order_seq_cst);
    if (in_waiting_.load(std::memory_order_seq_cst)) futex(&in_tail_, FUTEX_WAKE_PRIVATE, 1, nullptr);
    return true;
}

int Bridge::to_srt(struct sockaddr *addr, struct iovec *iov, int iovcnt, int timeout_ms) {
    uint32_t head = in_head_.load(std::memory_order_relaxed);
    uint32_t tail = in_tail_.load(std::memory_order_acquire);
    if (head == tail) {
        in_waiting_.store(1, std::memory_order_seq_cst);
        tail = in_tail_.load(std::memory_order_seq_cst);
        if (head == tail) {
            struct timespec ts {0, static_cast<long>(timeout_ms) * 1000000L};
            futex(&in_tail_, FUTEX_WAIT_PRIVATE, tail, &ts);
        }
        in_waiting_.store(0, std::memory_order_relaxed);
        tail = in_tail_.load(std::memory_order_acquire);
        if (head == tail) return 0;
    }
    const Packet &p = in_[head & (kIn - 1)];
    addr_of(p.id, *reinterpret_cast<struct sockaddr_in *>(addr));
    size_t off = 0;
    for (int i = 0; i < iovcnt && off < p.len; i++) {
        size_t k = std::min(iov[i].iov_len, static_cast<size_t>(p.len) - off);
        std::memcpy(iov[i].iov_base, p.data + off, k);
        off += k;
    }
    in_head_.store(head + 1, std::memory_order_release);
    return static_cast<int>(off);
}

int Bridge::from_srt(const struct sockaddr *addr, const struct iovec *iov, int iovcnt) {
    size_t total = 0;
    for (int i = 0; i < iovcnt; i++) total += iov[i].iov_len;
    if (total > MTU) return -1;
    bool wake = false;
    {
        std::lock_guard<std::mutex> lk(out_lock_);
        if (out_.size() >= kOut) return static_cast<int>(total);
        wake = out_.empty();
        out_.emplace_back();
        Packet &p = out_.back();
        p.id = id_of(addr);
        p.len = static_cast<uint16_t>(total);
        size_t off = 0;
        for (int i = 0; i < iovcnt; i++) {
            std::memcpy(p.data + off, iov[i].iov_base, iov[i].iov_len);
            off += iov[i].iov_len;
        }
    }
    if (wake) {
        uint64_t one = 1;
        ssize_t w = write(event_fd_, &one, sizeof one);
        (void)w;
    }
    return static_cast<int>(total);
}

std::vector<Bridge::Packet> &Bridge::take() {
    uint64_t v;
    ssize_t r = read(event_fd_, &v, sizeof v);
    (void)r;
    taken_.clear();
    std::lock_guard<std::mutex> lk(out_lock_);
    out_.swap(taken_);
    return taken_;
}

} // namespace doink
