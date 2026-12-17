#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "srt_handler.h"
#include "forward_policy.h"
#include "pad_sendto.h"

#include <arpa/inet.h>

static inline int is_srt_handshake(const void *pkt, int n) {
    if (n < 16) return 0;
    const unsigned char *p = (const unsigned char *)pkt;
    return (p[0] == 0x80) && (p[1] == 0x00);
}
#include <cerrno>
#include <cstring>
#include <ctime>
#include <fcntl.h>
#include <sys/socket.h>
#include <unistd.h>

#include <spdlog/spdlog.h>

#include "../receiver_config.h"

extern "C" {
#include "../common.h"
}

namespace srtla::protocol {

namespace {

constexpr uint64_t kForwardDropLogIntervalMs = 1000;

void log_forward_drop(const void *group, int err) {
    static uint64_t dropped_since_log = 0;
    static uint64_t last_log_ms = 0;
    dropped_since_log++;

    uint64_t now_ms = 0;
    if (get_ms(&now_ms) != 0) {
        return;
    }
    if (last_log_ms != 0 && now_ms - last_log_ms < kForwardDropLogIntervalMs) {
        return;
    }
    spdlog::warn("[Group: {}] SRT socket send buffer full ({}): dropping packets instead of ending the group, "
                 "SRT recovers them once later packets reveal the gap; {} dropped since the last report (running total: "
                 "srtla_forward_dropped_total). If this repeats, raise net.core.wmem_max",
                 group, strerror(err), dropped_since_log);
    dropped_since_log = 0;
    last_log_ms = now_ms;
}

}

SRTHandler::SRTHandler(int srtla_socket,
                       const struct sockaddr_storage &srt_addr,
                       int epoll_fd,
                       connection::ConnectionRegistry &registry,
                       utils::AuthRateLimiter &rate_limiter,
                       doink::Bridge *bridge)
    : srtla_socket_(srtla_socket), srt_addr_(srt_addr), epoll_fd_(epoll_fd),
      registry_(registry), rate_limiter_(rate_limiter), bridge_(bridge) {}

void SRTHandler::handle_srt_data(connection::ConnectionGroupPtr group) {
    if (!group) {
        return;
    }

    char buf[MTU];
    int n = recv(group->srt_socket(), buf, MTU, 0);
    if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
        return;
    }
    handle_srt_packet(group, buf, n);
}

void SRTHandler::handle_bridge() {
    for (auto &p : bridge_->take()) {
        auto group = registry_.find_group_by_downstream(p.id);
        if (group && p.len >= SRT_MIN_LEN) {
            handle_srt_packet(group, p.data, p.len);
        }
    }
}

void SRTHandler::handle_srt_packet(connection::ConnectionGroupPtr group, char *buf, int n) {
    if (n >= SRT_MIN_LEN) {
        metrics::inc(metrics::SRT_PACKETS_RECEIVED);
        metrics::inc(metrics::SRT_BYTES_RECEIVED, static_cast<uint64_t>(n));
    }
    if (n < SRT_MIN_LEN) {
        spdlog::error("[Group: {}] Failed to read the SRT sock, terminating the group",
                      static_cast<void *>(group.get()));
        remove_group(group);
        return;
    }

    if (is_srt_ack(buf, n)) {
        group->mark_established();
    }

    bool failed_auth = is_srt_handshake_reject(buf, n) ||
                       (is_srt_shutdown(buf, n) && !group->is_established());
    if (failed_auth) {
        time_t now = 0;
        get_seconds(&now);
        rate_limiter_.record_failure(group->last_address(), now);
        spdlog::warn("[Group: {}] SRT connection rejected before established; recorded auth failure",
                     static_cast<void *>(group.get()));
    }

    bool every_link = is_srt_ack(buf, n) || is_srt_nak(buf, n) ||
                      (group->doink_sender() && is_srt_handshake(buf, n));
    if (every_link) {
        const auto &connections = group->connections();
        size_t num_conns = connections.size();

        if (num_conns == 0) {
            return;
        }

        struct mmsghdr msgs[MAX_CONNS_PER_GROUP];
        struct iovec iovecs[MAX_CONNS_PER_GROUP];

        size_t msg_count = 0;
        for (const auto &conn : connections) {
            if (msg_count >= MAX_CONNS_PER_GROUP) {
                break;
            }

            iovecs[msg_count].iov_base = buf;
            iovecs[msg_count].iov_len = static_cast<size_t>(n);

            msgs[msg_count].msg_hdr.msg_name = const_cast<struct sockaddr_storage *>(&conn->address());
            msgs[msg_count].msg_hdr.msg_namelen = sizeof(struct sockaddr_storage);
            msgs[msg_count].msg_hdr.msg_iov = &iovecs[msg_count];
            msgs[msg_count].msg_hdr.msg_iovlen = 1;
            msgs[msg_count].msg_hdr.msg_control = nullptr;
            msgs[msg_count].msg_hdr.msg_controllen = 0;
            msgs[msg_count].msg_hdr.msg_flags = 0;

            msg_count++;
        }

        int sent = sendmmsg(srtla_socket_, msgs, static_cast<unsigned int>(msg_count), 0);
        if (sent < 0) {
            metrics::inc(metrics::SEND_ERR_DOWNSTREAM, msg_count);
            spdlog::error("[Group: {}] sendmmsg failed: {}", static_cast<void *>(group.get()), strerror(errno));
        } else if (static_cast<size_t>(sent) < msg_count) {
            metrics::inc(metrics::SEND_ERR_DOWNSTREAM, msg_count - static_cast<size_t>(sent));
            spdlog::warn("[Group: {}] sendmmsg sent only {}/{} messages",
                         static_cast<void *>(group.get()), sent, msg_count);
        }
    } else {
        int ret = pad_sendto(srtla_socket_, buf, n, 0,
                         reinterpret_cast<const struct sockaddr *>(&group->last_address()), sizeof(struct sockaddr_storage));
        if (ret != n) {
            metrics::inc(metrics::SEND_ERR_DOWNSTREAM);
            spdlog::error("[{}:{}] [Group: {}] Failed to send SRT packet",
                          print_addr(const_cast<struct sockaddr *>(reinterpret_cast<const struct sockaddr *>(&group->last_address()))),
                          port_no(const_cast<struct sockaddr *>(reinterpret_cast<const struct sockaddr *>(&group->last_address()))),
                          static_cast<void *>(group.get()));
        }
    }

    if (!failed_auth && is_srt_shutdown(buf, n) && group->is_established()) {
        time_t now = 0;
        get_seconds(&now);
        group->demote(now);
    }

    if (failed_auth) {
        spdlog::info("[Group: {}] Tearing down failed-auth group",
                     static_cast<void *>(group.get()));
        remove_group(group, metrics::GROUPS_REMOVED_AUTH);
    }
}

bool SRTHandler::forward_to_srt_server(connection::ConnectionGroupPtr group, const char *buffer, int length) {
    if (bridge_) {
        if (!group->downstream_id()) {
            do {
                ++next_downstream_;
            } while (!(next_downstream_ & 0xffff) || registry_.find_group_by_downstream(next_downstream_));
            registry_.set_downstream(group, next_downstream_);
        }
        if (bridge_->push(group->downstream_id(), buffer, length)) {
            metrics::inc(metrics::FORWARDED_PACKETS);
            metrics::inc(metrics::FORWARDED_BYTES, static_cast<uint64_t>(length));
        } else {
            metrics::inc(metrics::FORWARD_DROPPED);
        }
        return true;
    }
    if (!ensure_group_socket(group)) {
        return false;
    }

    int ret = send(group->srt_socket(), buffer, length, 0);
    if (ret == length) {
        metrics::inc(metrics::FORWARDED_PACKETS);
        metrics::inc(metrics::FORWARDED_BYTES, static_cast<uint64_t>(length));
        return true;
    }

    int err = errno;
    if (ret < 0 && is_transient_forward_error(err)) {
        metrics::inc(metrics::FORWARD_DROPPED);
        log_forward_drop(static_cast<void *>(group.get()), err);
        return true;
    }

    metrics::inc(metrics::FORWARD_ERRORS);
    if (ret < 0) {
        spdlog::error("[Group: {}] Failed to forward SRTLA packet ({}), terminating the group",
                      static_cast<void *>(group.get()), strerror(err));
    } else {
        spdlog::error("[Group: {}] Short send forwarding SRTLA packet ({} of {} bytes), terminating the group",
                      static_cast<void *>(group.get()), ret, length);
    }
    remove_group(group);
    return false;
}

bool SRTHandler::ensure_group_socket(connection::ConnectionGroupPtr group) {
    if (group->srt_socket() >= 0) {
        return true;
    }

    int sock = socket(srt_addr_.ss_family, SOCK_DGRAM | SOCK_NONBLOCK, 0);
    if (sock < 0) {
        spdlog::error("[Group: {}] Failed to create an SRT socket", static_cast<void *>(group.get()));
        remove_group(group);
        return false;
    }

    int bufsize = RECV_BUF_SIZE;
    if (setsockopt(sock, SOL_SOCKET, SO_RCVBUF, &bufsize, sizeof(bufsize)) != 0) {
        spdlog::error("failed to set receive buffer size ({})", bufsize);
        close(sock);
        remove_group(group);
        return false;
    }

    int sndbufsize = SEND_BUF_SIZE;
    if (setsockopt(sock, SOL_SOCKET, SO_SNDBUF, &sndbufsize, sizeof(sndbufsize)) != 0) {
        spdlog::error("failed to set send buffer size ({})", sndbufsize);
        close(sock);
        remove_group(group);
        return false;
    }

    int flags = fcntl(sock, F_GETFL, 0);
    if (flags == -1 || fcntl(sock, F_SETFL, flags | O_NONBLOCK) == -1) {
        spdlog::error("failed to set g->srt_sock non-blocking");
        close(sock);
        remove_group(group);
        return false;
    }

    int ret = -1;
    if (srt_addr_.ss_family == AF_INET) {
        ret = connect(sock, reinterpret_cast<const struct sockaddr *>(&srt_addr_), sizeof(struct sockaddr_in));
    } else if (srt_addr_.ss_family == AF_INET6) {
        ret = connect(sock, reinterpret_cast<const struct sockaddr *>(&srt_addr_), sizeof(struct sockaddr_in6));
    }

    if (ret != 0) {
        spdlog::error("[Group: {}] Failed to connect to SRT server: {}", static_cast<void *>(group.get()), strerror(errno));
        close(sock);
        remove_group(group);
        return false;
    }

    uint16_t local_port = utils::NetworkUtils::get_local_port(sock);
    spdlog::info("[Group: {}] Created SRT socket. Local Port: {}", static_cast<void *>(group.get()), local_port);

    if (utils::NetworkUtils::epoll_add(epoll_fd_, sock, EPOLLIN, group.get()) != 0) {
        spdlog::error("[Group: {}] Failed to add the SRT socket to the epoll", static_cast<void *>(group.get()));
        close(sock);
        remove_group(group);
        return false;
    }

    group->set_srt_socket(sock);
    group->set_epoll_fd(epoll_fd_);
    group->write_socket_info_file();
    return true;
}

void SRTHandler::remove_group(connection::ConnectionGroupPtr group, metrics::Counter reason) {
    metrics::inc(reason);
    registry_.remove_group(group);
}

}
