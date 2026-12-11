#include "connection_registry.h"

#include <algorithm>
#include <functional>

#include <spdlog/spdlog.h>

#include "../metrics/prometheus.h"
#include "../receiver_config.h"
#include "../utils/network_utils.h"


extern "C" {
#include "../common.h"
}
namespace srtla::connection {

using srtla::utils::NetworkUtils;

namespace {

bool is_v4_mapped(const uint8_t *a) {
    static const uint8_t prefix[12] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff};
    return std::memcmp(a, prefix, sizeof prefix) == 0;
}

bool conn_timed_out(const ConnectionPtr &conn, time_t ts) {
    return (conn->last_received() + CONN_TIMEOUT) < ts;
}

} // namespace

size_t AddrKeyHash::operator()(const AddrKey &k) const noexcept {
    return std::hash<std::string_view>{}(std::string_view(reinterpret_cast<const char *>(k.b), sizeof k.b));
}

AddrKey addr_key(const struct sockaddr_storage &addr) {
    AddrKey k {};
    if (addr.ss_family == AF_INET6) {
        auto *in6 = reinterpret_cast<const struct sockaddr_in6 *>(&addr);
        std::memcpy(k.b, &in6->sin6_addr, 16);
        std::memcpy(k.b + 16, &in6->sin6_port, 2);
    } else if (addr.ss_family == AF_INET) {
        auto *in = reinterpret_cast<const struct sockaddr_in *>(&addr);
        k.b[10] = 0xff;
        k.b[11] = 0xff;
        std::memcpy(k.b + 12, &in->sin_addr, 4);
        std::memcpy(k.b + 16, &in->sin_port, 2);
    }
    return k;
}

AddrKey ip_key(const struct sockaddr_storage &addr) {
    AddrKey k = addr_key(addr);
    k.b[16] = 0;
    k.b[17] = 0;
    if (!is_v4_mapped(k.b)) {
        std::memset(k.b + 8, 0, 8);
    }
    return k;
}

ConnectionRegistry &ConnectionRegistry::instance() {
    static ConnectionRegistry registry;
    return registry;
}

void ConnectionRegistry::add_group(const ConnectionGroupPtr &group) {
    groups_.push_back(group);
    by_id_[std::string_view(group->id().data(), SRTLA_ID_LEN)] = group;
    by_ptr_[group.get()] = group;
    per_ip_[ip_key(group->origin())]++;
    for (auto &conn : group->connections()) {
        by_addr_[addr_key(conn->address())] = {group, conn};
    }
}

void ConnectionRegistry::unindex(const ConnectionGroupPtr &group) {
    for (auto &conn : group->connections()) {
        auto it = by_addr_.find(addr_key(conn->address()));
        if (it != by_addr_.end() && it->second.first == group) {
            by_addr_.erase(it);
        }
    }
    by_id_.erase(std::string_view(group->id().data(), SRTLA_ID_LEN));
    by_ptr_.erase(group.get());
    if (group->downstream_id()) {
        by_down_.erase(group->downstream_id());
    }
    auto ip = per_ip_.find(ip_key(group->origin()));
    if (ip != per_ip_.end() && --ip->second == 0) {
        per_ip_.erase(ip);
    }
}

void ConnectionRegistry::remove_group(const ConnectionGroupPtr &group) {
    if (by_ptr_.find(group.get()) == by_ptr_.end()) {
        return;
    }
    unindex(group);
    groups_.erase(std::remove(groups_.begin(), groups_.end(), group), groups_.end());
}

void ConnectionRegistry::add_connection(const ConnectionGroupPtr &group, const ConnectionPtr &conn) {
    group->add_connection(conn);
    if (by_ptr_.count(group.get())) {
        by_addr_[addr_key(conn->address())] = {group, conn};
    }
}

ConnectionGroupPtr ConnectionRegistry::find_group_by_ptr(const ConnectionGroup *group) {
    auto it = by_ptr_.find(group);
    return it == by_ptr_.end() ? nullptr : it->second;
}

ConnectionGroupPtr ConnectionRegistry::find_group_by_downstream(uint32_t id) {
    auto it = by_down_.find(id);
    return it == by_down_.end() ? nullptr : it->second;
}

void ConnectionRegistry::set_downstream(const ConnectionGroupPtr &group, uint32_t id) {
    group->set_downstream_id(id);
    if (by_ptr_.count(group.get())) {
        by_down_[id] = group;
    }
}

std::size_t ConnectionRegistry::groups_from_ip(const struct sockaddr_storage &addr) const {
    auto it = per_ip_.find(ip_key(addr));
    return it == per_ip_.end() ? 0 : it->second;
}

std::size_t ConnectionRegistry::pending_count() const {
    std::size_t n = 0;
    for (const auto &group : groups_) {
        n += group->is_established() ? 0 : 1;
    }
    return n;
}

bool ConnectionRegistry::evict_oldest_pending_group() {
    ConnectionGroupPtr oldest;
    for (auto &group : groups_) {
        if (group->is_established()) {
            continue;
        }
        if (!oldest || (oldest->key_ok() && !group->key_ok()) ||
            (oldest->key_ok() == group->key_ok() && group->created_at() < oldest->created_at())) {
            oldest = group;
        }
    }

    if (!oldest) {
        return false;
    }

    metrics::inc(metrics::GROUPS_REMOVED_EVICTED);
    spdlog::warn("[Group: {}] Evicting pending group to admit new registration (group table full)",
                 static_cast<void *>(oldest.get()));
    remove_group(oldest);
    return true;
}

ConnectionGroupPtr ConnectionRegistry::find_group_by_id(const char *id) {
    auto it = by_id_.find(std::string_view(id, SRTLA_ID_LEN));
    return it == by_id_.end() ? nullptr : it->second;
}

void ConnectionRegistry::find_by_address(const struct sockaddr_storage *addr,
                                         ConnectionGroupPtr &out_group,
                                         ConnectionPtr &out_conn) {
    auto it = by_addr_.find(addr_key(*addr));
    if (it != by_addr_.end()) {
        out_group = it->second.first;
        out_conn = it->second.second;
        return;
    }

    out_group.reset();
    out_conn.reset();
}

void ConnectionRegistry::cleanup_inactive(time_t current_time,
                                          const std::function<void(ConnectionPtr, time_t)> &keepalive_cb) {
    static time_t last_run = 0;
    if ((last_run + CLEANUP_PERIOD) > current_time) {
        return;
    }
    last_run = current_time;

    if (groups_.empty()) {
        return;
    }

    spdlog::debug("Starting a cleanup run...");

    std::size_t total_groups = groups_.size();
    std::size_t total_connections = 0;
    std::size_t removed_groups = 0;
    std::size_t removed_connections = 0;

    for (auto group_it = groups_.begin(); group_it != groups_.end();) {
        auto group = *group_it;
        std::size_t before_conns = group->connections().size();
        total_connections += before_conns;

        auto &connections = group->connections();
        for (auto conn_it = connections.begin(); conn_it != connections.end();) {
            auto conn = *conn_it;

            if (conn->recovery_start() > 0) {
                if (conn->last_received() > conn->recovery_start()) {
                    if ((current_time - conn->recovery_start()) > RECOVERY_CHANCE_PERIOD) {
                        spdlog::info("[{}:{}] [Group: {}] Connection recovery completed",
                                     print_addr(const_cast<struct sockaddr *>(reinterpret_cast<const struct sockaddr *>(&conn->address()))),
                                     port_no(const_cast<struct sockaddr *>(reinterpret_cast<const struct sockaddr *>(&conn->address()))),
                                     static_cast<void *>(group.get()));
                        metrics::inc(metrics::RECOVERY_COMPLETED);
                        conn->set_recovery_start(0);
                    }
                } else if ((conn->recovery_start() + RECOVERY_CHANCE_PERIOD) < current_time) {
                    spdlog::info("[{}:{}] [Group: {}] Connection recovery failed",
                                 print_addr(const_cast<struct sockaddr *>(reinterpret_cast<const struct sockaddr *>(&conn->address()))),
                                 port_no(const_cast<struct sockaddr *>(reinterpret_cast<const struct sockaddr *>(&conn->address()))),
                                 static_cast<void *>(group.get()));
                    metrics::inc(metrics::RECOVERY_FAILED);
                    conn->set_recovery_start(0);
                }
            }

            if (conn_timed_out(conn, current_time)) {
                auto indexed = by_addr_.find(addr_key(conn->address()));
                if (indexed != by_addr_.end() && indexed->second.second == conn) {
                    by_addr_.erase(indexed);
                }
                conn_it = connections.erase(conn_it);
                removed_connections++;
                metrics::inc(metrics::CONNECTIONS_REMOVED);
                spdlog::info("[{}:{}] [Group: {}] Connection removed (timed out)",
                             print_addr(const_cast<struct sockaddr *>(reinterpret_cast<const struct sockaddr *>(&conn->address()))),
                             port_no(const_cast<struct sockaddr *>(reinterpret_cast<const struct sockaddr *>(&conn->address()))),
                             static_cast<void *>(group.get()));
            } else {
                  if (keepalive_cb && (conn->last_received() + KEEPALIVE_PERIOD) < current_time) {
                    keepalive_cb(conn, current_time);
                }
                ++conn_it;
            }
        }

        time_t empty_timeout = group->is_established() ? GROUP_TIMEOUT : PENDING_GROUP_TIMEOUT;
        bool expired = !group->is_established() && limits.pending_lifetime > 0 &&
                       (group->created_at() + limits.pending_lifetime) < current_time;
        if (expired || (connections.empty() && (group->created_at() + empty_timeout) < current_time)) {
            unindex(group);
            group_it = groups_.erase(group_it);
            removed_groups++;
            metrics::inc(expired ? metrics::GROUPS_REMOVED_PENDING : metrics::GROUPS_REMOVED_IDLE);
            spdlog::info("[Group: {}] Group removed ({})", static_cast<void *>(group.get()),
                         expired ? "never accepted" : "no connections");
        } else {
            if (before_conns != connections.size()) {
                group->write_socket_info_file();
            }
            ++group_it;
        }
    }

    spdlog::debug("Clean up run ended. Counted {} groups and {} connections. Removed {} groups and {} connections",
                  total_groups, total_connections, removed_groups, removed_connections);
}

} // namespace srtla::connection
