#pragma once

#include <functional>
#include <cstring>
#include <memory>
#include <string_view>
#include <unordered_map>
#include <utility>
#include <vector>

#include "connection_group.h"

namespace srtla::connection {

struct AddrKey {
    uint8_t b[18];
    bool operator==(const AddrKey &o) const { return std::memcmp(b, o.b, sizeof b) == 0; }
};

struct AddrKeyHash {
    size_t operator()(const AddrKey &k) const noexcept;
};

AddrKey addr_key(const struct sockaddr_storage &addr);
AddrKey ip_key(const struct sockaddr_storage &addr);

class ConnectionRegistry {
public:
    ConnectionRegistry() = default;

    static ConnectionRegistry &instance();

    void add_group(const ConnectionGroupPtr &group);
    void remove_group(const ConnectionGroupPtr &group);
    void add_connection(const ConnectionGroupPtr &group, const ConnectionPtr &conn);

    // Evicts the oldest group that registered but never forwarded real SRT data
    // (no connections, no traffic). Returns true if one was evicted. Used to
    // admit a legitimate registration when the table is full of ghost groups.
    bool evict_oldest_pending_group();

    ConnectionGroupPtr find_group_by_id(const char *id);
    ConnectionGroupPtr find_group_by_ptr(const ConnectionGroup *group);
    ConnectionGroupPtr find_group_by_downstream(uint32_t id);
    void set_downstream(const ConnectionGroupPtr &group, uint32_t id);
    std::size_t groups_from_ip(const struct sockaddr_storage &addr) const;
    std::size_t pending_count() const;
    void find_by_address(const struct sockaddr_storage *addr,
                         ConnectionGroupPtr &out_group,
                         ConnectionPtr &out_conn);

    std::vector<ConnectionGroupPtr> &groups() { return groups_; }
    const std::vector<ConnectionGroupPtr> &groups() const { return groups_; }

    void cleanup_inactive(time_t current_time,
                          const std::function<void(ConnectionPtr, time_t)> &keepalive_cb);

private:
    void unindex(const ConnectionGroupPtr &group);

    std::vector<ConnectionGroupPtr> groups_;
    std::unordered_map<AddrKey, std::pair<ConnectionGroupPtr, ConnectionPtr>, AddrKeyHash> by_addr_;
    std::unordered_map<std::string_view, ConnectionGroupPtr> by_id_;
    std::unordered_map<const ConnectionGroup *, ConnectionGroupPtr> by_ptr_;
    std::unordered_map<uint32_t, ConnectionGroupPtr> by_down_;
    std::unordered_map<AddrKey, std::size_t, AddrKeyHash> per_ip_;
};

} // namespace srtla::connection
