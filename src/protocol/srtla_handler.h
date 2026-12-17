#pragma once

#include "srt_handler.h"
#include "../connection/connection_registry.h"
#include "../quality/metrics_collector.h"
#include "../utils/auth_rate_limiter.h"
#include "../utils/nak_dedup.h"

namespace srtla::protocol {

inline constexpr int RECV_BATCH_SIZE = 64;

class SRTLAHandler {
public:
    SRTLAHandler(int srtla_socket,
                 connection::ConnectionRegistry &registry,
                 SRTHandler &srt_handler,
                 quality::MetricsCollector &metrics_collector,
                 utils::AuthRateLimiter &rate_limiter);

    int process_packets(time_t ts);
    void send_keepalive(const connection::ConnectionPtr &conn, time_t ts);
    void flush_acks();

private:
    void process_single_packet(const char *buf, int len,
                               const struct sockaddr_storage *addr, time_t ts);

    int register_group(const struct sockaddr_storage *addr, const char *buffer, time_t ts);
    int register_connection(const struct sockaddr_storage *addr, const char *buffer, time_t ts);
    connection::ConnectionGroupPtr admit_group(const struct sockaddr_storage *addr, const char *id, time_t ts);
    void register_packet(connection::ConnectionGroupPtr group,
                         const connection::ConnectionPtr &conn,
                         int32_t sn);
    void send_ack(const connection::ConnectionGroupPtr &group, const connection::ConnectionPtr &conn,
                  uint64_t now_ms);

    void handle_keepalive(connection::ConnectionGroupPtr group,
                          const connection::ConnectionPtr &conn,
                          const struct sockaddr_storage *addr,
                          const char *buffer,
                          int length);

    void update_rtt_history(ConnectionStats &stats, uint32_t rtt);
    void update_connection_telemetry(const connection::ConnectionPtr &conn,
                                     const connection_info_t &info,
                                     time_t current_time);

    int srtla_socket_;
    connection::ConnectionRegistry &registry_;
    SRTHandler &srt_handler_;
    quality::MetricsCollector &metrics_;
    utils::AuthRateLimiter &rate_limiter_;
};

}
