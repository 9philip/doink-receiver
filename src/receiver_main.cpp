#include <arpa/inet.h>
#include <fcntl.h>
#include <sys/epoll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <argparse/argparse.hpp>
#include <spdlog/spdlog.h>

#include <csignal>
#include <iostream>
#include <stdexcept>
#include <string>

#include "connection/connection_registry.h"
#include "doink/bridge.h"
#include "doink/cookie.h"
#include "doink/key.h"
#include "doink/link_stats.h"
#include "doink/srt_server.h"
#include "metrics/prometheus.h"
#include "protocol/srt_handler.h"
#include "protocol/srtla_handler.h"
#include "quality/load_balancer.h"
#include "quality/metrics_collector.h"
#include "quality/quality_evaluator.h"
#include "receiver_config.h"
#include "utils/auth_rate_limiter.h"
#include "utils/network_utils.h"

extern "C" {
#include "common.h"
}

namespace {

constexpr int MAX_EPOLL_EVENTS = 10;

void set_socket_buffers(int socket_fd) {
  int bufsize = RECV_BUF_SIZE;
  if (setsockopt(socket_fd, SOL_SOCKET, SO_RCVBUF, &bufsize, sizeof(bufsize)) !=
      0) {
    spdlog::error("failed to set receive buffer size ({})", bufsize);
    throw std::runtime_error("Failed to set receive buffer size");
  }

  bufsize = SEND_BUF_SIZE;
  if (setsockopt(socket_fd, SOL_SOCKET, SO_SNDBUF, &bufsize, sizeof(bufsize)) !=
      0) {
    spdlog::error("failed to set send buffer size ({})", bufsize);
    throw std::runtime_error("Failed to set send buffer size");
  }
}

} // namespace

int main(int argc, char **argv) {
  argparse::ArgumentParser args("srtla_rec", VERSION);
  args.add_argument("--srtla_port")
      .help("Port to bind the SRTLA socket to")
      .default_value(static_cast<uint16_t>(5000))
      .scan<'d', uint16_t>();
  args.add_argument("--srt_hostname")
      .help("Hostname of the downstream SRT server")
      .default_value(std::string{"127.0.0.1"});
  args.add_argument("--srt_port")
      .help("Port of the downstream SRT server")
      .default_value(static_cast<uint16_t>(4001))
      .scan<'d', uint16_t>();
  args.add_argument("--srt_listen")
      .help("Run the SRT server in this process, taking direct SRT on host:port and SRTLA groups without a socket hop")
      .default_value(std::string{});
  args.add_argument("--link_stats")
      .help("With --srt_listen, write per-link stats of each SRTLA stream to this JSON file every 2 seconds")
      .default_value(std::string{});
  args.add_argument("--metrics_port")
      .help("Port to serve Prometheus metrics on over HTTP (0 disables)")
      .default_value(static_cast<uint16_t>(0))
      .scan<'d', uint16_t>();
  args.add_argument("--metrics_bind")
      .help("Numeric address the metrics endpoint binds to (:: for every interface)")
      .default_value(std::string{"127.0.0.1"});
  args.add_argument("--metrics_detail")
      .help("Also export per-connection metrics (one series set per client address)")
      .default_value(false)
      .implicit_value(true);
  args.add_argument("--key_secret_file")
      .help("Hex secret that signs publish keys; refuse unsigned keys when set")
      .default_value(std::string{});
  args.add_argument("--max_pending_groups")
      .help("Groups waiting for the SRT server to accept them")
      .default_value(1000)
      .scan<'d', int>();
  args.add_argument("--max_groups_per_ip")
      .help("Groups one source address (IPv6 /64) may hold, 0 for no limit")
      .default_value(0)
      .scan<'d', int>();
  args.add_argument("--pending_lifetime")
      .help("Seconds a group may wait for the SRT server to accept it, 0 for no limit")
      .default_value(10)
      .scan<'d', int>();
  args.add_argument("--log_level")
      .help("Set logging level (trace, debug, info, warn, error, critical)")
      .default_value(std::string{"info"});

  try {
    args.parse_args(argc, argv);
  } catch (const std::runtime_error &err) {
    std::cerr << err.what() << std::endl;
    std::cerr << args;
    std::exit(1);
  }

  const uint16_t srtla_port = args.get<uint16_t>("--srtla_port");
  const std::string srt_hostname = args.get<std::string>("--srt_hostname");
  const std::string srt_port = std::to_string(args.get<uint16_t>("--srt_port"));
  const std::string log_level = args.get<std::string>("--log_level");
  const uint16_t metrics_port = args.get<uint16_t>("--metrics_port");
  const std::string metrics_bind = args.get<std::string>("--metrics_bind");
  const bool metrics_detail = args.get<bool>("--metrics_detail");
  const std::string key_secret_file = args.get<std::string>("--key_secret_file");
  const std::string srt_listen = args.get<std::string>("--srt_listen");
  const std::string link_stats = args.get<std::string>("--link_stats");
  srtla::limits.max_pending_groups = args.get<int>("--max_pending_groups");
  srtla::limits.max_groups_per_ip = args.get<int>("--max_groups_per_ip");
  srtla::limits.pending_lifetime = args.get<int>("--pending_lifetime");
  if (!key_secret_file.empty() && doink_key_load(key_secret_file.c_str()) != 0) {
    std::cerr << "cannot read --key_secret_file" << std::endl;
    std::exit(1);
  }
  doink::cookie_init();

  if (log_level == "trace") {
    spdlog::set_level(spdlog::level::trace);
  } else if (log_level == "debug") {
    spdlog::set_level(spdlog::level::debug);
  } else if (log_level == "info") {
    spdlog::set_level(spdlog::level::info);
  } else if (log_level == "warn") {
    spdlog::set_level(spdlog::level::warn);
  } else if (log_level == "error") {
    spdlog::set_level(spdlog::level::err);
  } else if (log_level == "critical") {
    spdlog::set_level(spdlog::level::critical);
  } else {
    spdlog::warn("Invalid log level '{}' specified, using 'info' as default",
                 log_level);
    spdlog::set_level(spdlog::level::info);
  }

  struct sockaddr_storage srt_addr {};
  if (srt_listen.empty() &&
      srtla::utils::NetworkUtils::resolve_srt_address(
          srt_hostname.c_str(), srt_port.c_str(), &srt_addr, RECV_BUF_SIZE,
          SEND_BUF_SIZE) < 0) {
    return EXIT_FAILURE;
  }

  int epoll_fd = epoll_create1(0);
  if (epoll_fd < 0) {
    spdlog::critical("epoll creation failed");
    return EXIT_FAILURE;
  }

  // Dual-stack where the kernel has IPv6; IPv4 alone where it does not.
  bool dual_stack = true;
  int srtla_sock = socket(AF_INET6, SOCK_DGRAM, 0);
  if (srtla_sock < 0 && errno == EAFNOSUPPORT) {
    dual_stack = false;
    srtla_sock = socket(AF_INET, SOCK_DGRAM, 0);
  }
  if (srtla_sock < 0) {
    spdlog::critical("SRTLA socket creation failed");
    return EXIT_FAILURE;
  }

  int v6only = 0;
  if (dual_stack && setsockopt(srtla_sock, IPPROTO_IPV6, IPV6_V6ONLY, &v6only,
                               sizeof(v6only)) < 0) {
    spdlog::critical("Failed to set IPV6_V6ONLY option");
    return EXIT_FAILURE;
  }

  try {
    set_socket_buffers(srtla_sock);
  } catch (const std::exception &) {
    return EXIT_FAILURE;
  }

  int flags = fcntl(srtla_sock, F_GETFL, 0);
  if (flags == -1 || fcntl(srtla_sock, F_SETFL, flags | O_NONBLOCK) == -1) {
    spdlog::error("failed to set srtla_sock non-blocking");
    return EXIT_FAILURE;
  }

  struct sockaddr_in6 listen_addr {};
  listen_addr.sin6_family = AF_INET6;
  listen_addr.sin6_addr = in6addr_any;
  listen_addr.sin6_port = htons(srtla_port);
  struct sockaddr_in listen_addr4 {};
  listen_addr4.sin_family = AF_INET;
  listen_addr4.sin_addr.s_addr = htonl(INADDR_ANY);
  listen_addr4.sin_port = htons(srtla_port);
  int bound = dual_stack
                  ? bind(srtla_sock, reinterpret_cast<const struct sockaddr *>(&listen_addr), sizeof(listen_addr))
                  : bind(srtla_sock, reinterpret_cast<const struct sockaddr *>(&listen_addr4), sizeof(listen_addr4));
  if (bound < 0) {
    spdlog::critical("SRTLA socket bind failed");
    return EXIT_FAILURE;
  }

  if (srtla::utils::NetworkUtils::epoll_add(epoll_fd, srtla_sock, EPOLLIN,
                                            nullptr) != 0) {
    spdlog::critical("Failed to add the SRTLA sock to the epoll");
    return EXIT_FAILURE;
  }

  doink::Bridge bridge;
  doink::Bridge *in_process = nullptr;
  if (!srt_listen.empty()) {
    signal(SIGPIPE, SIG_IGN);
    if (!bridge.start(epoll_fd, &bridge) ||
        doink_srt_start(srt_listen.c_str(), bridge.udp_fd()) != 0) {
      spdlog::critical("Failed to start the in-process SRT server");
      return EXIT_FAILURE;
    }
    in_process = &bridge;
  }

  srtla::connection::ConnectionRegistry registry;
  srtla::quality::MetricsCollector metrics_collector;
  srtla::utils::AuthRateLimiter rate_limiter;
  srtla::protocol::SRTHandler srt_handler(srtla_sock, srt_addr, epoll_fd,
                                          registry, rate_limiter, in_process);
  srtla::protocol::SRTLAHandler srtla_handler(srtla_sock, registry, srt_handler,
                                              metrics_collector, rate_limiter);
  srtla::quality::QualityEvaluator quality_evaluator;
  srtla::quality::LoadBalancer load_balancer;
  srtla::metrics::Exporter metrics_exporter(registry, rate_limiter);
  metrics_exporter.start(metrics_bind, metrics_port, epoll_fd, metrics_detail);

  spdlog::info("srtla_rec is now running");

  const auto keepalive_callback =
      [&srtla_handler](const srtla::connection::ConnectionPtr &conn,
                       time_t ts) { srtla_handler.send_keepalive(conn, ts); };

  time_t link_stats_at = 0;
  while (true) {
    struct epoll_event events[MAX_EPOLL_EVENTS];
    int eventcnt = epoll_wait(epoll_fd, events, MAX_EPOLL_EVENTS, 1000);

    time_t ts = 0;
    if (get_seconds(&ts) != 0) {
      spdlog::error("Failed to get the current time");
      continue;
    }

    std::size_t group_cnt;
    for (int i = 0; i < eventcnt; i++) {
      // Snapshot the current group count before processing. Both
      // srtla_handler.process_packet() and srt_handler.handle_srt_data() may
      // remove ConnectionGroup instances via registry operations (e.g.,
      // registry.find_group_by_id() returning nullptr after removal). If the
      // group count shrinks, events[i].data.ptr pointers from subsequent
      // iterations may reference freed memory. We detect this by comparing
      // registry.groups().size() with group_cnt and break early to avoid
      // iterator/pointer invalidation.
      group_cnt = registry.groups().size();
      if (events[i].data.ptr == nullptr) {
        srtla_handler.process_packets(ts);
      } else if (events[i].data.ptr == &metrics_exporter) {
        metrics_exporter.handle_event();
      } else if (events[i].data.ptr == &bridge) {
        srt_handler.handle_bridge();
      } else {
        auto raw_group = static_cast<srtla::connection::ConnectionGroup *>(
            events[i].data.ptr);
        auto shared_group = registry.find_group_by_ptr(raw_group);
        if (shared_group) {
          srt_handler.handle_srt_data(shared_group);
        }
      }

      if (registry.groups().size() < group_cnt) {
        break;
      }
    }

    registry.cleanup_inactive(ts, keepalive_callback);
    rate_limiter.cleanup(ts);
    if (in_process && !link_stats.empty() && ts - link_stats_at >= 2) {
      link_stats_at = ts;
      doink::write_link_stats(link_stats.c_str(), registry, ts);
    }
    for (auto &group : registry.groups()) {
      quality_evaluator.evaluate_group(group, ts);
      load_balancer.adjust_weights(group, ts);
    }
  }

  return 0;
}
