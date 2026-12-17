#include <arpa/inet.h>
#include <cassert>
#include <cstdio>
#include <cstring>
#include <iostream>
#include <string>
#include <sys/epoll.h>
#include <unistd.h>

#include "../connection/connection_registry.h"
#include "../protocol/srtla_ack.h"
#include "../receiver_config.h"
#include "bridge.h"
#include "cookie.h"
#include "key.h"

using namespace srtla;

namespace {

const char *kSigned = "dk_aabcdefghijklmnopqrstuvwxyz012345o7WvUhnLzxJFWxvlRHbc2A";

struct sockaddr_storage v4(const char *ip, uint16_t port) {
    struct sockaddr_storage ss {};
    auto *in = reinterpret_cast<struct sockaddr_in6 *>(&ss);
    in->sin6_family = AF_INET6;
    in->sin6_port = htons(port);
    std::string mapped = std::string("::ffff:") + ip;
    inet_pton(AF_INET6, mapped.c_str(), &in->sin6_addr);
    return ss;
}

int handshake(unsigned char *pkt, uint32_t version, uint32_t type, const std::string &sid) {
    std::memset(pkt, 0, 1500);
    pkt[0] = 0x80;
    uint32_t v = htonl(version), t = htonl(type), src = htonl(0x1234);
    std::memcpy(pkt + 16, &v, 4);
    std::memcpy(pkt + 36, &t, 4);
    std::memcpy(pkt + 40, &src, 4);
    int off = 64;
    unsigned char hsreq[16] = {0, 1, 0, 3};
    std::memcpy(pkt + off, hsreq, 16);
    off += 16;
    size_t words = (sid.size() + 3) / 4;
    pkt[off] = 0; pkt[off + 1] = 5; pkt[off + 2] = 0; pkt[off + 3] = static_cast<unsigned char>(words);
    off += 4;
    std::string padded = sid;
    padded.resize(words * 4, '\0');
    for (size_t w = 0; w < words * 4; w += 4)
        for (int b = 0; b < 4; b++) pkt[off + w + 3 - b] = static_cast<unsigned char>(padded[w + b]);
    return off + static_cast<int>(words * 4);
}

connection::ConnectionGroupPtr group(const struct sockaddr_storage &origin, char fill, time_t ts) {
    std::array<char, SRTLA_ID_LEN> id;
    id.fill(fill);
    return std::make_shared<connection::ConnectionGroup>(id, origin, ts);
}

}

int main() {
    char key[DOINK_KEY_MAX];
    assert(doink_key_from_streamid("publish:dk_0123456789abcdefghijklmnopqrstuvwxyz", key, sizeof key));
    assert(doink_streamid_ok("publish:dk_0123456789abcdefghijklmnopqrstuvwxyz"));
    assert(!doink_streamid_ok("read:dk_0123456789abcdefghijklmnopqrstuvwxyz"));
    assert(!doink_streamid_ok("publish:short"));

    char path[] = "/tmp/doink-key-XXXXXX";
    int fd = mkstemp(path);
    const char *hex = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f\n";
    assert(write(fd, hex, std::strlen(hex)) == static_cast<ssize_t>(std::strlen(hex)));
    close(fd);
    assert(doink_key_load(path) == 0);
    unlink(path);
    assert(doink_key_enabled());
    assert(doink_key_signed(kSigned));
    std::string tampered = kSigned;
    tampered[10] = 'X';
    assert(!doink_key_signed(tampered.c_str()));
    assert(doink_streamid_ok((std::string("publish:") + kSigned).c_str()));
    assert(doink_streamid_ok((std::string("#!::r=") + kSigned + ",m=publish").c_str()));
    assert(!doink_streamid_ok("publish:dk_0123456789abcdefghijklmnopqrstuvwxyz"));

    unsigned char pkt[1500];
    char sid[DOINK_SID_MAX];
    int n = handshake(pkt, 5, 0xFFFFFFFFu, std::string("publish:") + kSigned);
    assert(doink_hs_streamid(pkt, n, sid, sizeof sid) == 1);
    assert(std::string(sid) == std::string("publish:") + kSigned);
    assert(doink_streamid_ok(sid));
    n = handshake(pkt, 5, 1, "x");
    assert(doink_hs_streamid(pkt, n, sid, sizeof sid) == -1);
    n = handshake(pkt, 4, 0xFFFFFFFFu, "x");
    assert(doink_hs_streamid(pkt, n, sid, sizeof sid) == 0);
    n = handshake(pkt, 5, 0xFFFFFFFFu, "publish:x");
    assert(doink_hs_streamid(pkt, n - 4, sid, sizeof sid) == 0);
    unsigned char reject[64];
    assert(doink_hs_reject(pkt, n, reject, 1403) == 64);
    assert(reject[36] == 0 && reject[37] == 0 && reject[38] == 0x09 && reject[39] == 0x63);
    assert(std::memcmp(reject + 12, pkt + 40, 4) == 0);

    doink::cookie_init();
    char client[SRTLA_ID_LEN / 2];
    std::memset(client, 7, sizeof client);
    char id[SRTLA_ID_LEN];
    std::memcpy(id, client, sizeof client);
    doink::cookie_make(client, 1000, id + SRTLA_ID_LEN / 2);
    assert(doink::cookie_valid(id, 1000));
    assert(doink::cookie_valid(id, 1030));
    assert(!doink::cookie_valid(id, 1031));
    assert(!doink::cookie_valid(id, 999));
    id[0] ^= 1;
    assert(!doink::cookie_valid(id, 1000));

    connection::ConnectionRegistry registry;
    auto a = group(v4("10.0.0.1", 1000), 'a', 100);
    auto b = group(v4("10.0.0.1", 2000), 'b', 101);
    auto c = group(v4("10.0.0.2", 1000), 'c', 102);
    registry.add_group(a);
    registry.add_group(b);
    registry.add_group(c);
    assert(registry.groups_from_ip(v4("10.0.0.1", 9)) == 2);
    assert(registry.groups_from_ip(v4("10.0.0.2", 9)) == 1);
    assert(registry.find_group_by_id(a->id().data()) == a);
    assert(registry.find_group_by_ptr(b.get()) == b);

    auto conn = std::make_shared<connection::Connection>(v4("10.0.0.9", 5000), 100);
    registry.add_connection(a, conn);
    connection::ConnectionGroupPtr found_group;
    connection::ConnectionPtr found_conn;
    registry.find_by_address(&conn->address(), found_group, found_conn);
    assert(found_group == a && found_conn == conn);
    auto other = v4("10.0.0.9", 5001);
    registry.find_by_address(&other, found_group, found_conn);
    assert(!found_group && !found_conn);

    a->set_key_ok();
    assert(registry.pending_count() == 3);
    assert(registry.evict_oldest_pending_group());
    assert(!registry.find_group_by_ptr(b.get()));
    assert(registry.groups_from_ip(v4("10.0.0.1", 9)) == 1);

    c->mark_established();
    limits.pending_lifetime = 10;
    registry.cleanup_inactive(109, nullptr);
    assert(registry.find_group_by_ptr(a.get()) == a);
    registry.cleanup_inactive(115, nullptr);
    assert(!registry.find_group_by_ptr(a.get()));
    registry.find_by_address(&conn->address(), found_group, found_conn);
    assert(!found_group);
    assert(registry.find_group_by_ptr(c.get()) == c);

    registry.remove_group(c);
    assert(registry.groups().empty());
    assert(registry.groups_from_ip(v4("10.0.0.2", 9)) == 0);

    doink::Bridge bridge;
    int ep = epoll_create1(0);
    assert(bridge.start(ep, &bridge));
    struct sockaddr_in sa;
    doink::Bridge::addr_of(0x12345, sa);
    assert(doink::Bridge::id_of(reinterpret_cast<struct sockaddr *>(&sa)) == 0x12345);
    char wire[40];
    for (int i = 0; i < 40; i++) wire[i] = static_cast<char>(i);
    assert(bridge.push(0x12345, wire, 40));
    char hdr[16], body[64];
    struct iovec iov[2] = {{hdr, 16}, {body, 64}};
    struct sockaddr_storage from {};
    assert(bridge.to_srt(reinterpret_cast<struct sockaddr *>(&from), iov, 2, 10) == 40);
    assert(doink::Bridge::id_of(reinterpret_cast<struct sockaddr *>(&from)) == 0x12345);
    assert(hdr[15] == 15 && body[0] == 16 && body[23] == 39);
    assert(bridge.to_srt(reinterpret_cast<struct sockaddr *>(&from), iov, 2, 10) == 0);
    assert(bridge.from_srt(reinterpret_cast<struct sockaddr *>(&sa), iov, 2) == 80);
    auto &out = bridge.take();
    assert(out.size() == 1 && out[0].id == 0x12345 && out[0].len == 80 && out[0].data[16] == 16);
    assert(bridge.take().empty());
    close(ep);

    char doink_id[SRTLA_ID_LEN] = "doink-srtla/1";
    assert(protocol::is_doink_group_id(doink_id));
    doink_id[12] = '2';
    assert(!protocol::is_doink_group_id(doink_id));
    uint32_t log[RECV_ACK_INT];
    for (uint32_t i = 0; i < RECV_ACK_INT; i++) log[i] = htobe32(100 + i);
    srtla_ack_pkt ack {};
    assert(protocol::build_srtla_ack(ack, log, 2) == 32);
    assert(be32toh(ack.type) == SRTLA_TYPE_ACK << 16);
    assert(be32toh(ack.acks[0]) == 100 && be32toh(ack.acks[1]) == 101 && be32toh(ack.acks[6]) == 101);
    assert(protocol::build_srtla_ack(ack, log, RECV_ACK_INT) == 44);
    assert(be32toh(ack.acks[9]) == 109);

    std::cout << "test_doink: ok" << std::endl;
    return 0;
}
