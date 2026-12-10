#include "cookie.h"

#include <cstring>

#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/rand.h>

extern "C" {
#include "../common.h"
}

namespace doink {

namespace {

constexpr int kHalf = SRTLA_ID_LEN / 2;
constexpr uint32_t kMaxAge = 30;
unsigned char salt[32];

void mac(const char *client_half, const unsigned char *stamp, unsigned char *out) {
    unsigned char msg[kHalf + 4];
    std::memcpy(msg, client_half, kHalf);
    std::memcpy(msg + kHalf, stamp, 4);
    unsigned int len = 0;
    HMAC(EVP_sha256(), salt, sizeof salt, msg, sizeof msg, out, &len);
}

} // namespace

void cookie_init() {
    RAND_bytes(salt, sizeof salt);
}

void cookie_make(const char *client_half, uint32_t now, char *server_half) {
    std::memset(server_half, 0, kHalf);
    unsigned char stamp[4] = {static_cast<unsigned char>(now >> 24), static_cast<unsigned char>(now >> 16),
                              static_cast<unsigned char>(now >> 8), static_cast<unsigned char>(now)};
    std::memcpy(server_half, stamp, 4);
    mac(client_half, stamp, reinterpret_cast<unsigned char *>(server_half) + 4);
}

bool cookie_valid(const char *id, uint32_t now) {
    const unsigned char *stamp = reinterpret_cast<const unsigned char *>(id) + kHalf;
    uint32_t t = static_cast<uint32_t>(stamp[0]) << 24 | static_cast<uint32_t>(stamp[1]) << 16 |
                 static_cast<uint32_t>(stamp[2]) << 8 | stamp[3];
    if (t > now || now - t > kMaxAge) {
        return false;
    }
    unsigned char want[32];
    mac(id, stamp, want);
    return CRYPTO_memcmp(want, stamp + 4, sizeof want) == 0;
}

} // namespace doink
