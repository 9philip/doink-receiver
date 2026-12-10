#pragma once

#include <cstdint>

namespace doink {

void cookie_init();
void cookie_make(const char *client_half, uint32_t now, char *server_half);
bool cookie_valid(const char *id, uint32_t now);

} // namespace doink
