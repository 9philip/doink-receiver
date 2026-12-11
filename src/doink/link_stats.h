#pragma once

#include <ctime>

#include "../connection/connection_registry.h"

namespace doink {

void write_link_stats(const char *path, const srtla::connection::ConnectionRegistry &registry, time_t now);

} // namespace doink
