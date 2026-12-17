#pragma once

#include <cerrno>

namespace srtla::protocol {

inline bool is_transient_forward_error(int err) {
    switch (err) {
    case EAGAIN:
#if defined(EWOULDBLOCK) && EWOULDBLOCK != EAGAIN
    case EWOULDBLOCK:
#endif
    case ENOBUFS:
    case EINTR:
        return true;
    default:
        return false;
    }
}

}
