#include <cassert>
#include <cerrno>
#include <iostream>

#include "forward_policy.h"

using srtla::protocol::is_transient_forward_error;

int main() {
    assert(is_transient_forward_error(EAGAIN));
    assert(is_transient_forward_error(EWOULDBLOCK));
    assert(is_transient_forward_error(ENOBUFS));
    assert(is_transient_forward_error(EINTR));

    assert(!is_transient_forward_error(ECONNREFUSED));
    assert(!is_transient_forward_error(EBADF));
    assert(!is_transient_forward_error(ENOTCONN));
    assert(!is_transient_forward_error(EMSGSIZE));
    assert(!is_transient_forward_error(0));

    std::cout << "test_forward_policy: OK\n";
    return 0;
}
