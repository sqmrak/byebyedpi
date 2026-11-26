#include "../daemon/bye_iface.h"
#include "check.h"

#include <errno.h>

int main(void) {
    /* a bad request is refused before the kernel sees it, on every platform */
    errno = 0;
    CHECK(bye_iface_delegate(-1, "en0") == -1 && errno == EINVAL);
    CHECK(bye_iface_delegate(3, NULL) == -1 && errno == EINVAL);
    CHECK(bye_iface_delegate(3, "") == -1 && errno == EINVAL);
    CHECK(bye_iface_delegate(3, "0123456789abcdef") == -1 && errno == EINVAL);
    /* the longest name that fits is passed on, a host kernel has no such option */
    errno = 0;
    CHECK(bye_iface_delegate(-1, "0123456789abcde") == -1 && errno == EINVAL);
    if (!failed) puts("test_iface_delegate ok");
    return failed;
}
