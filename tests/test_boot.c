#include "bye_boot.h"

#include "check.h"

int main(void) {
    /* the notification ends the wait whatever the uptime */
    CHECK(bye_boot_ready(1, 5 * 1000));
    CHECK(bye_boot_ready(1, 0));
    /* nothing seen and the system still young */
    CHECK(!bye_boot_ready(0, 0));
    CHECK(!bye_boot_ready(0, BYE_BOOT_SETTLE_MS - 1));
    /* a firmware without the notification, and a daemon restarted long after the boot */
    CHECK(bye_boot_ready(0, BYE_BOOT_SETTLE_MS));
    CHECK(bye_boot_ready(0, (int64_t)86400 * 1000));
    /* an unreadable boot time must not hold the tunnel forever */
    CHECK(bye_boot_ready(0, -1));

    bye_boot_t boot;
    bye_boot_open(&boot);
    CHECK(boot.fd == -1);
    CHECK(bye_boot_settled(&boot));
    bye_boot_close(&boot);
    if (!failed) puts("test_boot ok");
    return failed;
}
