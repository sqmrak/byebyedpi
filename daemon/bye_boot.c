#include "bye_boot.h"

#include <string.h>

int bye_boot_ready(int notified, int64_t uptime_ms) {
    if (notified) return 1;
    return uptime_ms < 0 || uptime_ms >= BYE_BOOT_SETTLE_MS;
}

#if defined(__APPLE__)

#include <fcntl.h>
#include <notify.h>
#include <sys/sysctl.h>
#include <sys/time.h>
#include <unistd.h>

int64_t bye_boot_uptime_ms(void) {
    int mib[2] = { CTL_KERN, KERN_BOOTTIME };
    struct timeval boot;
    size_t len = sizeof boot;
    struct timeval now;
    if (sysctl(mib, 2, &boot, &len, NULL, 0) != 0 || len != sizeof boot || boot.tv_sec == 0) return -1;
    if (gettimeofday(&now, NULL) != 0) return -1;
    int64_t ms = ((int64_t)now.tv_sec - boot.tv_sec) * 1000 + ((int64_t)now.tv_usec - boot.tv_usec) / 1000;
    return ms < 0 ? -1 : ms;
}

void bye_boot_open(bye_boot_t *boot) {
    memset(boot, 0, sizeof *boot);
    boot->fd = -1;
    boot->token = -1;
    if (bye_boot_ready(0, bye_boot_uptime_ms())) return;
    if (notify_register_file_descriptor(BYE_BOOT_NOTIFY, &boot->fd, 0, &boot->token) != NOTIFY_STATUS_OK) {
        boot->fd = -1;
        boot->token = -1;
        return;
    }
    /* settled is polled every loop turn, so the read must not wait */
    if (fcntl(boot->fd, F_SETFL, O_NONBLOCK) != 0) bye_boot_close(boot);
}

void bye_boot_close(bye_boot_t *boot) {
    if (boot->token >= 0) notify_cancel(boot->token);
    boot->fd = boot->token = -1;
}

int bye_boot_settled(bye_boot_t *boot) {
    if (boot->fd >= 0 && !boot->notified) {
        int32_t value;
        if (read(boot->fd, &value, sizeof value) == (ssize_t)sizeof value) boot->notified = 1;
    }
    return bye_boot_ready(boot->notified, bye_boot_uptime_ms());
}

#else

int64_t bye_boot_uptime_ms(void) {
    return -1;
}

void bye_boot_open(bye_boot_t *boot) {
    memset(boot, 0, sizeof *boot);
    boot->fd = -1;
    boot->token = -1;
}

void bye_boot_close(bye_boot_t *boot) {
    boot->fd = boot->token = -1;
}

int bye_boot_settled(bye_boot_t *boot) {
    return bye_boot_ready(boot->notified, bye_boot_uptime_ms());
}

#endif
