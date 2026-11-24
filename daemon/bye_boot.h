#ifndef BYE_BOOT_H
#define BYE_BOOT_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* springboard posts this when the home screen is up */
#define BYE_BOOT_NOTIFY "com.apple.springboard.finishedstartup"
/* a firmware that never posts the notification still gets its autostart */
#define BYE_BOOT_SETTLE_MS (240 * 1000)

typedef struct {
    int fd;       /* readable when the notification arrived, -1 when it could not be watched */
    int token;
    int notified;
} bye_boot_t;

/* the boot is over after the notification, or once the system has run this long.
   a daemon restarted long after boot does not wait for a notification that is gone */
int bye_boot_ready(int notified, int64_t uptime_ms);

/* uptime of the system in milliseconds, or -1 when it cannot be read */
int64_t bye_boot_uptime_ms(void);

void bye_boot_open(bye_boot_t *boot);
void bye_boot_close(bye_boot_t *boot);
/* 1 when the boot is over, drains the notification descriptor */
int bye_boot_settled(bye_boot_t *boot);

#ifdef __cplusplus
}
#endif

#endif
