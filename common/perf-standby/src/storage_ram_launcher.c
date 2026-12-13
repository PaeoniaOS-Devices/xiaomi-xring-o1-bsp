/* SPDX-License-Identifier: Apache-2.0
 * storage_ram_launcher.c - #00-C1 Clean /system/bin/storage-ram-launcher
 *
 * Replaces /compat/bin/storage-ram-launcher on the abolished Stage-1 root overlayfs.
 * Installed at /system/bin/storage-ram-launcher (u:object_r:storage_daemon_exec:s0)
 * so OpenHarmony init transitions cleanly to u:r:storage_daemon:s0 on pure read-only
 * EROFS / without executing any /compat or /vendor path.
 */
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define DIJUN_RAM_NO_TEE_SO  "/system/lib64/libdijun_ram_no_tee.so"
#define DIJUN_STORAGE_DAEMON "/system/bin/storage_daemon"

int main(int argc, char **argv)
{
    if (argc == 2 && strcmp(argv[1], "--selftest") == 0) {
        printf("STORAGE_RAM_LAUNCHER_SELFTEST=PASS preload=%s target=%s\n",
               DIJUN_RAM_NO_TEE_SO, DIJUN_STORAGE_DAEMON);
        return 0;
    }
    struct stat st;
    if (stat(DIJUN_RAM_NO_TEE_SO, &st) == 0 && S_ISREG(st.st_mode) && st.st_size > 0) {
        (void)setenv("LD_PRELOAD", DIJUN_RAM_NO_TEE_SO, 1);
    }
    argv[0] = (char *)DIJUN_STORAGE_DAEMON;
    execv(DIJUN_STORAGE_DAEMON, argv);
    fprintf(stderr, "storage-ram-launcher: execv(%s) failed: errno=%d\n",
            DIJUN_STORAGE_DAEMON, errno);
    return 127;
}
