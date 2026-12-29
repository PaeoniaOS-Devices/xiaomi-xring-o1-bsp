/* SPDX-License-Identifier: Apache-2.0
 * mock_begetutil_so.c - Real shared library fixture for testing dlopen("libbegetutil.z.so")
 * SetParameter resolution in dp_ws_v2_core.c (Wave L1 Plan 1A R3 P0-2).
 * Build with -DMOCK_BEGET_RC=0 (OK) or -DMOCK_BEGET_RC=-1 (FAIL).
 */
#include <stdio.h>
#include <stdlib.h>

#ifndef MOCK_BEGET_RC
#define MOCK_BEGET_RC 0
#endif

int SetParameter(const char *key, const char *value) {
    const char *log_path = getenv("DIJUN_MOCK_BEGET_LOG");
    if (log_path && log_path[0] != '\0' && key && value) {
        FILE *fp = fopen(log_path, "a");
        if (fp) {
            fprintf(fp, "%s=%s\n", key, value);
            fclose(fp);
        }
    }
    return MOCK_BEGET_RC;
}
