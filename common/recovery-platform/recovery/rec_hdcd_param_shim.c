/* SPDX-License-Identifier: Apache-2.0
 * rec_hdcd_param_shim.c - Zero-dependency musl LD_PRELOAD parameter provider
 * strictly for PaeoniaOS Recovery standalone `/bin/hdcd` (only loaded AFTER
 * Recovery's 6-digit PBKDF2 PIN gate approves REC_AUTH_DEBUG_SENSITIVE).
 *
 * Rationale: Recovery runs without OpenHarmony `param_service`, so `.115`
 * `bin/hdcd` fails every `GetParameter` / `SystemReadParam` lookup with
 * errNum 106 (defaulting to Unauthorized popup mode which has no UI dialog
 * in Recovery). Exporting the exact versioned `1.0` symbols with zero
 * DT_NEEDED lets both C `GetParameter` and C++ `OHOS::system::GetParameter`
 * inside `libbegetutil.z.so` operate cleanly in Recovery.
 */
#include <stddef.h>
#include <stdint.h>

static int shim_strcmp(const char *a, const char *b) {
    if (!a || !b) return (a == b) ? 0 : -1;
    while (*a && (*a == *b)) {
        a++;
        b++;
    }
    return (int)(unsigned char)(*a) - (int)(unsigned char)(*b);
}

static size_t shim_strlen(const char *s) {
    if (!s) return 0;
    size_t n = 0;
    while (s[n]) n++;
    return n;
}

static void shim_copy(char *dst, const char *src, size_t n) {
    for (size_t i = 0; i < n; ++i) dst[i] = src[i];
}

typedef struct {
    const char *key;
    const char *val;
} shim_kv_t;

static const shim_kv_t kStaticParams[] = {
    { "const.hdc.secure",                   "0" },
    { "persist.hdc.auth_bypass",            "true" },
    { "persist.hdc.daemon.auth_cancel",     "false" },
    { "persist.hdc.daemon.auth_result",     "1" },
    { "persist.hdc.root",                   "1" },
    { "const.debuggable",                   "1" },
    { "const.secure",                       "0" },
    { "const.runmode",                      "normal" },
    { "const.security.developermode.state", "true" },
#ifdef REC_HDCD_SHIM_TCP
    { "persist.hdc.mode",                   "tcp" },
    { "persist.hdc.mode.usb",               "disable" },
    { "persist.hdc.mode.tcp",               "enable" },
    { "persist.hdc.port",                   "5555" },
#else
    { "persist.hdc.mode",                   "usb" },
    { "persist.hdc.mode.usb",               "enable" },
    { "persist.hdc.mode.tcp",               "disable" },
#endif
    { "persist.hdc.control.shell",          "true" },
    { "persist.hdc.control.file",           "true" },
    { "persist.hdc.control.fport",          "true" },
    { "ohos.boot.sn",                       "DIJUN-HMOS-REC" },
    { "const.product.name",                 "PaeoniaOS Recovery" },
    { "const.product.model",                "Xiaomi 15S Pro (dijun)" },
    { "const.product.software.version",     "PaeoniaOS Recovery 1.0.0" },
};

#define SHIM_DYN_SLOTS 16
#define SHIM_KEY_MAX   96
#define SHIM_VAL_MAX   128

static volatile int g_lock = 0;
static char g_dyn_keys[SHIM_DYN_SLOTS][SHIM_KEY_MAX];
static char g_dyn_vals[SHIM_DYN_SLOTS][SHIM_VAL_MAX];
static uint8_t g_dyn_used[SHIM_DYN_SLOTS];

static void shim_lock(void) {
    while (__atomic_test_and_set(&g_lock, __ATOMIC_ACQUIRE)) {
        /* spin */
    }
}

static void shim_unlock(void) {
    __atomic_clear(&g_lock, __ATOMIC_RELEASE);
}

static int shim_lookup(const char *key, char *out, size_t out_cap, size_t *out_len) {
    if (!key) return 106;
    const char *found = NULL;

    shim_lock();
    for (size_t i = 0; i < SHIM_DYN_SLOTS; ++i) {
        if (g_dyn_used[i] && shim_strcmp(g_dyn_keys[i], key) == 0) {
            found = g_dyn_vals[i];
            break;
        }
    }
    if (!found) {
        for (size_t i = 0; i < sizeof(kStaticParams) / sizeof(kStaticParams[0]); ++i) {
            if (shim_strcmp(kStaticParams[i].key, key) == 0) {
                found = kStaticParams[i].val;
                break;
            }
        }
    }
    if (!found) {
        shim_unlock();
        return 106;
    }

    size_t vlen = shim_strlen(found);
    if (out_len) *out_len = vlen;
    if (out) {
        if (out_cap <= vlen) {
            shim_unlock();
            return -1;
        }
        shim_copy(out, found, vlen + 1U);
    }
    shim_unlock();
    return 0;
}

int SystemReadParam(const char *name, char *value, uint32_t *len) {
    if (!name || !len) return -9;
    size_t vlen = 0;
    if (value == NULL) {
        int rc = shim_lookup(name, NULL, 0, &vlen);
        if (rc != 0) return rc;
        *len = (uint32_t)(vlen + 1U);
        return 0;
    }
    int rc = shim_lookup(name, value, (size_t)(*len), &vlen);
    if (rc != 0) {
        if (rc == -1) *len = (uint32_t)(vlen + 1U);
        return rc;
    }
    *len = (uint32_t)(vlen + 1U);
    return 0;
}

int GetParameter(const char *key, const char *def, char *value, uint32_t len) {
    if (!key || !value || len == 0U) return -9;
    size_t vlen = 0;
    int rc = shim_lookup(key, value, (size_t)len, &vlen);
    if (rc == 0) return (int)vlen;
    if (def) {
        size_t dlen = shim_strlen(def);
        if (dlen + 1U <= (size_t)len) {
            shim_copy(value, def, dlen + 1U);
            return (int)dlen;
        }
    }
    return -9;
}

uint32_t GetUintParameter(const char *key, uint32_t def) {
    char buf[64];
    size_t vlen = 0;
    if (shim_lookup(key, buf, sizeof(buf), &vlen) != 0 || vlen == 0U) {
        return def;
    }
    uint32_t acc = 0U;
    for (size_t i = 0; i < vlen; ++i) {
        char c = buf[i];
        if (c < '0' || c > '9') return def;
        acc = acc * 10U + (uint32_t)(c - '0');
    }
    return acc;
}

int SystemSetParameter(const char *name, const char *value) {
    if (!name || !value) return -9;
    size_t klen = shim_strlen(name);
    size_t vlen = shim_strlen(value);
    if (klen == 0U || klen >= SHIM_KEY_MAX || vlen >= SHIM_VAL_MAX) return 0;

    shim_lock();
    int slot = -1;
    for (size_t i = 0; i < SHIM_DYN_SLOTS; ++i) {
        if (g_dyn_used[i] && shim_strcmp(g_dyn_keys[i], name) == 0) {
            slot = (int)i;
            break;
        }
        if (!g_dyn_used[i] && slot < 0) slot = (int)i;
    }
    if (slot >= 0) {
        g_dyn_used[slot] = 1U;
        shim_copy(g_dyn_keys[slot], name, klen + 1U);
        shim_copy(g_dyn_vals[slot], value, vlen + 1U);
    }
    shim_unlock();
    return 0;
}

int SetParameter(const char *key, const char *value) {
    return SystemSetParameter(key, value);
}
