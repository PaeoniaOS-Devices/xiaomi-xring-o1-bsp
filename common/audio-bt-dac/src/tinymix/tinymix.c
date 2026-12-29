/* SPDX-License-Identifier: Apache-2.0
 * tinymix.c - Standalone zero-dependency ALSA mixer diagnostic CLI for dijun.
 *
 * Uses Linux ALSA control UAPI (<sound/asound.h>) directly with zero external
 * shared library dependencies (builds as a static ARM64 ELF compatible with
 * HarmonyOS musl shell, Sidecar Bionic chroot, OmniSU root, and Recovery).
 *
 * Supported CLI (compatible with Android tinymix and verify_w49d_t4_audio_audible.sh):
 *   tinymix [-D <card>] [-a] [-t] [-v] [control name|#] [value ...]
 */
#define _GNU_SOURCE
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <getopt.h>
#include <limits.h>
#include <sound/asound.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/ioctl.h>
#include <unistd.h>

#define TINYMIX_VERSION "dijun-tinymix-1.0 (b000029-t3)"
#define TINYMIX_TLV_MAX_BYTES 65536u
#define TINYMIX_MAX_CARD 255

#ifdef TINYMIX_HOST_TEST
extern int tinymix_test_open(const char *path, int flags);
extern int tinymix_test_ioctl(int fd, unsigned long req, void *arg);
extern int tinymix_test_close(int fd);
#define TM_OPEN(p, f)          tinymix_test_open((p), (f))
#define TM_IOCTL(fd, req, arg) tinymix_test_ioctl((fd), (req), (arg))
#define TM_CLOSE(fd)           tinymix_test_close((fd))
#else
#define TM_OPEN(p, f)          open((p), (f))
#define TM_IOCTL(fd, req, arg) ioctl((fd), (req), (arg))
#define TM_CLOSE(fd)           close((fd))
#endif

static int g_tabs_only = 0;
static int g_all_values = 0;
static int g_value_only = 0;

struct ctl_table {
    struct snd_ctl_elem_id *ids;
    unsigned int count;
};

static void usage(FILE *fp) {
    fprintf(fp,
            "tinymix [options] [control name/#] [value to set]\n"
            "    options:\n"
            "    --device|-D <card#>   - use the given card # instead of 0.\n"
            "    --all-values|-a       - show all possible values/ranges for control.\n"
            "    --tabs-only|-t        - separate all output columns/values with tabs.\n"
            "    --value-only|-v       - show only the value for the selected control.\n"
            "    --version             - print version and exit.\n"
            "    --help|-h             - show this help.\n");
}

static int xioctl(int fd, unsigned long req, void *arg) {
    int rc;
    do {
        rc = TM_IOCTL(fd, req, arg);
    } while (rc < 0 && errno == EINTR);
    return rc;
}

static bool parse_long_strict(const char *s, long long *out) {
    if (!s || s[0] == '\0') return false;
    char *end = NULL;
    errno = 0;
    long long v = strtoll(s, &end, 0);
    if (errno != 0 || end == s || *end != '\0') return false;
    *out = v;
    return true;
}

static bool is_integer_arg(const char *s) {
    long long dummy = 0;
    return parse_long_strict(s, &dummy);
}

static const char *ctl_type_name(snd_ctl_elem_type_t t) {
    switch (t) {
    case SNDRV_CTL_ELEM_TYPE_BOOLEAN:    return "BOOL";
    case SNDRV_CTL_ELEM_TYPE_INTEGER:    return "INT";
    case SNDRV_CTL_ELEM_TYPE_ENUMERATED: return "ENUM";
    case SNDRV_CTL_ELEM_TYPE_BYTES:      return "BYTE";
    case SNDRV_CTL_ELEM_TYPE_IEC958:     return "IEC958";
    case SNDRV_CTL_ELEM_TYPE_INTEGER64:  return "INT64";
    default:                             return "UNKNOWN";
    }
}

static int load_ctl_table(int fd, struct ctl_table *tbl) {
    memset(tbl, 0, sizeof(*tbl));
    struct snd_ctl_elem_list list;
    memset(&list, 0, sizeof(list));
    if (xioctl(fd, SNDRV_CTL_IOCTL_ELEM_LIST, &list) < 0) {
        return -errno;
    }
    if (list.count == 0u) {
        return 0;
    }
    if (list.count > 65536u) {
        return -E2BIG;
    }
    struct snd_ctl_elem_id *ids = calloc(list.count, sizeof(*ids));
    if (!ids) return -ENOMEM;

    list.offset = 0u;
    list.space = list.count;
    list.pids = ids;
    if (xioctl(fd, SNDRV_CTL_IOCTL_ELEM_LIST, &list) < 0) {
        int e = -errno;
        free(ids);
        return e;
    }
    tbl->ids = ids;
    tbl->count = list.used;
    return 0;
}

static void free_ctl_table(struct ctl_table *tbl) {
    if (!tbl) return;
    free(tbl->ids);
    tbl->ids = NULL;
    tbl->count = 0u;
}

static int find_ctl_index(const struct ctl_table *tbl, const char *key) {
    if (!tbl || !key || !key[0]) return -1;
    if (is_integer_arg(key)) {
        long long idx = -1;
        if (parse_long_strict(key, &idx) && idx >= 0 && (unsigned long long)idx < tbl->count) {
            return (int)idx;
        }
        /* Fall back to kernel numid match only if not in [0..count-1] */
        if (idx > 0) {
            for (unsigned int i = 0; i < tbl->count; i++) {
                if ((long long)tbl->ids[i].numid == idx) return (int)i;
            }
        }
        return -1;
    }
    for (unsigned int i = 0; i < tbl->count; i++) {
        if (strncmp((const char *)tbl->ids[i].name, key, sizeof(tbl->ids[i].name)) == 0) {
            return (int)i;
        }
    }
    return -1;
}

static int get_ctl_info(int fd, const struct snd_ctl_elem_id *id, struct snd_ctl_elem_info *info) {
    memset(info, 0, sizeof(*info));
    info->id = *id;
    if (xioctl(fd, SNDRV_CTL_IOCTL_ELEM_INFO, info) < 0) {
        return -errno;
    }
    return 0;
}

static int get_enum_name(int fd, const struct snd_ctl_elem_id *id, unsigned int item,
                         char *buf, size_t cap) {
    struct snd_ctl_elem_info ei;
    memset(&ei, 0, sizeof(ei));
    ei.id = *id;
    ei.value.enumerated.item = item;
    if (xioctl(fd, SNDRV_CTL_IOCTL_ELEM_INFO, &ei) < 0) {
        return -errno;
    }
    snprintf(buf, cap, "%s", ei.value.enumerated.name);
    return 0;
}

static int print_ctl_detail(int fd, const struct snd_ctl_elem_id *id, int prefix, int print_all) {
    struct snd_ctl_elem_info info;
    int rc = get_ctl_info(fd, id, &info);
    if (rc < 0) {
        fprintf(stderr, "Failed to query mixer control info: %s\n", strerror(-rc));
        return ENOENT;
    }

    const char *space = g_tabs_only ? "\t" : " ";
    if (prefix) {
        printf("%s:%s", (const char *)info.id.name, space);
    }

    if (info.type == SNDRV_CTL_ELEM_TYPE_BYTES && info.count > 0u) {
        bool is_tlv = ((info.access & SNDRV_CTL_ELEM_ACCESS_TLV_READWRITE) ==
                       SNDRV_CTL_ELEM_ACCESS_TLV_READWRITE) ||
                      ((info.access & SNDRV_CTL_ELEM_ACCESS_TLV_READ) != 0u);
        if (is_tlv) {
            unsigned int req_bytes = info.count;
            if (req_bytes > TINYMIX_TLV_MAX_BYTES) req_bytes = TINYMIX_TLV_MAX_BYTES;
            if (req_bytes > UINT_MAX - 8u ||
                (size_t)req_bytes > SIZE_MAX - sizeof(struct snd_ctl_tlv) - 8u) {
                fprintf(stderr, "TLV control size overflow: %u\n", req_bytes);
                return EINVAL;
            }
            unsigned int tlv_len = 8u + req_bytes;
            size_t total = sizeof(struct snd_ctl_tlv) + (size_t)tlv_len;
            struct snd_ctl_tlv *tlv = calloc(1, total);
            if (!tlv) {
                fprintf(stderr, "Out of memory reading TLV control\n");
                return ENOMEM;
            }
            tlv->numid = info.id.numid;
            tlv->length = tlv_len;
            if (xioctl(fd, SNDRV_CTL_IOCTL_TLV_READ, tlv) < 0) {
                fprintf(stderr, "Failed to read TLV control: %s\n", strerror(errno));
                free(tlv);
                return EIO;
            }
            if (tlv->length < 8u || tlv->length > tlv_len) {
                fprintf(stderr, "Invalid TLV length returned by kernel: %u (buf %u)\n",
                        tlv->length, tlv_len);
                free(tlv);
                return EIO;
            }
            const uint8_t *bytes = (const uint8_t *)tlv->tlv;
            uint32_t hdr_len = 0u;
            memcpy(&hdr_len, bytes + 4u, sizeof(hdr_len));
            unsigned int avail_pay = tlv->length - 8u;
            unsigned int out_len = (hdr_len < avail_pay) ? hdr_len : avail_pay;
            if (out_len > req_bytes) out_len = req_bytes;
            for (unsigned int i = 0; i < out_len; i++) {
                printf(" %02x", (unsigned int)bytes[8u + i]);
            }
            free(tlv);
            printf("\n");
            return 0;
        }
        struct snd_ctl_elem_value val;
        memset(&val, 0, sizeof(val));
        val.id = info.id;
        if (xioctl(fd, SNDRV_CTL_IOCTL_ELEM_READ, &val) < 0) {
            fprintf(stderr, "Failed to read byte control: %s\n", strerror(errno));
            return EIO;
        }
        unsigned int n = info.count;
        if (n > sizeof(val.value.bytes.data)) n = (unsigned int)sizeof(val.value.bytes.data);
        for (unsigned int i = 0; i < n; i++) {
            printf(" %02x", (unsigned int)val.value.bytes.data[i]);
        }
        printf("\n");
        return 0;
    }

    struct snd_ctl_elem_value val;
    memset(&val, 0, sizeof(val));
    val.id = info.id;
    if (xioctl(fd, SNDRV_CTL_IOCTL_ELEM_READ, &val) < 0) {
        fprintf(stderr, "Failed to read mixer control: %s\n", strerror(errno));
        return EIO;
    }

    for (unsigned int i = 0; i < info.count; i++) {
        switch (info.type) {
        case SNDRV_CTL_ELEM_TYPE_BOOLEAN:
            if (i >= 128u) break;
            printf("%s", val.value.integer.value[i] ? "On" : "Off");
            break;
        case SNDRV_CTL_ELEM_TYPE_INTEGER:
            if (i >= 128u) break;
            printf("%ld", val.value.integer.value[i]);
            break;
        case SNDRV_CTL_ELEM_TYPE_INTEGER64:
            if (i >= 64u) break;
            printf("%lld", (long long)val.value.integer64.value[i]);
            break;
        case SNDRV_CTL_ELEM_TYPE_ENUMERATED: {
            if (i >= 128u) break;
            unsigned int cur = val.value.enumerated.item[i];
            if (print_all) {
                for (unsigned int k = 0; k < info.value.enumerated.items; k++) {
                    char ename[64] = {0};
                    if (get_enum_name(fd, &info.id, k, ename, sizeof(ename)) != 0) {
                        snprintf(ename, sizeof(ename), "%u", k);
                    }
                    printf("%s%s%s", (cur == k) ? ">" : "", ename,
                           (k + 1u < info.value.enumerated.items) ? space : "");
                }
            } else {
                char ename[64] = {0};
                if (get_enum_name(fd, &info.id, cur, ename, sizeof(ename)) == 0) {
                    printf("%s", ename);
                } else {
                    printf("%u", cur);
                }
            }
            break;
        }
        default:
            printf("unknown");
            break;
        }
        if (i + 1u < info.count) printf("%s", space);
    }

    if (print_all) {
        if (info.type == SNDRV_CTL_ELEM_TYPE_INTEGER) {
            printf("%s(range %ld->%ld)", space,
                   info.value.integer.min, info.value.integer.max);
        } else if (info.type == SNDRV_CTL_ELEM_TYPE_INTEGER64) {
            printf("%s(range %lld->%lld)", space,
                   (long long)info.value.integer64.min,
                   (long long)info.value.integer64.max);
        }
    }
    printf("\n");
    return 0;
}

static int list_controls(int fd, const struct ctl_table *tbl) {
    struct snd_ctl_card_info ci;
    memset(&ci, 0, sizeof(ci));
    if (xioctl(fd, SNDRV_CTL_IOCTL_CARD_INFO, &ci) == 0) {
        printf("Mixer name: '%s'\n", (const char *)ci.mixername);
    }
    printf("Number of controls: %u\n", tbl->count);
    if (g_tabs_only) {
        printf("ctl\ttype\tnum\tname\tvalue");
    } else {
        printf("ctl\ttype\tnum\t%-40s value", "name");
    }
    if (g_all_values) {
        printf("\trange/values\n");
    } else {
        printf("\n");
    }
    for (unsigned int i = 0; i < tbl->count; i++) {
        struct snd_ctl_elem_info info;
        if (get_ctl_info(fd, &tbl->ids[i], &info) < 0) continue;
        const char *tname = ctl_type_name(info.type);
        if (g_tabs_only) {
            printf("%u\t%s\t%u\t%s\t", i, tname, info.count, (const char *)info.id.name);
        } else {
            printf("%u\t%s\t%u\t%-40s ", i, tname, info.count, (const char *)info.id.name);
        }
        (void)print_ctl_detail(fd, &info.id, 0, g_all_values);
    }
    return 0;
}

static bool parse_bool_val(const char *s, long *out) {
    long long v = 0;
    if (parse_long_strict(s, &v)) {
        if (v == 0 || v == 1) {
            *out = (long)v;
            return true;
        }
        return false;
    }
    if (strcasecmp(s, "on") == 0 || strcasecmp(s, "true") == 0) {
        *out = 1;
        return true;
    }
    if (strcasecmp(s, "off") == 0 || strcasecmp(s, "false") == 0) {
        *out = 0;
        return true;
    }
    return false;
}

static int set_byte_ctl(int fd, const struct snd_ctl_elem_info *info,
                        char **values, unsigned int num_values) {
    if (num_values > TINYMIX_TLV_MAX_BYTES) {
        fprintf(stderr, "Error: too many byte values (%u)\n", num_values);
        return EINVAL;
    }
    bool is_tlv = ((info->access & SNDRV_CTL_ELEM_ACCESS_TLV_WRITE) != 0u);
    if (is_tlv) {
        if (num_values > UINT_MAX - 8u ||
            (size_t)num_values > SIZE_MAX - sizeof(struct snd_ctl_tlv) - 8u) {
            fprintf(stderr, "Error: TLV write size overflow (%u)\n", num_values);
            return EINVAL;
        }
        unsigned int pay_len = 8u + num_values;
        size_t total = sizeof(struct snd_ctl_tlv) + (size_t)pay_len;
        struct snd_ctl_tlv *tlv = calloc(1, total);
        if (!tlv) return ENOMEM;
        tlv->numid = info->id.numid;
        tlv->length = pay_len;
        uint32_t hdr[2] = { 0u, num_values };
        memcpy(tlv->tlv, hdr, sizeof(hdr));
        uint8_t *dst = (uint8_t *)tlv->tlv + 8u;
        for (unsigned int i = 0; i < num_values; i++) {
            long long b = 0;
            if (!parse_long_strict(values[i], &b) || b < 0 || b > 255) {
                fprintf(stderr, "Error: byte value out of [0, 255]: %s\n", values[i]);
                free(tlv);
                return EINVAL;
            }
            dst[i] = (uint8_t)b;
        }
        if (xioctl(fd, SNDRV_CTL_IOCTL_TLV_WRITE, tlv) < 0) {
            int e = errno;
            fprintf(stderr, "Failed to write TLV control: %s\n", strerror(e));
            free(tlv);
            return e;
        }
        free(tlv);
        return 0;
    }

    if (num_values > sizeof(((struct snd_ctl_elem_value *)0)->value.bytes.data) ||
        num_values > info->count) {
        fprintf(stderr, "Error: %u bytes given, control accepts %u\n", num_values, info->count);
        return EINVAL;
    }
    struct snd_ctl_elem_value val;
    memset(&val, 0, sizeof(val));
    val.id = info->id;
    (void)xioctl(fd, SNDRV_CTL_IOCTL_ELEM_READ, &val);
    for (unsigned int i = 0; i < num_values; i++) {
        long long b = 0;
        if (!parse_long_strict(values[i], &b) || b < 0 || b > 255) {
            fprintf(stderr, "Error: byte value out of [0, 255]: %s\n", values[i]);
            return EINVAL;
        }
        val.value.bytes.data[i] = (unsigned char)b;
    }
    if (xioctl(fd, SNDRV_CTL_IOCTL_ELEM_WRITE, &val) < 0) {
        int e = errno;
        fprintf(stderr, "Failed to write byte control: %s\n", strerror(e));
        return e;
    }
    return 0;
}

static int set_ctl_value(int fd, const struct snd_ctl_elem_id *id,
                         char **values, unsigned int num_values) {
    struct snd_ctl_elem_info info;
    int rc = get_ctl_info(fd, id, &info);
    if (rc < 0) {
        fprintf(stderr, "Failed to query mixer control info: %s\n", strerror(-rc));
        return ENOENT;
    }

    if (info.type == SNDRV_CTL_ELEM_TYPE_BYTES) {
        return set_byte_ctl(fd, &info, values, num_values);
    }
    if (info.count == 0u) {
        fprintf(stderr, "Error: control has 0 elements\n");
        return EINVAL;
    }
    if (num_values != 1u && num_values > info.count) {
        fprintf(stderr, "Error: %u values given, control only takes %u\n", num_values, info.count);
        return EINVAL;
    }

    struct snd_ctl_elem_value val;
    memset(&val, 0, sizeof(val));
    val.id = info.id;
    (void)xioctl(fd, SNDRV_CTL_IOCTL_ELEM_READ, &val);

    unsigned int n_apply = (num_values == 1u) ? info.count : num_values;
    for (unsigned int i = 0; i < n_apply; i++) {
        const char *arg = (num_values == 1u) ? values[0] : values[i];
        switch (info.type) {
        case SNDRV_CTL_ELEM_TYPE_BOOLEAN: {
            long b = 0;
            if (!parse_bool_val(arg, &b)) {
                fprintf(stderr, "Error: invalid bool value: %s\n", arg);
                return EINVAL;
            }
            if (i < 128u) val.value.integer.value[i] = b;
            break;
        }
        case SNDRV_CTL_ELEM_TYPE_INTEGER: {
            long long v = 0;
            if (!parse_long_strict(arg, &v) ||
                v < (long long)info.value.integer.min ||
                v > (long long)info.value.integer.max) {
                fprintf(stderr, "Error: value %s out of range [%ld, %ld]\n",
                        arg, info.value.integer.min, info.value.integer.max);
                return EINVAL;
            }
            if (i < 128u) val.value.integer.value[i] = (long)v;
            break;
        }
        case SNDRV_CTL_ELEM_TYPE_INTEGER64: {
            long long v = 0;
            if (!parse_long_strict(arg, &v) ||
                v < (long long)info.value.integer64.min ||
                v > (long long)info.value.integer64.max) {
                fprintf(stderr, "Error: value %s out of range [%lld, %lld]\n",
                        arg, (long long)info.value.integer64.min,
                        (long long)info.value.integer64.max);
                return EINVAL;
            }
            if (i < 64u) val.value.integer64.value[i] = v;
            break;
        }
        case SNDRV_CTL_ELEM_TYPE_ENUMERATED: {
            long long idx = -1;
            bool matched = false;
            if (parse_long_strict(arg, &idx)) {
                if (idx >= 0 && (unsigned long long)idx < info.value.enumerated.items) {
                    matched = true;
                }
            } else {
                for (unsigned int k = 0; k < info.value.enumerated.items; k++) {
                    char ename[64] = {0};
                    if (get_enum_name(fd, &info.id, k, ename, sizeof(ename)) == 0 &&
                        strcmp(ename, arg) == 0) {
                        idx = (long long)k;
                        matched = true;
                        break;
                    }
                }
            }
            if (!matched) {
                fprintf(stderr, "Error: invalid enum value: %s\n", arg);
                return EINVAL;
            }
            if (i < 128u) val.value.enumerated.item[i] = (unsigned int)idx;
            break;
        }
        default:
            fprintf(stderr, "Error: unsupported mixer control type\n");
            return ENOTSUP;
        }
    }

    if (xioctl(fd, SNDRV_CTL_IOCTL_ELEM_WRITE, &val) < 0) {
        int e = errno;
        fprintf(stderr, "Error: failed to write mixer control: %s\n", strerror(e));
        return e;
    }
    return 0;
}

#ifdef TINYMIX_HOST_TEST
int tinymix_main(int argc, char **argv) {
#else
int main(int argc, char **argv) {
#endif
    static const struct option long_opts[] = {
        { "device",     required_argument, 0, 'D' },
        { "all-values", no_argument,       0, 'a' },
        { "tabs-only",  no_argument,       0, 't' },
        { "value-only", no_argument,       0, 'v' },
        { "version",    no_argument,       0, 'V' },
        { "help",       no_argument,       0, 'h' },
        { 0, 0, 0, 0 }
    };

    g_tabs_only = 0;
    g_all_values = 0;
    g_value_only = 0;
    long long card = 0;
    for (;;) {
        int c = getopt_long(argc, argv, "+D:atvh", long_opts, NULL);
        if (c == -1) break;
        switch (c) {
        case 'D':
            if (!parse_long_strict(optarg, &card) || card < 0 || card > TINYMIX_MAX_CARD) {
                fprintf(stderr, "Invalid card index: %s\n", optarg);
                return EINVAL;
            }
            break;
        case 'a': g_all_values = 1; break;
        case 't': g_tabs_only = 1; break;
        case 'v': g_value_only = 1; break;
        case 'V':
            printf("%s\n", TINYMIX_VERSION);
            return 0;
        case 'h':
            usage(stdout);
            return 0;
        default:
            usage(stderr);
            return EINVAL;
        }
    }

    bool is_write = (argc >= optind + 2);
    char dev_path[64];
    snprintf(dev_path, sizeof(dev_path), "/dev/snd/controlC%lld", card);

    int fd = TM_OPEN(dev_path, (is_write ? O_RDWR : O_RDONLY) | O_CLOEXEC);
    if (fd < 0) {
        fprintf(stderr, "Failed to open mixer %s: %s\n", dev_path, strerror(errno));
        return ENODEV;
    }

    struct ctl_table tbl;
    int rc = load_ctl_table(fd, &tbl);
    if (rc < 0) {
        fprintf(stderr, "Failed to list mixer controls on %s: %s\n", dev_path, strerror(-rc));
        TM_CLOSE(fd);
        return EIO;
    }

    int ret = 0;
    if (argc == optind) {
        ret = list_controls(fd, &tbl);
    } else {
        int idx = find_ctl_index(&tbl, argv[optind]);
        if (idx < 0) {
            fprintf(stderr, "Invalid mixer control: %s\n", argv[optind]);
            ret = ENOENT;
        } else if (!is_write) {
            ret = print_ctl_detail(fd, &tbl.ids[idx], !g_value_only, !g_value_only);
        } else {
            ret = set_ctl_value(fd, &tbl.ids[idx], &argv[optind + 1],
                                (unsigned int)(argc - optind - 1));
        }
    }

    free_ctl_table(&tbl);
    TM_CLOSE(fd);
    return ret;
}
