/* SPDX-License-Identifier: Apache-2.0
 * test_tinymix_mock.c - Mock ioctl unit test suite for standalone tinymix.c (b000029 T3 P0-1/P1-4).
 * Covers:
 *   - List all controls (-a / -t), get by name/index/-v, standard (range min->max) format
 *   - BOOL, INT (incl. negative values without '--'!), INT64 (negative), ENUM (string & index)
 *   - Regular BYTES read/write & bounds errors
 *   - TLV_READ with count < 8 (4B payload + 8B header, zero truncation!)
 *   - TLV_READ honoring kernel min(tlv->tlv[1], req_bytes)
 *   - TLV_READ rejecting corrupted tlv->length (<8 or >buf) and clamping oversized tlv->tlv[1]
 *   - TLV_WRITE header/payload layout and rc=0 (no Android ENOENT bug)
 *   - Strict O_RDONLY for list/get vs O_RDWR for set; ENODEV/EINVAL/ENOENT error paths
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <getopt.h>
#include <sound/asound.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <unistd.h>

extern int tinymix_main(int argc, char **argv);

static int g_pass = 0;
static int g_fail = 0;

#define CHECK(cond, msg) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; fprintf(stderr, "[FAIL] %s:%d: %s\n", __FILE__, __LINE__, msg); } \
} while (0)

enum {
    CTL_BOOL = 1,
    CTL_INT = 2,
    CTL_INT_PAIR = 3,
    CTL_INT64 = 4,
    CTL_ENUM = 5,
    CTL_BYTES = 6,
    CTL_TLV_SMALL = 7,   /* count = 4 (< 8B header!) */
    CTL_TLV_SHORT = 8,   /* count = 16, kernel sets tlv[1] = 6 */
    CTL_TLV_CORRUPT_HDR = 9, /* count = 16, kernel sets tlv[1] = 999 */
    CTL_TLV_BAD_LEN = 10,    /* count = 16, kernel sets tlv->length = 4 (<8) */
    CTL_TLV_OVER_LEN = 11,   /* count = 16, kernel sets tlv->length = 999 (>buf) */
    CTL_COUNT = 11
};

struct mock_alsa {
    int last_open_flags;
    int last_card;
    int open_cnt;
    int close_cnt;
    int bool_val;
    long int_val;
    long pair_val[2];
    int64_t int64_val;
    unsigned int enum_val;
    uint8_t bytes_val[4];
    uint8_t tlv_written[64];
    unsigned int tlv_written_len;
    unsigned int tlv_written_hdr[2];
    unsigned int last_tlv_read_req_len;
    int inject_bad_mode; /* 0=normal, 1=short hdr, 2=huge hdr, 3=bad len, 4=over len */
};

static struct mock_alsa g_alsa;
static const char *g_ctl_names[CTL_COUNT] = {
    "Test Bool",
    "Test Int",
    "Test Pair",
    "Test Int64",
    "Test Enum",
    "Test Bytes",
    "Test TLV Small",
    "Test TLV Short",
    "Test TLV HugeHdr",
    "Test TLV BadLen",
    "Test TLV OverLen",
};
static const char *g_enum_names[3] = { "ASPRX1", "DSP", "DSP FS2" };

static void mock_reset(void) {
    memset(&g_alsa, 0, sizeof(g_alsa));
    g_alsa.last_open_flags = -1;
    g_alsa.last_card = -1;
    g_alsa.bool_val = 1;
    g_alsa.int_val = 409;
    g_alsa.pair_val[0] = 10;
    g_alsa.pair_val[1] = -2;
    g_alsa.int64_val = -5000000000LL;
    g_alsa.enum_val = 1u;
    g_alsa.bytes_val[0] = 0x11;
    g_alsa.bytes_val[1] = 0x22;
    g_alsa.bytes_val[2] = 0x33;
    g_alsa.bytes_val[3] = 0x44;
}

int tinymix_test_open(const char *path, int flags) {
    if (strcmp(path, "/dev/snd/controlC0") != 0) {
        errno = ENOENT;
        return -1;
    }
    g_alsa.last_open_flags = flags;
    g_alsa.last_card = 0;
    g_alsa.open_cnt++;
    return 42;
}

int tinymix_test_close(int fd) {
    if (fd == 42) {
        g_alsa.close_cnt++;
        return 0;
    }
    errno = EBADF;
    return -1;
}

static void fill_info(struct snd_ctl_elem_info *ei) {
    unsigned int nid = ei->id.numid;
    unsigned int enum_item = ei->value.enumerated.item;
    memset(ei, 0, sizeof(*ei));
    ei->id.numid = nid;
    if (nid < 1u || nid > CTL_COUNT) return;
    snprintf((char *)ei->id.name, sizeof(ei->id.name), "%s", g_ctl_names[nid - 1u]);
    ei->access = SNDRV_CTL_ELEM_ACCESS_READWRITE;
    switch (nid) {
    case CTL_BOOL:
        ei->type = SNDRV_CTL_ELEM_TYPE_BOOLEAN;
        ei->count = 1u;
        break;
    case CTL_INT:
        ei->type = SNDRV_CTL_ELEM_TYPE_INTEGER;
        ei->count = 1u;
        ei->value.integer.min = -40;
        ei->value.integer.max = 409;
        break;
    case CTL_INT_PAIR:
        ei->type = SNDRV_CTL_ELEM_TYPE_INTEGER;
        ei->count = 2u;
        ei->value.integer.min = -20;
        ei->value.integer.max = 20;
        break;
    case CTL_INT64:
        ei->type = SNDRV_CTL_ELEM_TYPE_INTEGER64;
        ei->count = 1u;
        ei->value.integer64.min = -10000000000LL;
        ei->value.integer64.max = 10000000000LL;
        break;
    case CTL_ENUM:
        ei->type = SNDRV_CTL_ELEM_TYPE_ENUMERATED;
        ei->count = 1u;
        ei->value.enumerated.items = 3u;
        if (enum_item < 3u) {
            ei->value.enumerated.item = enum_item;
            snprintf(ei->value.enumerated.name, sizeof(ei->value.enumerated.name),
                     "%s", g_enum_names[enum_item]);
        }
        break;
    case CTL_BYTES:
        ei->type = SNDRV_CTL_ELEM_TYPE_BYTES;
        ei->count = 4u;
        break;
    case CTL_TLV_SMALL:
        ei->type = SNDRV_CTL_ELEM_TYPE_BYTES;
        ei->count = 4u;
        ei->access |= SNDRV_CTL_ELEM_ACCESS_TLV_READWRITE;
        break;
    case CTL_TLV_SHORT:
    case CTL_TLV_CORRUPT_HDR:
    case CTL_TLV_BAD_LEN:
    case CTL_TLV_OVER_LEN:
        ei->type = SNDRV_CTL_ELEM_TYPE_BYTES;
        ei->count = 16u;
        ei->access |= SNDRV_CTL_ELEM_ACCESS_TLV_READWRITE;
        break;
    default:
        break;
    }
}

int tinymix_test_ioctl(int fd, unsigned long req, void *arg) {
    if (fd != 42) {
        errno = EBADF;
        return -1;
    }
    if (req == SNDRV_CTL_IOCTL_CARD_INFO) {
        struct snd_ctl_card_info *ci = (struct snd_ctl_card_info *)arg;
        snprintf((char *)ci->mixername, sizeof(ci->mixername), "mock-dijun-cs35l43");
        return 0;
    }
    if (req == SNDRV_CTL_IOCTL_ELEM_LIST) {
        struct snd_ctl_elem_list *el = (struct snd_ctl_elem_list *)arg;
        el->count = CTL_COUNT;
        if (el->pids && el->space >= CTL_COUNT) {
            for (unsigned int i = 0; i < CTL_COUNT; i++) {
                memset(&el->pids[i], 0, sizeof(el->pids[i]));
                el->pids[i].numid = i + 1u;
                snprintf((char *)el->pids[i].name, sizeof(el->pids[i].name), "%s", g_ctl_names[i]);
            }
            el->used = CTL_COUNT;
        }
        return 0;
    }
    if (req == SNDRV_CTL_IOCTL_ELEM_INFO) {
        struct snd_ctl_elem_info *ei = (struct snd_ctl_elem_info *)arg;
        if (ei->id.numid < 1u || ei->id.numid > CTL_COUNT) {
            errno = ENOENT;
            return -1;
        }
        fill_info(ei);
        return 0;
    }
    if (req == SNDRV_CTL_IOCTL_ELEM_READ) {
        struct snd_ctl_elem_value *ev = (struct snd_ctl_elem_value *)arg;
        switch (ev->id.numid) {
        case CTL_BOOL:     ev->value.integer.value[0] = g_alsa.bool_val; return 0;
        case CTL_INT:      ev->value.integer.value[0] = g_alsa.int_val; return 0;
        case CTL_INT_PAIR: ev->value.integer.value[0] = g_alsa.pair_val[0];
                           ev->value.integer.value[1] = g_alsa.pair_val[1]; return 0;
        case CTL_INT64:    ev->value.integer64.value[0] = g_alsa.int64_val; return 0;
        case CTL_ENUM:     ev->value.enumerated.item[0] = g_alsa.enum_val; return 0;
        case CTL_BYTES:    memcpy(ev->value.bytes.data, g_alsa.bytes_val, 4u); return 0;
        default: errno = EINVAL; return -1;
        }
    }
    if (req == SNDRV_CTL_IOCTL_ELEM_WRITE) {
        struct snd_ctl_elem_value *ev = (struct snd_ctl_elem_value *)arg;
        switch (ev->id.numid) {
        case CTL_BOOL:     g_alsa.bool_val = (int)ev->value.integer.value[0]; return 0;
        case CTL_INT:      g_alsa.int_val = ev->value.integer.value[0]; return 0;
        case CTL_INT_PAIR: g_alsa.pair_val[0] = ev->value.integer.value[0];
                           g_alsa.pair_val[1] = ev->value.integer.value[1]; return 0;
        case CTL_INT64:    g_alsa.int64_val = ev->value.integer64.value[0]; return 0;
        case CTL_ENUM:     g_alsa.enum_val = ev->value.enumerated.item[0]; return 0;
        case CTL_BYTES:    memcpy(g_alsa.bytes_val, ev->value.bytes.data, 4u); return 0;
        default: errno = EINVAL; return -1;
        }
    }
    if (req == SNDRV_CTL_IOCTL_TLV_READ) {
        struct snd_ctl_tlv *tlv = (struct snd_ctl_tlv *)arg;
        g_alsa.last_tlv_read_req_len = tlv->length;
        uint8_t *b = (uint8_t *)tlv->tlv;
        if (tlv->numid == CTL_TLV_SMALL) {
            /* Strictly require 8B header + 4B payload = 12B */
            if (tlv->length < 12u) { errno = EINVAL; return -1; }
            uint32_t hdr[2] = { 0u, 4u };
            memcpy(b, hdr, 8u);
            b[8] = 0xde; b[9] = 0xad; b[10] = 0xbe; b[11] = 0xef;
            tlv->length = 12u;
            return 0;
        }
        if (tlv->numid == CTL_TLV_SHORT) {
            if (tlv->length < 24u) { errno = EINVAL; return -1; }
            uint32_t hdr[2] = { 0u, 6u };
            memcpy(b, hdr, 8u);
            for (int i = 0; i < 6; i++) b[8 + i] = (uint8_t)(0xa0 + i);
            /* Leave tlv->length == 24 (like kernel drivers that don't shrink length) */
            return 0;
        }
        if (tlv->numid == CTL_TLV_CORRUPT_HDR) {
            if (tlv->length < 24u) { errno = EINVAL; return -1; }
            uint32_t hdr[2] = { 0u, 999u };
            memcpy(b, hdr, 8u);
            for (int i = 0; i < 16; i++) b[8 + i] = (uint8_t)i;
            return 0;
        }
        if (tlv->numid == CTL_TLV_BAD_LEN) {
            tlv->length = 4u;
            return 0;
        }
        if (tlv->numid == CTL_TLV_OVER_LEN) {
            tlv->length = 999u;
            return 0;
        }
        errno = EINVAL;
        return -1;
    }
    if (req == SNDRV_CTL_IOCTL_TLV_WRITE) {
        struct snd_ctl_tlv *tlv = (struct snd_ctl_tlv *)arg;
        if (tlv->length < 8u || tlv->length > sizeof(g_alsa.tlv_written) + 8u) {
            errno = EINVAL;
            return -1;
        }
        memcpy(g_alsa.tlv_written_hdr, tlv->tlv, 8u);
        g_alsa.tlv_written_len = tlv->length - 8u;
        memcpy(g_alsa.tlv_written, ((const uint8_t *)tlv->tlv) + 8u, g_alsa.tlv_written_len);
        return 0;
    }
    errno = ENOTTY;
    return -1;
}

static int run_tm(char **argv, int argc, char *out_buf, size_t out_cap) {
    int pfd[2];
    if (pipe(pfd) != 0) return -1;
    fflush(stdout);
    int saved = dup(STDOUT_FILENO);
    dup2(pfd[1], STDOUT_FILENO);
    close(pfd[1]);

    optind = 0; /* reset GNU getopt_long internal state */
    int rc = tinymix_main(argc, argv);
    fflush(stdout);
    dup2(saved, STDOUT_FILENO);
    close(saved);

    size_t pos = 0;
    while (pos + 1u < out_cap) {
        ssize_t n = read(pfd[0], out_buf + pos, out_cap - 1u - pos);
        if (n <= 0) break;
        pos += (size_t)n;
    }
    out_buf[pos] = '\0';
    close(pfd[0]);
    return rc;
}

int main(void) {
    char out[4096];
    mock_reset();

    /* 1. List all controls with -a: check standard (range min->max), >enum, O_RDONLY */
    {
        char *av[] = { "tinymix", "-a" };
        int rc = run_tm(av, 2, out, sizeof(out));
        CHECK(rc == 0, "list -a rc==0");
        CHECK((g_alsa.last_open_flags & O_ACCMODE) == O_RDONLY, "list uses O_RDONLY");
        CHECK(strstr(out, "Mixer name: 'mock-dijun-cs35l43'") != NULL, "list prints mixer name");
        CHECK(strstr(out, "(range -40->409)") != NULL, "INT uses standard (range ...) not (dsrange ...)");
        CHECK(strstr(out, "(range -10000000000->10000000000)") != NULL, "INT64 uses standard (range ...)");
        CHECK(strstr(out, "(dsrange") == NULL, "zero legacy (dsrange ...) output");
        CHECK(strstr(out, ">DSP") != NULL, "enum marks active item with '>'");
    }

    /* 2. Tab-only list (-t) and value-only get (-v) by name and by index */
    {
        char *av1[] = { "tinymix", "-t" };
        CHECK(run_tm(av1, 2, out, sizeof(out)) == 0 && strstr(out, "ctl\ttype\tnum\tname\tvalue") != NULL, "list -t");
        char *av2[] = { "tinymix", "-v", "Test Int" };
        CHECK(run_tm(av2, 3, out, sizeof(out)) == 0 && strcmp(out, "409\n") == 0, "get int -v by name");
        char *av3[] = { "tinymix", "-v", "1" };
        CHECK(run_tm(av3, 3, out, sizeof(out)) == 0 && strcmp(out, "409\n") == 0, "get int -v by 0-based idx");
    }

    /* 3. Negative integer set WITHOUT '--' (requires leading '+' in getopt_long optstring) */
    {
        char *av1[] = { "tinymix", "-D", "0", "Test Int", "-12" };
        CHECK(run_tm(av1, 5, out, sizeof(out)) == 0, "set negative int without '--'");
        CHECK((g_alsa.last_open_flags & O_ACCMODE) == O_RDWR, "set uses O_RDWR");
        CHECK(g_alsa.int_val == -12, "negative int persisted (-12)");

        char *av2[] = { "tinymix", "Test Pair", "-3", "7" };
        CHECK(run_tm(av2, 4, out, sizeof(out)) == 0 && g_alsa.pair_val[0] == -3 && g_alsa.pair_val[1] == 7,
              "set multi-value negative int without '--'");

        char *av3[] = { "tinymix", "Test Int", "-999" };
        CHECK(run_tm(av3, 3, out, sizeof(out)) == EINVAL, "out-of-range negative int rejected");

        char *av4[] = { "tinymix", "Test Int", "abc" };
        CHECK(run_tm(av4, 3, out, sizeof(out)) == EINVAL, "non-integer rejected");

        char *av5[] = { "tinymix", "Test Int64", "-9000000000" };
        CHECK(run_tm(av5, 3, out, sizeof(out)) == 0 && g_alsa.int64_val == -9000000000LL,
              "set negative int64 without '--'");
    }

    /* 4. BOOL & ENUM set/error paths */
    {
        char *av1[] = { "tinymix", "Test Bool", "off" };
        CHECK(run_tm(av1, 3, out, sizeof(out)) == 0 && g_alsa.bool_val == 0, "bool off");
        char *av2[] = { "tinymix", "Test Bool", "on" };
        CHECK(run_tm(av2, 3, out, sizeof(out)) == 0 && g_alsa.bool_val == 1, "bool on");
        char *av3[] = { "tinymix", "Test Bool", "maybe" };
        CHECK(run_tm(av3, 3, out, sizeof(out)) == EINVAL, "invalid bool rejected");

        char *av4[] = { "tinymix", "Test Enum", "DSP FS2" };
        CHECK(run_tm(av4, 3, out, sizeof(out)) == 0 && g_alsa.enum_val == 2u, "enum by string");
        char *av5[] = { "tinymix", "Test Enum", "0" };
        CHECK(run_tm(av5, 3, out, sizeof(out)) == 0 && g_alsa.enum_val == 0u, "enum by index");
        char *av6[] = { "tinymix", "Test Enum", "BOGUS" };
        CHECK(run_tm(av6, 3, out, sizeof(out)) == EINVAL, "invalid enum rejected");
    }

    /* 5. Regular BYTES read/write */
    {
        char *av1[] = { "tinymix", "-v", "Test Bytes" };
        CHECK(run_tm(av1, 3, out, sizeof(out)) == 0 && strcmp(out, " 11 22 33 44\n") == 0, "read regular bytes");
        char *av2[] = { "tinymix", "Test Bytes", "0x0a", "255" };
        CHECK(run_tm(av2, 4, out, sizeof(out)) == 0 &&
              g_alsa.bytes_val[0] == 0x0a && g_alsa.bytes_val[1] == 0xff, "write regular bytes");
        char *av3[] = { "tinymix", "Test Bytes", "256" };
        CHECK(run_tm(av3, 3, out, sizeof(out)) == EINVAL, "byte >255 rejected");
    }

    /* 6. P0-1 TLV_READ (count<8, header len < req, huge header clamp, bad/over kernel length) */
    {
        char *av1[] = { "tinymix", "-v", "Test TLV Small" };
        CHECK(run_tm(av1, 3, out, sizeof(out)) == 0, "TLV count=4 (<8) succeeds");
        CHECK(g_alsa.last_tlv_read_req_len == 12u, "TLV_READ allocates 8B header + 4B payload (12B)");
        CHECK(strcmp(out, " de ad be ef\n") == 0, "TLV count=4 prints full 4B payload zero truncation");

        char *av2[] = { "tinymix", "-v", "Test TLV Short" };
        CHECK(run_tm(av2, 3, out, sizeof(out)) == 0, "TLV short hdr succeeds");
        CHECK(strcmp(out, " a0 a1 a2 a3 a4 a5\n") == 0, "TLV_READ honors min(tlv[1], req_bytes) == 6");

        char *av3[] = { "tinymix", "-v", "Test TLV HugeHdr" };
        CHECK(run_tm(av3, 3, out, sizeof(out)) == 0, "TLV huge hdr safely clamped");
        CHECK(strcmp(out, " 00 01 02 03 04 05 06 07 08 09 0a 0b 0c 0d 0e 0f\n") == 0,
              "TLV huge hdr clamped to 16B (zero OOB)");

        char *av4[] = { "tinymix", "-v", "Test TLV BadLen" };
        CHECK(run_tm(av4, 3, out, sizeof(out)) == EIO, "TLV kernel len < 8 returns EIO");

        char *av5[] = { "tinymix", "-v", "Test TLV OverLen" };
        CHECK(run_tm(av5, 3, out, sizeof(out)) == EIO, "TLV kernel len > buf returns EIO");
    }

    /* 7. TLV_WRITE layout & rc==0 (no Android ENOENT bug) */
    {
        char *av[] = { "tinymix", "Test TLV Small", "0xaa", "0xbb", "0xcc" };
        CHECK(run_tm(av, 5, out, sizeof(out)) == 0, "TLV_WRITE returns 0 (not ENOENT)");
        CHECK(g_alsa.tlv_written_hdr[0] == 0u && g_alsa.tlv_written_hdr[1] == 3u &&
              g_alsa.tlv_written_len == 3u &&
              g_alsa.tlv_written[0] == 0xaa && g_alsa.tlv_written[1] == 0xbb &&
              g_alsa.tlv_written[2] == 0xcc,
              "TLV_WRITE sets 8B header [0, 3] + payload");
    }

    /* 8. Error paths & fd hygiene */
    {
        char *av1[] = { "tinymix", "-D", "1" };
        CHECK(run_tm(av1, 3, out, sizeof(out)) == ENODEV, "missing card -> ENODEV");
        char *av2[] = { "tinymix", "-D", "999" };
        CHECK(run_tm(av2, 3, out, sizeof(out)) == EINVAL, "invalid card -> EINVAL");
        char *av3[] = { "tinymix", "No Such Control" };
        CHECK(run_tm(av3, 2, out, sizeof(out)) == ENOENT, "unknown ctl -> ENOENT");
        CHECK(g_alsa.open_cnt == g_alsa.close_cnt, "mock fd open_cnt == close_cnt (0 leak)");
    }

    printf("SUMMARY_TINYMIX_MOCK pass=%d fail=%d\n", g_pass, g_fail);
    return (g_fail == 0) ? 0 : 1;
}
