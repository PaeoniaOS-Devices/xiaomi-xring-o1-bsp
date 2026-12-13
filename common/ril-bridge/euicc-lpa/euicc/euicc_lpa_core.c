/* SPDX-License-Identifier: Apache-2.0
 * euicc_lpa_core.c - baseline Full GSMA SGP.22 v2.x ES10a/b/c APDU, BER-TLV & Dual-Slot Mock Engine
 * ZERO fchmod(), ZERO abort(), ZERO emutls, thread-safe mock card with pthread_mutex_t.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "euicc_lpa_core.h"

#include <ctype.h>
#include <errno.h>
#include <poll.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <sys/un.h>
#include <unistd.h>

uint8_t euicc_encode_logical_cla(uint8_t base_cla, int channel_id)
{
    if (channel_id <= 0) return base_cla;
    if (channel_id <= 3) {
        return (uint8_t)((base_cla & 0xFCu) | (uint8_t)(channel_id & 0x03));
    }
    if (channel_id <= 19) {
        uint8_t cls = (base_cla & 0x80u) ? 0xC0u : 0x40u;
        return (uint8_t)(cls | (uint8_t)((channel_id - 4) & 0x0F));
    }
    return base_cla;
}

static int hex_nibble(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

int euicc_hex_to_bytes(const char *hex, uint8_t *out, size_t cap, size_t *out_len)
{
    if (!hex || !out || !out_len) return -EINVAL;
    size_t slen = strlen(hex);
    if ((slen % 2u) != 0u || (slen / 2u) > cap) return -EINVAL;
    for (size_t i = 0; i < slen / 2u; ++i) {
        int hi = hex_nibble(hex[i * 2u]);
        int lo = hex_nibble(hex[i * 2u + 1u]);
        if (hi < 0 || lo < 0) return -EINVAL;
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    *out_len = slen / 2u;
    return 0;
}

int euicc_bytes_to_hex(const uint8_t *in, size_t len, char *out, size_t cap)
{
    static const char kHex[] = "0123456789ABCDEF";
    if (!out || cap < len * 2u + 1u) return -ENOSPC;
    for (size_t i = 0; i < len; ++i) {
        out[i * 2u]      = kHex[(in[i] >> 4) & 0x0Fu];
        out[i * 2u + 1u] = kHex[in[i] & 0x0Fu];
    }
    out[len * 2u] = '\0';
    return 0;
}

int euicc_bcd_swapped_to_ascii(const uint8_t *bcd, size_t len, char *out, size_t cap)
{
    if (!bcd || !out || cap < len * 2u + 1u) return -EINVAL;
    size_t pos = 0;
    for (size_t i = 0; i < len; ++i) {
        uint8_t lo = bcd[i] & 0x0Fu;
        uint8_t hi = (bcd[i] >> 4) & 0x0Fu;
        if (lo <= 9u) out[pos++] = (char)('0' + lo);
        if (hi <= 9u) out[pos++] = (char)('0' + hi);
    }
    out[pos] = '\0';
    return 0;
}

int euicc_ascii_to_bcd_swapped(const char *ascii, uint8_t *out, size_t cap, size_t *out_len)
{
    if (!ascii || !out || !out_len) return -EINVAL;
    size_t slen = strlen(ascii);
    if (slen == 0u || ((slen + 1u) / 2u) > cap) return -EINVAL;
    size_t pos = 0;
    for (size_t i = 0; i < slen; i += 2u) {
        if (!isdigit((unsigned char)ascii[i])) return -EINVAL;
        uint8_t lo = (uint8_t)(ascii[i] - '0');
        uint8_t hi = 0x0Fu;
        if (i + 1u < slen) {
            if (ascii[i + 1u] == 'F' || ascii[i + 1u] == 'f') {
                hi = 0x0Fu;
            } else if (isdigit((unsigned char)ascii[i + 1u])) {
                hi = (uint8_t)(ascii[i + 1u] - '0');
            } else {
                return -EINVAL;
            }
        }
        out[pos++] = (uint8_t)((hi << 4) | lo);
    }
    *out_len = pos;
    return 0;
}

/* ================= 3GPP TS 27.007 AT Codec ================= */
int euicc_at_format_ccho(const char *aid_hex, char *out, size_t cap)
{
    if (!aid_hex || !out) return -EINVAL;
    int n = snprintf(out, cap, "AT+CCHO=\"%s\"\r", aid_hex);
    return (n > 0 && (size_t)n < cap) ? 0 : -ENOSPC;
}

int euicc_at_parse_ccho(const char *resp, int *out_ch)
{
    if (!resp || !out_ch) return -EINVAL;
    const char *p = strstr(resp, "+CCHO:");
    if (!p) return -ENOENT;
    p += 6;
    while (*p == ' ' || *p == '\t') p++;
    int ch = atoi(p);
    if (ch <= 0 || ch > 19) return -EPROTO;
    *out_ch = ch;
    return 0;
}

int euicc_at_format_cgla(int ch, const uint8_t *apdu, size_t apdu_len, char *out, size_t cap)
{
    char hex[1040];
    if (euicc_bytes_to_hex(apdu, apdu_len, hex, sizeof(hex)) != 0) return -ENOSPC;
    int n = snprintf(out, cap, "AT+CGLA=%d,%zu,\"%s\"\r", ch, apdu_len * 2u, hex);
    return (n > 0 && (size_t)n < cap) ? 0 : -ENOSPC;
}

int euicc_at_parse_cgla(const char *resp, uint8_t *out_data, size_t cap, size_t *out_len,
                        uint8_t *out_sw1, uint8_t *out_sw2)
{
    if (!resp || !out_data || !out_len || !out_sw1 || !out_sw2) return -EINVAL;
    const char *p = strstr(resp, "+CGLA:");
    if (!p) return -ENOENT;
    const char *q1 = strchr(p, '"');
    if (!q1) return -EPROTO;
    const char *q2 = strchr(q1 + 1, '"');
    if (!q2) return -EPROTO;
    size_t hlen = (size_t)(q2 - (q1 + 1));
    if (hlen < 4u || (hlen % 2u) != 0u) return -EPROTO;

    char hex[1040];
    if (hlen >= sizeof(hex)) return -EMSGSIZE;
    memcpy(hex, q1 + 1, hlen);
    hex[hlen] = '\0';

    uint8_t raw[520];
    size_t rlen = 0;
    if (euicc_hex_to_bytes(hex, raw, sizeof(raw), &rlen) != 0 || rlen < 2u) return -EPROTO;
    *out_sw1 = raw[rlen - 2u];
    *out_sw2 = raw[rlen - 1u];
    size_t dlen = rlen - 2u;
    if (dlen > cap) return -ENOSPC;
    if (dlen > 0u) memcpy(out_data, raw, dlen);
    *out_len = dlen;
    return 0;
}

int euicc_at_format_cchc(int ch, char *out, size_t cap)
{
    int n = snprintf(out, cap, "AT+CCHC=%d\r", ch);
    return (n > 0 && (size_t)n < cap) ? 0 : -ENOSPC;
}

/* ================= BER-TLV Decoder & Encoder ================= */
int euicc_ber_next(const uint8_t *buf, size_t total, size_t *off, struct euicc_ber_tlv *out)
{
    if (!buf || !off || !out) return -EINVAL;
    if (*off >= total) return 0;
    size_t pos = *off;
    uint32_t tag = buf[pos++];
    if ((tag & 0x1Fu) == 0x1Fu) {
        if (pos >= total) return -EPROTO;
        tag = (tag << 8) | buf[pos++];
        if ((tag & 0x80u) != 0u) {
            if (pos >= total) return -EPROTO;
            tag = (tag << 8) | buf[pos++];
        }
    }
    if (pos >= total) return -EPROTO;
    size_t len = buf[pos++];
    if (len == 0x81u) {
        if (pos >= total) return -EPROTO;
        len = buf[pos++];
    } else if (len == 0x82u) {
        if (pos + 2u > total) return -EPROTO;
        len = ((size_t)buf[pos] << 8) | (size_t)buf[pos + 1u];
        pos += 2u;
    } else if (len == 0x83u) {
        if (pos + 3u > total) return -EPROTO;
        len = ((size_t)buf[pos] << 16) | ((size_t)buf[pos + 1u] << 8) | (size_t)buf[pos + 2u];
        pos += 3u;
    } else if ((len & 0x80u) != 0u) {
        return -EPROTO;
    }
    if (len > total || pos > total - len) return -EPROTO;
    out->tag = tag;
    out->val = buf + pos;
    out->len = len;
    *off = pos + len;
    return 1;
}

int euicc_ber_put_tlv(uint8_t *out, size_t cap, size_t *off, uint32_t tag,
                      const uint8_t *val, size_t len)
{
    if (!out || !off) return -EINVAL;
    size_t tlen = (tag > 0xFFFFu) ? 3u : ((tag > 0xFFu) ? 2u : 1u);
    size_t llen = (len < 128u) ? 1u : ((len <= 255u) ? 2u : ((len <= 65535u) ? 3u : 4u));
    if (*off + tlen + llen + len > cap) return -ENOSPC;
    if (tlen == 3u) {
        out[(*off)++] = (uint8_t)((tag >> 16) & 0xFFu);
        out[(*off)++] = (uint8_t)((tag >> 8) & 0xFFu);
        out[(*off)++] = (uint8_t)(tag & 0xFFu);
    } else if (tlen == 2u) {
        out[(*off)++] = (uint8_t)((tag >> 8) & 0xFFu);
        out[(*off)++] = (uint8_t)(tag & 0xFFu);
    } else {
        out[(*off)++] = (uint8_t)(tag & 0xFFu);
    }
    if (len < 128u) {
        out[(*off)++] = (uint8_t)len;
    } else if (len <= 255u) {
        out[(*off)++] = 0x81u;
        out[(*off)++] = (uint8_t)len;
    } else if (len <= 65535u) {
        out[(*off)++] = 0x82u;
        out[(*off)++] = (uint8_t)((len >> 8) & 0xFFu);
        out[(*off)++] = (uint8_t)(len & 0xFFu);
    } else {
        out[(*off)++] = 0x83u;
        out[(*off)++] = (uint8_t)((len >> 16) & 0xFFu);
        out[(*off)++] = (uint8_t)((len >> 8) & 0xFFu);
        out[(*off)++] = (uint8_t)(len & 0xFFu);
    }
    if (len > 0u && val) {
        memcpy(out + *off, val, len);
        *off += len;
    }
    return 0;
}

static uint64_t ber_read_uint(const uint8_t *v, size_t len)
{
    uint64_t acc = 0u;
    size_t n = (len > 8u) ? 8u : len;
    for (size_t i = 0; i < n; ++i) {
        acc = (acc << 8) | (uint64_t)v[i];
    }
    return acc;
}

static size_t ber_encode_uint(uint64_t val, uint8_t out[8])
{
    uint8_t tmp[8];
    size_t n = 0u;
    do {
        tmp[n++] = (uint8_t)(val & 0xFFu);
        val >>= 8;
    } while (val > 0u && n < 8u);
    for (size_t i = 0; i < n; ++i) {
        out[i] = tmp[n - 1u - i];
    }
    return n;
}

/* ================= ES10x Store Data (0xE2) + GET RESPONSE (0x61/0x6C) ================= */
int euicc_es10x_transact(struct euicc_apdu_transport *tr,
                         uint16_t slot_id, int ch,
                         const uint8_t *cmd_der, size_t cmd_len,
                         size_t max_block_size,
                         uint8_t *resp_der, size_t resp_cap, size_t *resp_len)
{
    if (!tr || !tr->transmit_apdu || !cmd_der || cmd_len == 0u || !resp_der || !resp_len) return -EINVAL;
    if (max_block_size == 0u || max_block_size > 255u) max_block_size = 250u;

    uint8_t cla = euicc_encode_logical_cla(0x80u, ch);
    size_t sent = 0u;
    uint8_t blk = 0u;
    uint8_t chunk[260];
    size_t clen = 0u;
    uint8_t sw1 = 0u, sw2 = 0u;
    size_t total_out = 0u;

    while (sent < cmd_len) {
        size_t take = cmd_len - sent;
        uint8_t p1 = 0x91u; /* Last block */
        if (take > max_block_size) {
            take = max_block_size;
            p1 = 0x11u; /* More blocks follow */
        }
        clen = 0u;
        int rc = tr->transmit_apdu(tr->ctx, slot_id, ch, cla, 0xE2u, p1, blk,
                                   cmd_der + sent, take, 0x00,
                                   chunk, sizeof(chunk), &clen, &sw1, &sw2);
        if (rc != 0) return rc;
        sent += take;
        blk = (uint8_t)(blk + 1u);

        if (p1 == 0x11u) {
            if (sw1 != 0x90u || sw2 != 0x00u) return -EIO;
            continue;
        }

        if (clen > 0u) {
            if (total_out + clen > resp_cap) return -ENOSPC;
            memcpy(resp_der + total_out, chunk, clen);
            total_out += clen;
        }

        int guard = 0;
        while ((sw1 == 0x61u || sw1 == 0x6Cu) && guard < 256) {
            guard++;
            uint8_t get_cla = euicc_encode_logical_cla(0x00u, ch);
            clen = 0u;
            rc = tr->transmit_apdu(tr->ctx, slot_id, ch, get_cla, 0xC0u, 0x00u, 0x00u,
                                   NULL, 0u, (int)sw2,
                                   chunk, sizeof(chunk), &clen, &sw1, &sw2);
            if (rc != 0) return rc;
            if (clen > 0u) {
                if (total_out + clen > resp_cap) return -ENOSPC;
                memcpy(resp_der + total_out, chunk, clen);
                total_out += clen;
            }
        }
        if (sw1 != 0x90u || sw2 != 0x00u) {
            return -EIO;
        }
    }

    *resp_len = total_out;
    return 0;
}

/* ================= GSMA SGP.22 ES10a ================= */
int euicc_es10a_get_configured_addresses(struct euicc_apdu_transport *tr,
                                         uint16_t slot_id, int ch,
                                         struct euicc_configured_addresses *out_addr)
{
    if (!out_addr) return -EINVAL;
    memset(out_addr, 0, sizeof(*out_addr));
    static const uint8_t kCmd[] = { 0xBFu, 0x3Cu, 0x00u };
    uint8_t resp[512];
    size_t rlen = 0u;
    int rc = euicc_es10x_transact(tr, slot_id, ch, kCmd, sizeof(kCmd), 250u, resp, sizeof(resp), &rlen);
    if (rc != 0) return rc;

    size_t off = 0u;
    struct euicc_ber_tlv outer, fld;
    if (euicc_ber_next(resp, rlen, &off, &outer) != 1 || outer.tag != 0xBF3Cu) return -EPROTO;
    size_t ioff = 0u;
    while (euicc_ber_next(outer.val, outer.len, &ioff, &fld) == 1) {
        if (fld.tag == 0x80u) {
            size_t n = fld.len < sizeof(out_addr->default_dp_address) - 1u ? fld.len : sizeof(out_addr->default_dp_address) - 1u;
            memcpy(out_addr->default_dp_address, fld.val, n);
            out_addr->default_dp_address[n] = '\0';
        } else if (fld.tag == 0x81u) {
            size_t n = fld.len < sizeof(out_addr->root_ds_address) - 1u ? fld.len : sizeof(out_addr->root_ds_address) - 1u;
            memcpy(out_addr->root_ds_address, fld.val, n);
            out_addr->root_ds_address[n] = '\0';
        }
    }
    return 0;
}

/* ================= GSMA SGP.22 ES10b ================= */
int euicc_es10b_get_challenge(struct euicc_apdu_transport *tr, uint16_t slot_id, int ch,
                              uint8_t out_challenge[16])
{
    if (!out_challenge) return -EINVAL;
    static const uint8_t kCmd[] = { 0xBFu, 0x2Eu, 0x00u };
    uint8_t resp[128];
    size_t rlen = 0u;
    int rc = euicc_es10x_transact(tr, slot_id, ch, kCmd, sizeof(kCmd), 250u, resp, sizeof(resp), &rlen);
    if (rc != 0) return rc;

    size_t off = 0u;
    struct euicc_ber_tlv outer, inner;
    if (euicc_ber_next(resp, rlen, &off, &outer) != 1 || outer.tag != 0xBF2Eu) return -EPROTO;
    size_t ioff = 0u;
    while (euicc_ber_next(outer.val, outer.len, &ioff, &inner) == 1) {
        if (inner.tag == 0x80u && inner.len == 16u) {
            memcpy(out_challenge, inner.val, 16u);
            return 0;
        }
    }
    return -EPROTO;
}

int euicc_es10b_get_euicc_info1(struct euicc_apdu_transport *tr, uint16_t slot_id, int ch,
                                uint8_t *out_der, size_t out_cap, size_t *out_len)
{
    if (!out_der || !out_len) return -EINVAL;
    static const uint8_t kCmd[] = { 0xBFu, 0x20u, 0x00u };
    int rc = euicc_es10x_transact(tr, slot_id, ch, kCmd, sizeof(kCmd), 250u, out_der, out_cap, out_len);
    if (rc != 0) return rc;
    size_t off = 0u;
    struct euicc_ber_tlv outer;
    if (euicc_ber_next(out_der, *out_len, &off, &outer) != 1 || outer.tag != 0xBF20u) return -EPROTO;
    return 0;
}

int euicc_es10b_get_euicc_info2(struct euicc_apdu_transport *tr, uint16_t slot_id, int ch,
                                struct euicc_info2 *out_info)
{
    if (!out_info) return -EINVAL;
    memset(out_info, 0, sizeof(*out_info));
    static const uint8_t kCmd[] = { 0xBFu, 0x22u, 0x00u };
    size_t rlen = 0u;
    int rc = euicc_es10x_transact(tr, slot_id, ch, kCmd, sizeof(kCmd), 250u,
                                  out_info->raw_der, sizeof(out_info->raw_der), &rlen);
    if (rc != 0) return rc;
    out_info->raw_der_len = rlen;

    size_t off = 0u;
    struct euicc_ber_tlv outer, fld;
    if (euicc_ber_next(out_info->raw_der, rlen, &off, &outer) != 1 || outer.tag != 0xBF22u) return -EPROTO;
    size_t ioff = 0u;
    while (euicc_ber_next(outer.val, outer.len, &ioff, &fld) == 1) {
        if (fld.tag == 0x81u && fld.len >= 3u) {
            snprintf(out_info->profile_version, sizeof(out_info->profile_version),
                     "%u.%u.%u", fld.val[0], fld.val[1], fld.val[2]);
        } else if (fld.tag == 0x82u && fld.len >= 3u) {
            snprintf(out_info->svn, sizeof(out_info->svn),
                     "%u.%u.%u", fld.val[0], fld.val[1], fld.val[2]);
        } else if (fld.tag == 0x83u && fld.len >= 3u) {
            snprintf(out_info->euicc_fw_ver, sizeof(out_info->euicc_fw_ver),
                     "%u.%u.%u", fld.val[0], fld.val[1], fld.val[2]);
        } else if (fld.tag == 0x84u) {
            /* extCardResource nested TLV */
            size_t eoff = 0u;
            struct euicc_ber_tlv ef;
            while (euicc_ber_next(fld.val, fld.len, &eoff, &ef) == 1) {
                if (ef.tag == 0x81u) out_info->installed_apps = (uint32_t)ber_read_uint(ef.val, ef.len);
                else if (ef.tag == 0x82u) out_info->free_nvram_bytes = (uint32_t)ber_read_uint(ef.val, ef.len);
                else if (ef.tag == 0x83u) out_info->free_ram_bytes = (uint32_t)ber_read_uint(ef.val, ef.len);
            }
        }
    }
    return 0;
}

int euicc_es10b_authenticate_server(struct euicc_apdu_transport *tr, uint16_t slot_id, int ch,
                                    const uint8_t *server_signed1, size_t ss1_len,
                                    const uint8_t *server_sig1, size_t sig1_len,
                                    const uint8_t *ci_pkid, size_t ci_len,
                                    const uint8_t *server_cert, size_t cert_len,
                                    const char *matching_id,
                                    uint8_t *out_resp_der, size_t out_cap, size_t *out_len)
{
    if (!server_signed1 || !server_sig1 || !ci_pkid || !server_cert || !out_resp_der || !out_len) {
        return -EINVAL;
    }
    uint8_t *body = (uint8_t *)malloc(4096u);
    uint8_t *cmd  = (uint8_t *)malloc(4200u);
    if (!body || !cmd) {
        free(body); free(cmd);
        return -ENOMEM;
    }
    size_t boff = 0u;
    int rc = 0;

    if (boff + ss1_len + sig1_len + ci_len + cert_len + 256u > 4096u) {
        rc = -ENOSPC;
        goto out;
    }
    memcpy(body + boff, server_signed1, ss1_len); boff += ss1_len;
    memcpy(body + boff, server_sig1, sig1_len);   boff += sig1_len;
    memcpy(body + boff, ci_pkid, ci_len);         boff += ci_len;
    memcpy(body + boff, server_cert, cert_len);   boff += cert_len;

    /* Build ctxParams1 (0xA0 -> 0xA0: 0x80 matchingId + 0xA1 deviceInfo) */
    uint8_t ctx_common[256];
    size_t ccoff = 0u;
    const char *mid = matching_id ? matching_id : "";
    rc = euicc_ber_put_tlv(ctx_common, sizeof(ctx_common), &ccoff, 0x80u, (const uint8_t *)mid, strlen(mid));
    if (rc != 0) goto out;
    /* Minimal deviceInfo (0xA1 -> 0x80 TAC 4B + 0xA1 deviceCapabilities empty) */
    static const uint8_t kTac[4] = { 0x35u, 0x99u, 0x00u, 0x00u };
    uint8_t dev_info[32];
    size_t dioff = 0u;
    (void)euicc_ber_put_tlv(dev_info, sizeof(dev_info), &dioff, 0x80u, kTac, sizeof(kTac));
    (void)euicc_ber_put_tlv(dev_info, sizeof(dev_info), &dioff, 0xA1u, NULL, 0u);
    rc = euicc_ber_put_tlv(ctx_common, sizeof(ctx_common), &ccoff, 0xA1u, dev_info, dioff);
    if (rc != 0) goto out;

    uint8_t ctx1[300];
    size_t c1off = 0u;
    rc = euicc_ber_put_tlv(ctx1, sizeof(ctx1), &c1off, 0xA0u, ctx_common, ccoff);
    if (rc != 0) goto out;
    rc = euicc_ber_put_tlv(body, 4096u, &boff, 0xA0u, ctx1, c1off);
    if (rc != 0) goto out;

    size_t coff = 0u;
    rc = euicc_ber_put_tlv(cmd, 4200u, &coff, 0xBF38u, body, boff);
    if (rc != 0) goto out;

    rc = euicc_es10x_transact(tr, slot_id, ch, cmd, coff, 250u, out_resp_der, out_cap, out_len);
    if (rc == 0) {
        size_t roff = 0u;
        struct euicc_ber_tlv outer;
        if (euicc_ber_next(out_resp_der, *out_len, &roff, &outer) != 1 || outer.tag != 0xBF38u) {
            rc = -EPROTO;
        }
    }
out:
    free(body);
    free(cmd);
    return rc;
}

int euicc_es10b_prepare_download(struct euicc_apdu_transport *tr, uint16_t slot_id, int ch,
                                 const uint8_t *smdp_signed2, size_t ss2_len,
                                 const uint8_t *smdp_sig2, size_t sig2_len,
                                 const uint8_t *hash_cc32,
                                 const uint8_t *smdp_cert, size_t cert_len,
                                 uint8_t *out_resp_der, size_t out_cap, size_t *out_len)
{
    if (!smdp_signed2 || !smdp_sig2 || !smdp_cert || !out_resp_der || !out_len) return -EINVAL;
    uint8_t *body = (uint8_t *)malloc(4096u);
    uint8_t *cmd  = (uint8_t *)malloc(4200u);
    if (!body || !cmd) {
        free(body); free(cmd);
        return -ENOMEM;
    }
    size_t boff = 0u;
    int rc = 0;

    if (ss2_len + sig2_len + cert_len + 64u > 4096u) {
        rc = -ENOSPC;
        goto out;
    }
    memcpy(body + boff, smdp_signed2, ss2_len); boff += ss2_len;
    memcpy(body + boff, smdp_sig2, sig2_len);   boff += sig2_len;
    if (hash_cc32) {
        rc = euicc_ber_put_tlv(body, 4096u, &boff, 0x04u, hash_cc32, 32u);
        if (rc != 0) goto out;
    }
    memcpy(body + boff, smdp_cert, cert_len);   boff += cert_len;

    size_t coff = 0u;
    rc = euicc_ber_put_tlv(cmd, 4200u, &coff, 0xBF21u, body, boff);
    if (rc != 0) goto out;

    rc = euicc_es10x_transact(tr, slot_id, ch, cmd, coff, 250u, out_resp_der, out_cap, out_len);
    if (rc == 0) {
        size_t roff = 0u;
        struct euicc_ber_tlv outer;
        if (euicc_ber_next(out_resp_der, *out_len, &roff, &outer) != 1 || outer.tag != 0xBF21u) {
            rc = -EPROTO;
        }
    }
out:
    free(body);
    free(cmd);
    return rc;
}

int euicc_es10b_load_bpp(struct euicc_apdu_transport *tr, uint16_t slot_id, int ch,
                         const uint8_t *bpp_der, size_t bpp_len,
                         size_t max_apdu_block,
                         struct euicc_bpp_install_result *out_res)
{
    if (!tr || !bpp_der || bpp_len == 0u || !out_res) return -EINVAL;
    memset(out_res, 0, sizeof(*out_res));
    out_res->final_result = -1;
    if (max_apdu_block == 0u || max_apdu_block > 255u) max_apdu_block = 240u;

    /* Verify outer 0xBF36 tag or wrap if caller passed raw body */
    uint8_t resp[2048];
    size_t rlen = 0u;
    int rc = euicc_es10x_transact(tr, slot_id, ch, bpp_der, bpp_len,
                                  max_apdu_block, resp, sizeof(resp), &rlen);
    if (rc != 0) return rc;

    /* Parse ProfileInstallationResult (0xBF37) */
    size_t off = 0u;
    struct euicc_ber_tlv outer, data_tlv, fld, sub;
    if (euicc_ber_next(resp, rlen, &off, &outer) != 1 || outer.tag != 0xBF37u) return -EPROTO;
    size_t ioff = 0u;
    while (euicc_ber_next(outer.val, outer.len, &ioff, &data_tlv) == 1) {
        if (data_tlv.tag != 0xBF27u) continue;
        size_t doff = 0u;
        while (euicc_ber_next(data_tlv.val, data_tlv.len, &doff, &fld) == 1) {
            if (fld.tag == 0xBF2Fu) {
                size_t noff = 0u;
                while (euicc_ber_next(fld.val, fld.len, &noff, &sub) == 1) {
                    if (sub.tag == 0x80u) {
                        out_res->seq_number = ber_read_uint(sub.val, sub.len);
                    } else if (sub.tag == 0x5Au) {
                        (void)euicc_bcd_swapped_to_ascii(sub.val, sub.len, out_res->iccid, sizeof(out_res->iccid));
                    }
                }
            } else if (fld.tag == 0xA2u) {
                size_t foff = 0u;
                if (euicc_ber_next(fld.val, fld.len, &foff, &sub) == 1) {
                    if (sub.tag == 0xA0u) {
                        out_res->final_result = 0; /* successResult */
                    } else if (sub.tag == 0xA1u) {
                        out_res->final_result = 1; /* errorResult */
                        size_t eoff = 0u;
                        struct euicc_ber_tlv ef;
                        while (euicc_ber_next(sub.val, sub.len, &eoff, &ef) == 1) {
                            if (ef.tag == 0x80u && ef.len >= 1u) out_res->bpp_command_id = ef.val[0];
                            else if (ef.tag == 0x81u && ef.len >= 1u) out_res->error_reason = ef.val[0];
                        }
                    }
                }
            }
        }
    }
    return (out_res->final_result >= 0) ? 0 : -EPROTO;
}

int euicc_es10b_list_notifications(struct euicc_apdu_transport *tr, uint16_t slot_id, int ch,
                                   struct euicc_notification_meta *out_list, size_t max_items,
                                   size_t *out_count)
{
    if (!out_list || !out_count) return -EINVAL;
    *out_count = 0u;
    static const uint8_t kCmd[] = { 0xBFu, 0x28u, 0x00u };
    uint8_t resp[4096];
    size_t rlen = 0u;
    int rc = euicc_es10x_transact(tr, slot_id, ch, kCmd, sizeof(kCmd), 250u, resp, sizeof(resp), &rlen);
    if (rc != 0) return rc;

    size_t off = 0u;
    struct euicc_ber_tlv outer, a0, item, fld;
    if (euicc_ber_next(resp, rlen, &off, &outer) != 1 || outer.tag != 0xBF28u) return -EPROTO;
    size_t loff = 0u;
    if (euicc_ber_next(outer.val, outer.len, &loff, &a0) != 1 || a0.tag != 0xA0u) return -EPROTO;

    size_t ioff = 0u;
    size_t cnt = 0u;
    while (euicc_ber_next(a0.val, a0.len, &ioff, &item) == 1 && cnt < max_items) {
        if (item.tag != 0xBF2Fu) continue;
        struct euicc_notification_meta *m = &out_list[cnt];
        memset(m, 0, sizeof(*m));
        size_t foff = 0u;
        while (euicc_ber_next(item.val, item.len, &foff, &fld) == 1) {
            if (fld.tag == 0x80u) {
                m->seq_number = ber_read_uint(fld.val, fld.len);
            } else if (fld.tag == 0x81u && fld.len >= 1u) {
                m->profile_mgmt_op = (fld.len >= 2u) ? fld.val[1] : fld.val[0];
            } else if (fld.tag == 0x0Cu) {
                size_t n = fld.len < sizeof(m->notification_address) - 1u ? fld.len : sizeof(m->notification_address) - 1u;
                memcpy(m->notification_address, fld.val, n);
                m->notification_address[n] = '\0';
            } else if (fld.tag == 0x5Au) {
                (void)euicc_bcd_swapped_to_ascii(fld.val, fld.len, m->iccid, sizeof(m->iccid));
            }
        }
        cnt++;
    }
    *out_count = cnt;
    return 0;
}

int euicc_es10b_retrieve_notification(struct euicc_apdu_transport *tr, uint16_t slot_id, int ch,
                                      uint64_t seq_number,
                                      uint8_t *out_der, size_t out_cap, size_t *out_len)
{
    if (!out_der || !out_len) return -EINVAL;
    uint8_t seq_raw[8];
    size_t slen = ber_encode_uint(seq_number, seq_raw);
    uint8_t inner[32], sc[40], cmd[64];
    size_t ioff = 0u, scoff = 0u, coff = 0u;
    if (euicc_ber_put_tlv(inner, sizeof(inner), &ioff, 0x80u, seq_raw, slen) != 0) return -ENOSPC;
    if (euicc_ber_put_tlv(sc, sizeof(sc), &scoff, 0xA0u, inner, ioff) != 0) return -ENOSPC;
    if (euicc_ber_put_tlv(cmd, sizeof(cmd), &coff, 0xBF2Bu, sc, scoff) != 0) return -ENOSPC;

    uint8_t resp[2048];
    size_t rlen = 0u;
    int rc = euicc_es10x_transact(tr, slot_id, ch, cmd, coff, 250u, resp, sizeof(resp), &rlen);
    if (rc != 0) return rc;

    size_t off = 0u;
    struct euicc_ber_tlv outer, a0;
    if (euicc_ber_next(resp, rlen, &off, &outer) != 1 || outer.tag != 0xBF2Bu) return -EPROTO;
    size_t loff = 0u;
    if (euicc_ber_next(outer.val, outer.len, &loff, &a0) != 1 || a0.tag != 0xA0u) return -EPROTO;
    if (a0.len == 0u) return -ENOENT;
    if (a0.len > out_cap) return -ENOSPC;
    memcpy(out_der, a0.val, a0.len);
    *out_len = a0.len;
    return 0;
}

int euicc_es10b_remove_notification(struct euicc_apdu_transport *tr, uint16_t slot_id, int ch,
                                    uint64_t seq_number, int *out_es10_rc)
{
    uint8_t seq_raw[8];
    size_t slen = ber_encode_uint(seq_number, seq_raw);
    uint8_t inner[32], cmd[48];
    size_t ioff = 0u, coff = 0u;
    if (euicc_ber_put_tlv(inner, sizeof(inner), &ioff, 0x80u, seq_raw, slen) != 0) return -ENOSPC;
    if (euicc_ber_put_tlv(cmd, sizeof(cmd), &coff, 0xBF30u, inner, ioff) != 0) return -ENOSPC;

    uint8_t resp[128];
    size_t rlen = 0u;
    int rc = euicc_es10x_transact(tr, slot_id, ch, cmd, coff, 250u, resp, sizeof(resp), &rlen);
    if (rc != 0) return rc;

    size_t off = 0u;
    struct euicc_ber_tlv outer, rcode;
    if (euicc_ber_next(resp, rlen, &off, &outer) != 1 || outer.tag != 0xBF30u) return -EPROTO;
    size_t roff = 0u;
    if (euicc_ber_next(outer.val, outer.len, &roff, &rcode) != 1 || rcode.tag != 0x80u || rcode.len < 1u) {
        return -EPROTO;
    }
    if (out_es10_rc) *out_es10_rc = (int)rcode.val[0];
    return 0;
}

/* ================= GSMA SGP.22 ES10c ================= */
int euicc_es10c_get_eid(struct euicc_apdu_transport *tr, uint16_t slot_id, int ch,
                        char out_eid[40])
{
    static const uint8_t kGetEidCmd[] = { 0xBFu, 0x3Eu, 0x03u, 0x5Cu, 0x01u, 0x5Au };
    uint8_t resp[256];
    size_t rlen = 0u;
    int rc = euicc_es10x_transact(tr, slot_id, ch, kGetEidCmd, sizeof(kGetEidCmd),
                                  250u, resp, sizeof(resp), &rlen);
    if (rc != 0) return rc;

    size_t off = 0u;
    struct euicc_ber_tlv outer, inner;
    if (euicc_ber_next(resp, rlen, &off, &outer) != 1 || outer.tag != 0xBF3Eu) return -EPROTO;
    size_t ioff = 0u;
    while (euicc_ber_next(outer.val, outer.len, &ioff, &inner) == 1) {
        if (inner.tag == 0x5Au && inner.len == 16u) {
            return euicc_bytes_to_hex(inner.val, inner.len, out_eid, 40u);
        }
    }
    return -ENOENT;
}

int euicc_es10c_get_profiles_info(struct euicc_apdu_transport *tr, uint16_t slot_id, int ch,
                                  struct euicc_profile_info *out_list, size_t max_items,
                                  size_t *out_count)
{
    if (!out_list || !out_count) return -EINVAL;
    *out_count = 0u;
    static const uint8_t kGetProfilesCmd[] = { 0xBFu, 0x2Du, 0x00u };
    uint8_t resp[4096];
    size_t rlen = 0u;
    int rc = euicc_es10x_transact(tr, slot_id, ch, kGetProfilesCmd, sizeof(kGetProfilesCmd),
                                  250u, resp, sizeof(resp), &rlen);
    if (rc != 0) return rc;

    size_t off = 0u;
    struct euicc_ber_tlv outer, list_ok, prof, fld;
    if (euicc_ber_next(resp, rlen, &off, &outer) != 1 || outer.tag != 0xBF2Du) return -EPROTO;
    size_t loff = 0u;
    if (euicc_ber_next(outer.val, outer.len, &loff, &list_ok) != 1 || list_ok.tag != 0xA0u) return -EPROTO;

    size_t poff = 0u;
    size_t cnt = 0u;
    while (euicc_ber_next(list_ok.val, list_ok.len, &poff, &prof) == 1 && cnt < max_items) {
        if (prof.tag != 0xE3u) continue;
        struct euicc_profile_info *pi = &out_list[cnt];
        memset(pi, 0, sizeof(*pi));
        size_t foff = 0u;
        while (euicc_ber_next(prof.val, prof.len, &foff, &fld) == 1) {
            if (fld.tag == 0x5Au) {
                (void)euicc_bcd_swapped_to_ascii(fld.val, fld.len, pi->iccid, sizeof(pi->iccid));
            } else if (fld.tag == 0x4Fu) {
                (void)euicc_bytes_to_hex(fld.val, fld.len, pi->isdp_aid_hex, sizeof(pi->isdp_aid_hex));
            } else if (fld.tag == 0x9F70u && fld.len >= 1u) {
                pi->state = fld.val[0];
            } else if (fld.tag == 0x90u) {
                size_t n = fld.len < sizeof(pi->nickname) - 1u ? fld.len : sizeof(pi->nickname) - 1u;
                memcpy(pi->nickname, fld.val, n);
                pi->nickname[n] = '\0';
            } else if (fld.tag == 0x91u) {
                size_t n = fld.len < sizeof(pi->spn) - 1u ? fld.len : sizeof(pi->spn) - 1u;
                memcpy(pi->spn, fld.val, n);
                pi->spn[n] = '\0';
            } else if (fld.tag == 0x92u) {
                size_t n = fld.len < sizeof(pi->profile_name) - 1u ? fld.len : sizeof(pi->profile_name) - 1u;
                memcpy(pi->profile_name, fld.val, n);
                pi->profile_name[n] = '\0';
            } else if (fld.tag == 0x95u && fld.len >= 1u) {
                pi->profile_class = fld.val[0];
            }
        }
        cnt++;
    }
    *out_count = cnt;
    return 0;
}

static int es10c_profile_state_op(struct euicc_apdu_transport *tr, uint16_t slot_id, int ch,
                                  uint32_t outer_tag, const char *iccid, bool include_refresh,
                                  bool refresh, int *out_es10_rc)
{
    uint8_t bcd[16];
    size_t bcd_len = 0u;
    if (euicc_ascii_to_bcd_swapped(iccid, bcd, sizeof(bcd), &bcd_len) != 0) return -EINVAL;

    uint8_t body[64];
    size_t boff = 0u;
    if (include_refresh) {
        uint8_t id_wrap[32];
        size_t iwoff = 0u;
        if (euicc_ber_put_tlv(id_wrap, sizeof(id_wrap), &iwoff, 0x5Au, bcd, bcd_len) != 0) return -ENOSPC;
        if (euicc_ber_put_tlv(body, sizeof(body), &boff, 0xA0u, id_wrap, iwoff) != 0) return -ENOSPC;
        uint8_t rflag = refresh ? 0xFFu : 0x00u;
        if (euicc_ber_put_tlv(body, sizeof(body), &boff, 0x81u, &rflag, 1u) != 0) return -ENOSPC;
    } else {
        if (euicc_ber_put_tlv(body, sizeof(body), &boff, 0x5Au, bcd, bcd_len) != 0) return -ENOSPC;
    }

    uint8_t cmd[96];
    size_t coff = 0u;
    if (euicc_ber_put_tlv(cmd, sizeof(cmd), &coff, outer_tag, body, boff) != 0) return -ENOSPC;

    uint8_t resp[128];
    size_t rlen = 0u;
    int rc = euicc_es10x_transact(tr, slot_id, ch, cmd, coff, 250u, resp, sizeof(resp), &rlen);
    if (rc != 0) return rc;

    size_t off = 0u;
    struct euicc_ber_tlv outer, rcode;
    if (euicc_ber_next(resp, rlen, &off, &outer) != 1 || outer.tag != outer_tag) return -EPROTO;
    size_t roff = 0u;
    if (euicc_ber_next(outer.val, outer.len, &roff, &rcode) != 1 || rcode.tag != 0x80u || rcode.len < 1u) {
        return -EPROTO;
    }
    if (out_es10_rc) *out_es10_rc = (int)rcode.val[0];
    return 0;
}

int euicc_es10c_enable_profile(struct euicc_apdu_transport *tr, uint16_t slot_id, int ch,
                               const char *iccid, bool refresh, int *out_es10_rc)
{
    return es10c_profile_state_op(tr, slot_id, ch, 0xBF31u, iccid, true, refresh, out_es10_rc);
}

int euicc_es10c_disable_profile(struct euicc_apdu_transport *tr, uint16_t slot_id, int ch,
                                const char *iccid, bool refresh, int *out_es10_rc)
{
    return es10c_profile_state_op(tr, slot_id, ch, 0xBF32u, iccid, true, refresh, out_es10_rc);
}

int euicc_es10c_delete_profile(struct euicc_apdu_transport *tr, uint16_t slot_id, int ch,
                               const char *iccid, int *out_es10_rc)
{
    return es10c_profile_state_op(tr, slot_id, ch, 0xBF33u, iccid, false, false, out_es10_rc);
}

int euicc_es10c_set_nickname(struct euicc_apdu_transport *tr, uint16_t slot_id, int ch,
                             const char *iccid, const char *nickname, int *out_es10_rc)
{
    if (!iccid || !nickname) return -EINVAL;
    size_t nlen = strlen(nickname);
    if (nlen > 63u) return -EINVAL;

    uint8_t bcd[16];
    size_t bcd_len = 0u;
    if (euicc_ascii_to_bcd_swapped(iccid, bcd, sizeof(bcd), &bcd_len) != 0) return -EINVAL;

    uint8_t body[128], cmd[160];
    size_t boff = 0u, coff = 0u;
    if (euicc_ber_put_tlv(body, sizeof(body), &boff, 0x5Au, bcd, bcd_len) != 0) return -ENOSPC;
    if (euicc_ber_put_tlv(body, sizeof(body), &boff, 0x90u, (const uint8_t *)nickname, nlen) != 0) return -ENOSPC;
    if (euicc_ber_put_tlv(cmd, sizeof(cmd), &coff, 0xBF29u, body, boff) != 0) return -ENOSPC;

    uint8_t resp[128];
    size_t rlen = 0u;
    int rc = euicc_es10x_transact(tr, slot_id, ch, cmd, coff, 250u, resp, sizeof(resp), &rlen);
    if (rc != 0) return rc;

    size_t off = 0u;
    struct euicc_ber_tlv outer, rcode;
    if (euicc_ber_next(resp, rlen, &off, &outer) != 1 || outer.tag != 0xBF29u) return -EPROTO;
    size_t roff = 0u;
    if (euicc_ber_next(outer.val, outer.len, &roff, &rcode) != 1 || rcode.tag != 0x80u || rcode.len < 1u) {
        return -EPROTO;
    }
    if (out_es10_rc) *out_es10_rc = (int)rcode.val[0];
    return 0;
}

/* ================= Deterministic Dual-Slot Mock Physical eUICC Card ================= */
struct mock_profile {
    bool    valid;
    char    iccid[24];
    uint8_t aid[16];
    char    nickname[64];
    char    spn[64];
    char    name[64];
    uint8_t state;
    uint8_t pclass;
};

struct mock_notif {
    bool     valid;
    uint64_t seq;
    uint8_t  op;
    char     addr[128];
    char     iccid[24];
};

struct mock_slot_state {
    bool     has_euicc;
    bool     ch_open[DIJUN_EUICC_MAX_CHANNELS + 1u]; /* 1..4 */
    int      open_ch_cnt;
    uint8_t  eid_raw[16];
    uint32_t free_nvram;
    uint32_t free_ram;
    uint32_t refresh_count;
    uint64_t next_seq;
    uint8_t  last_challenge[16];
    bool     require_cc;
    uint8_t  expected_hash_cc[32];
    char     pending_matching_id[64];
    char     default_dp[128];
    char     root_ds[128];
    struct mock_profile profiles[EUICC_MAX_PROFILES];
    struct mock_notif   notifs[EUICC_MAX_NOTIFICATIONS];

    uint8_t *cmd_buf;
    size_t   cmd_cap;
    size_t   cmd_len;

    uint8_t *resp_buf;
    size_t   resp_cap;
    size_t   resp_len;
    size_t   resp_off;
};

struct euicc_mock_card {
    pthread_mutex_t        mu;
    size_t                 max_resp_chunk;
    struct mock_slot_state slots[DIJUN_EUICC_MAX_SLOTS];
};

static void mock_add_notif(struct mock_slot_state *st, uint8_t op, const char *addr, const char *iccid)
{
    for (size_t i = 0; i < EUICC_MAX_NOTIFICATIONS; ++i) {
        if (!st->notifs[i].valid) {
            st->notifs[i].valid = true;
            st->notifs[i].seq   = ++st->next_seq;
            st->notifs[i].op    = op;
            snprintf(st->notifs[i].addr, sizeof(st->notifs[i].addr), "%s", addr ? addr : st->default_dp);
            snprintf(st->notifs[i].iccid, sizeof(st->notifs[i].iccid), "%s", iccid ? iccid : "");
            return;
        }
    }
}

static void init_mock_slot(struct mock_slot_state *st, uint16_t slot_id, bool has_euicc)
{
    memset(st, 0, sizeof(*st));
    st->has_euicc = has_euicc;
    st->cmd_cap   = EUICC_MAX_DER_LEN;
    st->resp_cap  = 8192u;
    st->cmd_buf   = (uint8_t *)calloc(1u, st->cmd_cap);
    st->resp_buf  = (uint8_t *)calloc(1u, st->resp_cap);
    st->free_nvram = (slot_id == 0u) ? 393216u : 524288u; /* 384 KiB / 512 KiB */
    st->free_ram   = 32768u;
    st->next_seq   = (uint64_t)(slot_id * 100u + 1u);
    snprintf(st->default_dp, sizeof(st->default_dp), "smdp.test.gsma.example");
    snprintf(st->root_ds, sizeof(st->root_ds), "lpa.ds.gsma.com");

    /* GSMA SGP.23 standard test EIDs (zero PII):
     *   Slot 0: 89049032000001000000000000000001
     *   Slot 1: 89049032000001000000000000000002
     */
    static const uint8_t kEidBase[16] = {
        0x89u, 0x04u, 0x90u, 0x32u, 0x00u, 0x00u, 0x01u, 0x00u,
        0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x01u
    };
    memcpy(st->eid_raw, kEidBase, 16u);
    st->eid_raw[15] = (uint8_t)(0x01u + slot_id);

    if (!has_euicc) return;

    if (slot_id == 0u) {
        st->profiles[0].valid = true;
        snprintf(st->profiles[0].iccid, sizeof(st->profiles[0].iccid), "8900010000000000001");
        memset(st->profiles[0].aid, 0xA0, 16u); st->profiles[0].aid[15] = 0x01u;
        snprintf(st->profiles[0].nickname, sizeof(st->profiles[0].nickname), "主力 5G 测试卡");
        snprintf(st->profiles[0].spn, sizeof(st->profiles[0].spn), "SGP23-Carrier-A");
        snprintf(st->profiles[0].name, sizeof(st->profiles[0].name), "5G-Test-Profile-A");
        st->profiles[0].state  = 1u;
        st->profiles[0].pclass = 2u;

        st->profiles[1].valid = true;
        snprintf(st->profiles[1].iccid, sizeof(st->profiles[1].iccid), "8900010000000000002");
        memset(st->profiles[1].aid, 0xA0, 16u); st->profiles[1].aid[15] = 0x02u;
        snprintf(st->profiles[1].nickname, sizeof(st->profiles[1].nickname), "漫游备用卡");
        snprintf(st->profiles[1].spn, sizeof(st->profiles[1].spn), "SGP23-Roaming-B");
        snprintf(st->profiles[1].name, sizeof(st->profiles[1].name), "Roaming-Test-B");
        st->profiles[1].state  = 0u;
        st->profiles[1].pclass = 2u;
    } else {
        st->profiles[0].valid = true;
        snprintf(st->profiles[0].iccid, sizeof(st->profiles[0].iccid), "8900010000000000003");
        memset(st->profiles[0].aid, 0xA0, 16u); st->profiles[0].aid[15] = 0x03u;
        snprintf(st->profiles[0].nickname, sizeof(st->profiles[0].nickname), "副卡流量 eSIM");
        snprintf(st->profiles[0].spn, sizeof(st->profiles[0].spn), "SGP23-Data-C");
        snprintf(st->profiles[0].name, sizeof(st->profiles[0].name), "Data-Test-C");
        st->profiles[0].state  = 1u;
        st->profiles[0].pclass = 2u;
    }
}

struct euicc_mock_card *euicc_mock_card_create_dual(size_t max_resp_chunk, bool slot0_euicc, bool slot1_euicc)
{
    struct euicc_mock_card *c = (struct euicc_mock_card *)calloc(1u, sizeof(*c));
    if (!c) return NULL;
    pthread_mutex_init(&c->mu, NULL);
    c->max_resp_chunk = (max_resp_chunk >= 16u && max_resp_chunk <= 255u) ? max_resp_chunk : 64u;
    init_mock_slot(&c->slots[0], 0u, slot0_euicc);
    init_mock_slot(&c->slots[1], 1u, slot1_euicc);
    if (!c->slots[0].cmd_buf || !c->slots[0].resp_buf || !c->slots[1].cmd_buf || !c->slots[1].resp_buf) {
        euicc_mock_card_destroy(c);
        return NULL;
    }
    return c;
}

struct euicc_mock_card *euicc_mock_card_create(size_t max_resp_chunk)
{
    return euicc_mock_card_create_dual(max_resp_chunk, true, true);
}

void euicc_mock_card_destroy(struct euicc_mock_card *card)
{
    if (!card) return;
    for (uint16_t s = 0u; s < DIJUN_EUICC_MAX_SLOTS; ++s) {
        free(card->slots[s].cmd_buf);
        free(card->slots[s].resp_buf);
    }
    pthread_mutex_destroy(&card->mu);
    free(card);
}

void euicc_mock_card_set_expected_cc(struct euicc_mock_card *card, uint16_t slot_id, const uint8_t hash_cc[32])
{
    if (!card || slot_id >= DIJUN_EUICC_MAX_SLOTS) return;
    pthread_mutex_lock(&card->mu);
    if (hash_cc) {
        card->slots[slot_id].require_cc = true;
        memcpy(card->slots[slot_id].expected_hash_cc, hash_cc, 32u);
    } else {
        card->slots[slot_id].require_cc = false;
    }
    pthread_mutex_unlock(&card->mu);
}

int euicc_mock_card_get_open_channels(const struct euicc_mock_card *card, uint16_t slot_id)
{
    if (!card || slot_id >= DIJUN_EUICC_MAX_SLOTS) return -1;
    struct euicc_mock_card *mc = (struct euicc_mock_card *)(uintptr_t)card;
    pthread_mutex_lock(&mc->mu);
    int v = mc->slots[slot_id].open_ch_cnt;
    pthread_mutex_unlock(&mc->mu);
    return v;
}

uint32_t euicc_mock_card_get_refresh_count(const struct euicc_mock_card *card, uint16_t slot_id)
{
    if (!card || slot_id >= DIJUN_EUICC_MAX_SLOTS) return 0u;
    struct euicc_mock_card *mc = (struct euicc_mock_card *)(uintptr_t)card;
    pthread_mutex_lock(&mc->mu);
    uint32_t v = mc->slots[slot_id].refresh_count;
    pthread_mutex_unlock(&mc->mu);
    return v;
}

static void mock_exec_es10(struct mock_slot_state *st)
{
    st->resp_len = 0u;
    st->resp_off = 0u;
    size_t off = 0u;
    struct euicc_ber_tlv outer;
    if (euicc_ber_next(st->cmd_buf, st->cmd_len, &off, &outer) != 1) return;

    if (outer.tag == 0xBF3Eu) { /* GetEID */
        uint8_t inner[32];
        size_t ioff = 0u;
        (void)euicc_ber_put_tlv(inner, sizeof(inner), &ioff, 0x5Au, st->eid_raw, 16u);
        (void)euicc_ber_put_tlv(st->resp_buf, st->resp_cap, &st->resp_len, 0xBF3Eu, inner, ioff);
    } else if (outer.tag == 0xBF3Cu) { /* ES10a GetEuiccConfiguredAddresses */
        uint8_t inner[300];
        size_t ioff = 0u;
        (void)euicc_ber_put_tlv(inner, sizeof(inner), &ioff, 0x80u, (const uint8_t *)st->default_dp, strlen(st->default_dp));
        (void)euicc_ber_put_tlv(inner, sizeof(inner), &ioff, 0x81u, (const uint8_t *)st->root_ds, strlen(st->root_ds));
        (void)euicc_ber_put_tlv(st->resp_buf, st->resp_cap, &st->resp_len, 0xBF3Cu, inner, ioff);
    } else if (outer.tag == 0xBF2Eu) { /* ES10b GetEUICCChallenge */
        for (size_t i = 0; i < 16u; ++i) {
            st->last_challenge[i] = (uint8_t)(0xA1u + i + st->eid_raw[15]);
        }
        uint8_t inner[32];
        size_t ioff = 0u;
        (void)euicc_ber_put_tlv(inner, sizeof(inner), &ioff, 0x80u, st->last_challenge, 16u);
        (void)euicc_ber_put_tlv(st->resp_buf, st->resp_cap, &st->resp_len, 0xBF2Eu, inner, ioff);
    } else if (outer.tag == 0xBF20u) { /* ES10b GetEUICCInfo1 */
        static const uint8_t kSvn[3] = { 2u, 2u, 1u };
        static const uint8_t kCiPkid[20] = {
            0x81u, 0x37u, 0x0Fu, 0x51u, 0x25u, 0xD0u, 0xB1u, 0xD4u, 0x08u, 0xD4u,
            0xC3u, 0xB2u, 0x32u, 0xE6u, 0xD2u, 0x5Eu, 0x79u, 0x5Bu, 0xEBu, 0xFBu
        };
        uint8_t inner[128], pki[32];
        size_t ioff = 0u, poff = 0u;
        (void)euicc_ber_put_tlv(inner, sizeof(inner), &ioff, 0x82u, kSvn, 3u);
        (void)euicc_ber_put_tlv(pki, sizeof(pki), &poff, 0x04u, kCiPkid, sizeof(kCiPkid));
        (void)euicc_ber_put_tlv(inner, sizeof(inner), &ioff, 0xA9u, pki, poff);
        (void)euicc_ber_put_tlv(inner, sizeof(inner), &ioff, 0xAAu, pki, poff);
        (void)euicc_ber_put_tlv(st->resp_buf, st->resp_cap, &st->resp_len, 0xBF20u, inner, ioff);
    } else if (outer.tag == 0xBF22u) { /* ES10b GetEUICCInfo2 */
        static const uint8_t kProfVer[3] = { 2u, 3u, 0u };
        static const uint8_t kSvn[3]     = { 2u, 2u, 1u };
        static const uint8_t kFwVer[3]   = { 4u, 9u, 1u };
        uint32_t apps = 0u;
        for (size_t i = 0; i < EUICC_MAX_PROFILES; ++i) if (st->profiles[i].valid) apps++;
        uint8_t ext[64], nbuf[8];
        size_t eoff = 0u, nlen = 0u;
        nlen = ber_encode_uint(apps, nbuf);
        (void)euicc_ber_put_tlv(ext, sizeof(ext), &eoff, 0x81u, nbuf, nlen);
        nlen = ber_encode_uint(st->free_nvram, nbuf);
        (void)euicc_ber_put_tlv(ext, sizeof(ext), &eoff, 0x82u, nbuf, nlen);
        nlen = ber_encode_uint(st->free_ram, nbuf);
        (void)euicc_ber_put_tlv(ext, sizeof(ext), &eoff, 0x83u, nbuf, nlen);

        uint8_t inner[128];
        size_t ioff = 0u;
        (void)euicc_ber_put_tlv(inner, sizeof(inner), &ioff, 0x81u, kProfVer, 3u);
        (void)euicc_ber_put_tlv(inner, sizeof(inner), &ioff, 0x82u, kSvn, 3u);
        (void)euicc_ber_put_tlv(inner, sizeof(inner), &ioff, 0x83u, kFwVer, 3u);
        (void)euicc_ber_put_tlv(inner, sizeof(inner), &ioff, 0x84u, ext, eoff);
        (void)euicc_ber_put_tlv(st->resp_buf, st->resp_cap, &st->resp_len, 0xBF22u, inner, ioff);
    } else if (outer.tag == 0xBF38u) { /* ES10b AuthenticateServer */
        /* Extract optional matchingId from ctxParams1 (0xA0 -> 0xA0 -> 0x80) */
        st->pending_matching_id[0] = '\0';
        size_t ioff = 0u;
        struct euicc_ber_tlv t1, t2, t3;
        while (euicc_ber_next(outer.val, outer.len, &ioff, &t1) == 1) {
            if (t1.tag == 0xA0u) {
                size_t joff = 0u;
                while (euicc_ber_next(t1.val, t1.len, &joff, &t2) == 1) {
                    if (t2.tag == 0xA0u) {
                        size_t koff = 0u;
                        while (euicc_ber_next(t2.val, t2.len, &koff, &t3) == 1) {
                            if (t3.tag == 0x80u) {
                                size_t n = t3.len < sizeof(st->pending_matching_id) - 1u ? t3.len : sizeof(st->pending_matching_id) - 1u;
                                memcpy(st->pending_matching_id, t3.val, n);
                                st->pending_matching_id[n] = '\0';
                            }
                        }
                    }
                }
            }
        }
        /* Return authenticateResponseOk (0xBF38 -> 0xA0 -> 0x30 euiccSigned1 + 0x5F37 sig1) */
        uint8_t signed1[64], okbody[128];
        size_t s1off = 0u, okoff = 0u;
        (void)euicc_ber_put_tlv(signed1, sizeof(signed1), &s1off, 0x5Au, st->eid_raw, 16u);
        (void)euicc_ber_put_tlv(signed1, sizeof(signed1), &s1off, 0x80u, st->last_challenge, 16u);
        (void)euicc_ber_put_tlv(okbody, sizeof(okbody), &okoff, 0x30u, signed1, s1off);
        static const uint8_t kMockSig[8] = { 0xE1u, 0x51u, 0x67u, 0x01u, 0x22u, 0x33u, 0x44u, 0x55u };
        (void)euicc_ber_put_tlv(okbody, sizeof(okbody), &okoff, 0x5F37u, kMockSig, sizeof(kMockSig));
        uint8_t a0[160];
        size_t a0off = 0u;
        (void)euicc_ber_put_tlv(a0, sizeof(a0), &a0off, 0xA0u, okbody, okoff);
        (void)euicc_ber_put_tlv(st->resp_buf, st->resp_cap, &st->resp_len, 0xBF38u, a0, a0off);
    } else if (outer.tag == 0xBF21u) { /* ES10b PrepareDownload */
        bool cc_ok = !st->require_cc;
        if (st->require_cc) {
            size_t ioff = 0u;
            struct euicc_ber_tlv t;
            while (euicc_ber_next(outer.val, outer.len, &ioff, &t) == 1) {
                if (t.tag == 0x04u && t.len == 32u &&
                    memcmp(t.val, st->expected_hash_cc, 32u) == 0) {
                    cc_ok = true;
                    break;
                }
            }
        }
        uint8_t a_wrap[96];
        size_t woff = 0u;
        if (cc_ok) {
            uint8_t okbody[64];
            size_t okoff = 0u;
            static const uint8_t kSigned2[8] = { 0xD2u, 0x01u, 0x02u, 0x03u, 0x04u, 0x05u, 0x06u, 0x07u };
            (void)euicc_ber_put_tlv(okbody, sizeof(okbody), &okoff, 0x30u, kSigned2, sizeof(kSigned2));
            (void)euicc_ber_put_tlv(okbody, sizeof(okbody), &okoff, 0x5F37u, kSigned2, sizeof(kSigned2));
            (void)euicc_ber_put_tlv(a_wrap, sizeof(a_wrap), &woff, 0xA0u, okbody, okoff);
        } else {
            uint8_t err_code = 1u; /* invalidConfirmationCode */
            uint8_t errbody[16];
            size_t eoff = 0u;
            (void)euicc_ber_put_tlv(errbody, sizeof(errbody), &eoff, 0x02u, &err_code, 1u);
            (void)euicc_ber_put_tlv(a_wrap, sizeof(a_wrap), &woff, 0xA1u, errbody, eoff);
        }
        (void)euicc_ber_put_tlv(st->resp_buf, st->resp_cap, &st->resp_len, 0xBF21u, a_wrap, woff);
    } else if (outer.tag == 0xBF36u) { /* ES10b LoadBoundProfilePackage */
        /* Extract embedded mock profile metadata inside 0xA1 (storeMetadata) -> 0xBF25 */
        char new_iccid[24] = "8900010000000000009";
        char new_spn[64]   = "SGP23-Downloaded";
        char new_name[64]  = "Downloaded-eSIM";
        char new_nick[64]  = "新下载 eSIM";
        size_t ioff = 0u;
        struct euicc_ber_tlv t1, t2, t3;
        while (euicc_ber_next(outer.val, outer.len, &ioff, &t1) == 1) {
            if (t1.tag == 0xA1u) {
                size_t joff = 0u;
                while (euicc_ber_next(t1.val, t1.len, &joff, &t2) == 1) {
                    if (t2.tag == 0xBF25u) {
                        size_t koff = 0u;
                        while (euicc_ber_next(t2.val, t2.len, &koff, &t3) == 1) {
                            if (t3.tag == 0x5Au) {
                                (void)euicc_bcd_swapped_to_ascii(t3.val, t3.len, new_iccid, sizeof(new_iccid));
                            } else if (t3.tag == 0x91u) {
                                size_t n = t3.len < sizeof(new_spn) - 1u ? t3.len : sizeof(new_spn) - 1u;
                                memcpy(new_spn, t3.val, n); new_spn[n] = '\0';
                            } else if (t3.tag == 0x92u) {
                                size_t n = t3.len < sizeof(new_name) - 1u ? t3.len : sizeof(new_name) - 1u;
                                memcpy(new_name, t3.val, n); new_name[n] = '\0';
                            } else if (t3.tag == 0x90u) {
                                size_t n = t3.len < sizeof(new_nick) - 1u ? t3.len : sizeof(new_nick) - 1u;
                                memcpy(new_nick, t3.val, n); new_nick[n] = '\0';
                            }
                        }
                    }
                }
            }
        }
        bool installed = false;
        for (size_t i = 0; i < EUICC_MAX_PROFILES; ++i) {
            if (!st->profiles[i].valid) {
                st->profiles[i].valid = true;
                snprintf(st->profiles[i].iccid, sizeof(st->profiles[i].iccid), "%s", new_iccid);
                memset(st->profiles[i].aid, 0xA0, 16u);
                st->profiles[i].aid[15] = (uint8_t)(0x10u + i);
                snprintf(st->profiles[i].nickname, sizeof(st->profiles[i].nickname), "%s", new_nick);
                snprintf(st->profiles[i].spn, sizeof(st->profiles[i].spn), "%s", new_spn);
                snprintf(st->profiles[i].name, sizeof(st->profiles[i].name), "%s", new_name);
                st->profiles[i].state  = 0u; /* SGP.22: newly installed profile starts disabled */
                st->profiles[i].pclass = 2u;
                if (st->free_nvram >= 32768u) st->free_nvram -= 32768u;
                mock_add_notif(st, 0x80u, st->default_dp, new_iccid);
                installed = true;
                break;
            }
        }
        /* Build ProfileInstallationResult (0xBF37 -> 0xBF27 -> 0xBF2F + 0xA2) */
        uint8_t nmeta[128], final_r[64], res_data[256];
        size_t noff = 0u, foff = 0u, roff = 0u;
        uint8_t seq_b[8], bcd[16];
        size_t slen = ber_encode_uint(st->next_seq, seq_b), blen = 0u;
        (void)euicc_ber_put_tlv(nmeta, sizeof(nmeta), &noff, 0x80u, seq_b, slen);
        uint8_t op_bits[2] = { 0x04u, 0x80u };
        (void)euicc_ber_put_tlv(nmeta, sizeof(nmeta), &noff, 0x81u, op_bits, 2u);
        (void)euicc_ber_put_tlv(nmeta, sizeof(nmeta), &noff, 0x0Cu, (const uint8_t *)st->default_dp, strlen(st->default_dp));
        if (euicc_ascii_to_bcd_swapped(new_iccid, bcd, sizeof(bcd), &blen) == 0) {
            (void)euicc_ber_put_tlv(nmeta, sizeof(nmeta), &noff, 0x5Au, bcd, blen);
        }
        if (installed) {
            uint8_t ok_inner[8] = { 0x80u, 0x01u, 0x00u };
            (void)euicc_ber_put_tlv(final_r, sizeof(final_r), &foff, 0xA0u, ok_inner, 3u);
        } else {
            uint8_t err_inner[8] = { 0x80u, 0x01u, 0x04u, 0x81u, 0x01u, 0x03u };
            (void)euicc_ber_put_tlv(final_r, sizeof(final_r), &foff, 0xA1u, err_inner, 6u);
        }
        (void)euicc_ber_put_tlv(res_data, sizeof(res_data), &roff, 0xBF2Fu, nmeta, noff);
        (void)euicc_ber_put_tlv(res_data, sizeof(res_data), &roff, 0xA2u, final_r, foff);

        uint8_t bf27[300];
        size_t b27off = 0u;
        (void)euicc_ber_put_tlv(bf27, sizeof(bf27), &b27off, 0xBF27u, res_data, roff);
        (void)euicc_ber_put_tlv(st->resp_buf, st->resp_cap, &st->resp_len, 0xBF37u, bf27, b27off);
    } else if (outer.tag == 0xBF28u) { /* ES10b ListNotification */
        uint8_t nlist[2048];
        size_t noff = 0u;
        for (size_t i = 0; i < EUICC_MAX_NOTIFICATIONS; ++i) {
            if (!st->notifs[i].valid) continue;
            uint8_t item[200], seq_b[8], bcd[16];
            size_t ioff = 0u, slen = ber_encode_uint(st->notifs[i].seq, seq_b), blen = 0u;
            (void)euicc_ber_put_tlv(item, sizeof(item), &ioff, 0x80u, seq_b, slen);
            uint8_t op_b[2] = { 0x04u, st->notifs[i].op };
            (void)euicc_ber_put_tlv(item, sizeof(item), &ioff, 0x81u, op_b, 2u);
            (void)euicc_ber_put_tlv(item, sizeof(item), &ioff, 0x0Cu, (const uint8_t *)st->notifs[i].addr, strlen(st->notifs[i].addr));
            if (euicc_ascii_to_bcd_swapped(st->notifs[i].iccid, bcd, sizeof(bcd), &blen) == 0) {
                (void)euicc_ber_put_tlv(item, sizeof(item), &ioff, 0x5Au, bcd, blen);
            }
            (void)euicc_ber_put_tlv(nlist, sizeof(nlist), &noff, 0xBF2Fu, item, ioff);
        }
        uint8_t a0[2200];
        size_t a0off = 0u;
        (void)euicc_ber_put_tlv(a0, sizeof(a0), &a0off, 0xA0u, nlist, noff);
        (void)euicc_ber_put_tlv(st->resp_buf, st->resp_cap, &st->resp_len, 0xBF28u, a0, a0off);
    } else if (outer.tag == 0xBF2Bu) { /* ES10b RetrieveNotificationsList */
        uint64_t target_seq = 0u;
        size_t ioff = 0u;
        struct euicc_ber_tlv t1, t2;
        if (euicc_ber_next(outer.val, outer.len, &ioff, &t1) == 1 && t1.tag == 0xA0u) {
            size_t joff = 0u;
            if (euicc_ber_next(t1.val, t1.len, &joff, &t2) == 1 && t2.tag == 0x80u) {
                target_seq = ber_read_uint(t2.val, t2.len);
            }
        }
        uint8_t pnotif[256];
        size_t poff = 0u;
        for (size_t i = 0; i < EUICC_MAX_NOTIFICATIONS; ++i) {
            if (!st->notifs[i].valid) continue;
            if (target_seq != 0u && st->notifs[i].seq != target_seq) continue;
            uint8_t item[180], seq_b[8];
            size_t moff = 0u, slen = ber_encode_uint(st->notifs[i].seq, seq_b);
            (void)euicc_ber_put_tlv(item, sizeof(item), &moff, 0x80u, seq_b, slen);
            (void)euicc_ber_put_tlv(item, sizeof(item), &moff, 0x0Cu, (const uint8_t *)st->notifs[i].addr, strlen(st->notifs[i].addr));
            (void)euicc_ber_put_tlv(pnotif, sizeof(pnotif), &poff, 0x30u, item, moff);
            break;
        }
        uint8_t a0[300];
        size_t a0off = 0u;
        (void)euicc_ber_put_tlv(a0, sizeof(a0), &a0off, 0xA0u, pnotif, poff);
        (void)euicc_ber_put_tlv(st->resp_buf, st->resp_cap, &st->resp_len, 0xBF2Bu, a0, a0off);
    } else if (outer.tag == 0xBF30u) { /* ES10b RemoveNotificationFromList */
        uint64_t target_seq = 0u;
        size_t ioff = 0u;
        struct euicc_ber_tlv t1;
        if (euicc_ber_next(outer.val, outer.len, &ioff, &t1) == 1 && t1.tag == 0x80u) {
            target_seq = ber_read_uint(t1.val, t1.len);
        }
        uint8_t res_code = 1u; /* nothingToDelete */
        for (size_t i = 0; i < EUICC_MAX_NOTIFICATIONS; ++i) {
            if (st->notifs[i].valid && st->notifs[i].seq == target_seq) {
                st->notifs[i].valid = false;
                res_code = 0u;
                break;
            }
        }
        uint8_t rinner[8];
        size_t roff = 0u;
        (void)euicc_ber_put_tlv(rinner, sizeof(rinner), &roff, 0x80u, &res_code, 1u);
        (void)euicc_ber_put_tlv(st->resp_buf, st->resp_cap, &st->resp_len, 0xBF30u, rinner, roff);
    } else if (outer.tag == 0xBF2Du) { /* ES10c GetProfilesInfo */
        uint8_t plist[3072];
        size_t poff = 0u;
        for (size_t i = 0; i < EUICC_MAX_PROFILES; ++i) {
            if (!st->profiles[i].valid) continue;
            uint8_t pbody[320];
            size_t b = 0u;
            uint8_t bcd[16];
            size_t blen = 0u;
            (void)euicc_ascii_to_bcd_swapped(st->profiles[i].iccid, bcd, sizeof(bcd), &blen);
            (void)euicc_ber_put_tlv(pbody, sizeof(pbody), &b, 0x5Au, bcd, blen);
            (void)euicc_ber_put_tlv(pbody, sizeof(pbody), &b, 0x4Fu, st->profiles[i].aid, 16u);
            (void)euicc_ber_put_tlv(pbody, sizeof(pbody), &b, 0x9F70u, &st->profiles[i].state, 1u);
            (void)euicc_ber_put_tlv(pbody, sizeof(pbody), &b, 0x90u, (const uint8_t *)st->profiles[i].nickname, strlen(st->profiles[i].nickname));
            (void)euicc_ber_put_tlv(pbody, sizeof(pbody), &b, 0x91u, (const uint8_t *)st->profiles[i].spn, strlen(st->profiles[i].spn));
            (void)euicc_ber_put_tlv(pbody, sizeof(pbody), &b, 0x92u, (const uint8_t *)st->profiles[i].name, strlen(st->profiles[i].name));
            (void)euicc_ber_put_tlv(pbody, sizeof(pbody), &b, 0x95u, &st->profiles[i].pclass, 1u);
            (void)euicc_ber_put_tlv(plist, sizeof(plist), &poff, 0xE3u, pbody, b);
        }
        uint8_t a0[3200];
        size_t aoff = 0u;
        (void)euicc_ber_put_tlv(a0, sizeof(a0), &aoff, 0xA0u, plist, poff);
        (void)euicc_ber_put_tlv(st->resp_buf, st->resp_cap, &st->resp_len, 0xBF2Du, a0, aoff);
    } else if (outer.tag == 0xBF29u) { /* ES10c SetNickname */
        char target_iccid[24] = "";
        char new_nick[64]     = "";
        size_t ioff = 0u;
        struct euicc_ber_tlv t1;
        while (euicc_ber_next(outer.val, outer.len, &ioff, &t1) == 1) {
            if (t1.tag == 0x5Au) {
                (void)euicc_bcd_swapped_to_ascii(t1.val, t1.len, target_iccid, sizeof(target_iccid));
            } else if (t1.tag == 0x90u) {
                size_t n = t1.len < sizeof(new_nick) - 1u ? t1.len : sizeof(new_nick) - 1u;
                memcpy(new_nick, t1.val, n);
                new_nick[n] = '\0';
            }
        }
        uint8_t res_code = 1u; /* iccidNotFound */
        for (size_t i = 0; i < EUICC_MAX_PROFILES; ++i) {
            if (st->profiles[i].valid && strcmp(st->profiles[i].iccid, target_iccid) == 0) {
                snprintf(st->profiles[i].nickname, sizeof(st->profiles[i].nickname), "%s", new_nick);
                res_code = 0u;
                break;
            }
        }
        uint8_t rinner[8];
        size_t roff = 0u;
        (void)euicc_ber_put_tlv(rinner, sizeof(rinner), &roff, 0x80u, &res_code, 1u);
        (void)euicc_ber_put_tlv(st->resp_buf, st->resp_cap, &st->resp_len, 0xBF29u, rinner, roff);
    } else if (outer.tag == 0xBF31u || outer.tag == 0xBF32u || outer.tag == 0xBF33u) {
        char target_iccid[24] = "";
        bool refresh_flag = false;
        size_t ioff = 0u;
        struct euicc_ber_tlv t1, t2;
        while (euicc_ber_next(outer.val, outer.len, &ioff, &t1) == 1) {
            if (t1.tag == 0x5Au) {
                (void)euicc_bcd_swapped_to_ascii(t1.val, t1.len, target_iccid, sizeof(target_iccid));
            } else if (t1.tag == 0xA0u) {
                size_t joff = 0u;
                while (euicc_ber_next(t1.val, t1.len, &joff, &t2) == 1) {
                    if (t2.tag == 0x5Au) {
                        (void)euicc_bcd_swapped_to_ascii(t2.val, t2.len, target_iccid, sizeof(target_iccid));
                    }
                }
            } else if (t1.tag == 0x81u && t1.len >= 1u) {
                refresh_flag = (t1.val[0] != 0u);
            }
        }
        uint8_t res_code = 1u; /* iccidOrAidNotFound */
        for (size_t i = 0; i < EUICC_MAX_PROFILES; ++i) {
            if (!st->profiles[i].valid) continue;
            if (strcmp(st->profiles[i].iccid, target_iccid) != 0) continue;
            if (outer.tag == 0xBF31u) { /* Enable */
                if (st->profiles[i].state == 1u) {
                    res_code = 2u;
                } else {
                    for (size_t k = 0; k < EUICC_MAX_PROFILES; ++k) {
                        if (st->profiles[k].valid) st->profiles[k].state = 0u;
                    }
                    st->profiles[i].state = 1u;
                    if (refresh_flag) st->refresh_count++;
                    mock_add_notif(st, 0x40u, st->default_dp, target_iccid);
                    res_code = 0u;
                }
            } else if (outer.tag == 0xBF32u) { /* Disable */
                if (st->profiles[i].state == 0u) {
                    res_code = 2u;
                } else {
                    st->profiles[i].state = 0u;
                    if (refresh_flag) st->refresh_count++;
                    mock_add_notif(st, 0x20u, st->default_dp, target_iccid);
                    res_code = 0u;
                }
            } else if (outer.tag == 0xBF33u) { /* Delete */
                if (st->profiles[i].state == 1u) {
                    res_code = 2u;
                } else {
                    st->profiles[i].valid = false;
                    st->free_nvram += 32768u;
                    mock_add_notif(st, 0x10u, st->default_dp, target_iccid);
                    res_code = 0u;
                }
            }
            break;
        }
        uint8_t rinner[8];
        size_t roff = 0u;
        (void)euicc_ber_put_tlv(rinner, sizeof(rinner), &roff, 0x80u, &res_code, 1u);
        (void)euicc_ber_put_tlv(st->resp_buf, st->resp_cap, &st->resp_len, outer.tag, rinner, roff);
    }
}

static int mock_open_ch(void *raw, uint16_t slot_id, const char *aid_hex, int *out_ch)
{
    struct euicc_mock_card *c = (struct euicc_mock_card *)raw;
    if (!c || slot_id >= DIJUN_EUICC_MAX_SLOTS || !aid_hex || !out_ch) return -EINVAL;
    if (strcasecmp(aid_hex, DIJUN_EUICC_ISDR_AID_HEX) != 0) return -ENOENT;

    pthread_mutex_lock(&c->mu);
    struct mock_slot_state *st = &c->slots[slot_id];
    if (!st->has_euicc) {
        pthread_mutex_unlock(&c->mu);
        return -ENODEV;
    }
    int chosen = -1;
    for (int ch = 1; ch <= (int)DIJUN_EUICC_MAX_CHANNELS; ++ch) {
        if (!st->ch_open[ch]) {
            st->ch_open[ch] = true;
            st->open_ch_cnt++;
            chosen = ch;
            break;
        }
    }
    if (chosen < 0) {
        pthread_mutex_unlock(&c->mu);
        return -EBUSY;
    }
    st->cmd_len  = 0u;
    st->resp_len = 0u;
    st->resp_off = 0u;
    *out_ch = chosen;
    pthread_mutex_unlock(&c->mu);
    return 0;
}

static int mock_transmit(void *raw, uint16_t slot_id, int ch,
                         uint8_t cla, uint8_t ins, uint8_t p1, uint8_t p2,
                         const uint8_t *data, size_t data_len, int le,
                         uint8_t *out_resp, size_t out_cap, size_t *out_len,
                         uint8_t *out_sw1, uint8_t *out_sw2)
{
    (void)cla; (void)p2; (void)le;
    struct euicc_mock_card *c = (struct euicc_mock_card *)raw;
    if (!c || slot_id >= DIJUN_EUICC_MAX_SLOTS || !out_resp || !out_len || !out_sw1 || !out_sw2) return -EINVAL;

    pthread_mutex_lock(&c->mu);
    struct mock_slot_state *st = &c->slots[slot_id];
    if (!st->has_euicc || ch <= 0 || ch > (int)DIJUN_EUICC_MAX_CHANNELS || !st->ch_open[ch]) {
        pthread_mutex_unlock(&c->mu);
        return -EBADF;
    }
    *out_len = 0u;

    if (ins == 0xE2u) {
        if (st->cmd_len + data_len > st->cmd_cap) {
            *out_sw1 = 0x67u; *out_sw2 = 0x00u;
            pthread_mutex_unlock(&c->mu);
            return 0;
        }
        if (data_len > 0u && data) {
            memcpy(st->cmd_buf + st->cmd_len, data, data_len);
            st->cmd_len += data_len;
        }
        if (p1 == 0x11u) {
            *out_sw1 = 0x90u; *out_sw2 = 0x00u;
            pthread_mutex_unlock(&c->mu);
            return 0;
        }
        mock_exec_es10(st);
        st->cmd_len = 0u;
        size_t take = st->resp_len;
        if (take > c->max_resp_chunk) take = c->max_resp_chunk;
        if (take > out_cap) take = out_cap;
        if (take > 0u) memcpy(out_resp, st->resp_buf, take);
        st->resp_off = take;
        *out_len = take;
        if (st->resp_off < st->resp_len) {
            size_t rem = st->resp_len - st->resp_off;
            *out_sw1 = 0x61u;
            *out_sw2 = (uint8_t)(rem > 255u ? 0x00u : rem);
        } else {
            *out_sw1 = 0x90u;
            *out_sw2 = 0x00u;
        }
        pthread_mutex_unlock(&c->mu);
        return 0;
    }

    if (ins == 0xC0u) {
        size_t rem = (st->resp_off < st->resp_len) ? (st->resp_len - st->resp_off) : 0u;
        size_t take = rem;
        if (take > c->max_resp_chunk) take = c->max_resp_chunk;
        if (take > out_cap) take = out_cap;
        if (take > 0u) memcpy(out_resp, st->resp_buf + st->resp_off, take);
        st->resp_off += take;
        *out_len = take;
        if (st->resp_off < st->resp_len) {
            size_t left = st->resp_len - st->resp_off;
            *out_sw1 = 0x61u;
            *out_sw2 = (uint8_t)(left > 255u ? 0x00u : left);
        } else {
            *out_sw1 = 0x90u;
            *out_sw2 = 0x00u;
        }
        pthread_mutex_unlock(&c->mu);
        return 0;
    }

    *out_sw1 = 0x6Du; *out_sw2 = 0x00u;
    pthread_mutex_unlock(&c->mu);
    return 0;
}

static int mock_close_ch(void *raw, uint16_t slot_id, int ch)
{
    struct euicc_mock_card *c = (struct euicc_mock_card *)raw;
    if (!c || slot_id >= DIJUN_EUICC_MAX_SLOTS) return -EINVAL;
    pthread_mutex_lock(&c->mu);
    struct mock_slot_state *st = &c->slots[slot_id];
    if (ch > 0 && ch <= (int)DIJUN_EUICC_MAX_CHANNELS && st->ch_open[ch]) {
        st->ch_open[ch] = false;
        if (st->open_ch_cnt > 0) st->open_ch_cnt--;
    }
    pthread_mutex_unlock(&c->mu);
    return 0;
}

void euicc_mock_card_bind_transport(struct euicc_mock_card *card, struct euicc_apdu_transport *tr)
{
    tr->ctx           = card;
    tr->open_channel  = mock_open_ch;
    tr->transmit_apdu = mock_transmit;
    tr->close_channel = mock_close_ch;
}

int euicc_mock_card_handle_at(struct euicc_mock_card *card, const char *at_cmd,
                              char *out_resp, size_t out_cap)
{
    if (!card || !at_cmd || !out_resp) return -EINVAL;
    if (strncmp(at_cmd, "AT+CCHO=", 8) == 0) {
        const char *q1 = strchr(at_cmd, '"');
        const char *q2 = q1 ? strchr(q1 + 1, '"') : NULL;
        if (!q1 || !q2) return -EINVAL;
        char aid[64];
        size_t alen = (size_t)(q2 - (q1 + 1));
        if (alen >= sizeof(aid)) return -EINVAL;
        memcpy(aid, q1 + 1, alen); aid[alen] = '\0';
        int ch = 0;
        if (mock_open_ch(card, 0u, aid, &ch) != 0) {
            snprintf(out_resp, out_cap, "\r\nERROR\r\n");
            return 0;
        }
        snprintf(out_resp, out_cap, "\r\n+CCHO: %d\r\nOK\r\n", ch);
        return 0;
    }
    if (strncmp(at_cmd, "AT+CCHC=", 8) == 0) {
        int ch = atoi(at_cmd + 8);
        (void)mock_close_ch(card, 0u, ch);
        snprintf(out_resp, out_cap, "\r\nOK\r\n");
        return 0;
    }
    if (strncmp(at_cmd, "AT+CGLA=", 8) == 0) {
        int ch = atoi(at_cmd + 8);
        const char *q1 = strchr(at_cmd, '"');
        const char *q2 = q1 ? strchr(q1 + 1, '"') : NULL;
        if (!q1 || !q2) return -EINVAL;
        char hex[1040];
        size_t hlen = (size_t)(q2 - (q1 + 1));
        if (hlen >= sizeof(hex)) return -EINVAL;
        memcpy(hex, q1 + 1, hlen); hex[hlen] = '\0';
        uint8_t apdu[520];
        size_t alen = 0u;
        if (euicc_hex_to_bytes(hex, apdu, sizeof(apdu), &alen) != 0 || alen < 4u) {
            snprintf(out_resp, out_cap, "\r\nERROR\r\n");
            return 0;
        }
        uint8_t cla = apdu[0], ins = apdu[1], p1 = apdu[2], p2 = apdu[3];
        const uint8_t *d = NULL;
        size_t dlen = 0u;
        int le = 0;
        if (alen >= 5u && ins == 0xE2u) {
            dlen = apdu[4];
            if (5u + dlen <= alen) d = apdu + 5u;
        } else if (alen == 5u) {
            le = apdu[4];
        }
        uint8_t rb[520];
        size_t rlen = 0u;
        uint8_t sw1 = 0u, sw2 = 0u;
        if (mock_transmit(card, 0u, ch, cla, ins, p1, p2, d, dlen, le,
                          rb, sizeof(rb) - 2u, &rlen, &sw1, &sw2) != 0) {
            snprintf(out_resp, out_cap, "\r\nERROR\r\n");
            return 0;
        }
        rb[rlen++] = sw1;
        rb[rlen++] = sw2;
        char rhex[1050];
        (void)euicc_bytes_to_hex(rb, rlen, rhex, sizeof(rhex));
        snprintf(out_resp, out_cap, "\r\n+CGLA: %zu,\"%s\"\r\nOK\r\n", rlen * 2u, rhex);
        return 0;
    }
    snprintf(out_resp, out_cap, "\r\nERROR\r\n");
    return 0;
}

/* ================= Unix Socket Client Transport (-> dijun_euicc_bridge) ================= */
struct sock_tr_ctx {
    char sock_path[128];
};

static int sock_rpc(const char *path, uint16_t slot_id, uint16_t opcode,
                    const void *req, uint32_t req_len,
                    void *resp, uint32_t resp_cap, uint32_t *out_len)
{
    int fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    if (fd < 0) return -errno;
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    if (strlen(path) >= sizeof(addr.sun_path)) {
        close(fd);
        return -ENAMETOOLONG;
    }
    snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", path);
    if (connect(fd, (const struct sockaddr *)&addr, sizeof(addr)) != 0) {
        int err = -errno;
        close(fd);
        return err;
    }

    struct dijun_euicc_ipc_hdr hdr;
    memset(&hdr, 0, sizeof(hdr));
    hdr.magic       = DIJUN_EUICC_IPC_MAGIC;
    hdr.opcode      = opcode;
    hdr.slot_id     = slot_id;
    hdr.payload_len = req_len;

    struct iovec iov[2];
    iov[0].iov_base = &hdr; iov[0].iov_len = sizeof(hdr);
    size_t iov_cnt = 1u;
    if (req && req_len > 0u) {
        iov[1].iov_base = (void *)(uintptr_t)req;
        iov[1].iov_len  = req_len;
        iov_cnt = 2u;
    }
    struct msghdr msg;
    memset(&msg, 0, sizeof(msg));
    msg.msg_iov = iov; msg.msg_iovlen = iov_cnt;
    if (sendmsg(fd, &msg, MSG_NOSIGNAL) != (ssize_t)(sizeof(hdr) + req_len)) {
        close(fd);
        return -EIO;
    }

    struct pollfd pfd = { .fd = fd, .events = POLLIN, .revents = 0 };
    if (poll(&pfd, 1, 5000) <= 0) {
        close(fd);
        return -ETIMEDOUT;
    }

    struct dijun_euicc_ipc_hdr rhdr;
    struct iovec riov[2];
    riov[0].iov_base = &rhdr; riov[0].iov_len = sizeof(rhdr);
    size_t riov_cnt = 1u;
    if (resp && resp_cap > 0u) {
        riov[1].iov_base = resp;
        riov[1].iov_len  = resp_cap;
        riov_cnt = 2u;
    }
    struct msghdr rmsg;
    memset(&rmsg, 0, sizeof(rmsg));
    rmsg.msg_iov = riov; rmsg.msg_iovlen = riov_cnt;
    ssize_t r = recvmsg(fd, &rmsg, MSG_CMSG_CLOEXEC);
    close(fd);
    if (r < (ssize_t)sizeof(rhdr) || rhdr.magic != DIJUN_EUICC_IPC_MAGIC) return -EPROTO;
    if (out_len) *out_len = rhdr.payload_len;
    return rhdr.status;
}

static int sock_open_ch(void *raw, uint16_t slot_id, const char *aid_hex, int *out_ch)
{
    struct sock_tr_ctx *s = (struct sock_tr_ctx *)raw;
    struct dijun_euicc_open_ch_req req;
    struct dijun_euicc_open_ch_resp resp;
    memset(&req, 0, sizeof(req));
    memset(&resp, 0, sizeof(resp));
    req.p2 = 0x00;
    req.aid_len = (uint32_t)strlen(aid_hex);
    snprintf(req.aid_hex, sizeof(req.aid_hex), "%s", aid_hex);
    uint32_t rlen = 0u;
    int rc = sock_rpc(s->sock_path, slot_id, DIJUN_RIL_OP_ICC_OPEN_LOGICAL_CHANNEL,
                      &req, sizeof(req), &resp, sizeof(resp), &rlen);
    if (rc == 0) *out_ch = resp.channel_id;
    return rc;
}

static int sock_transmit(void *raw, uint16_t slot_id, int ch,
                         uint8_t cla, uint8_t ins, uint8_t p1, uint8_t p2,
                         const uint8_t *data, size_t data_len, int le,
                         uint8_t *out_resp, size_t out_cap, size_t *out_len,
                         uint8_t *out_sw1, uint8_t *out_sw2)
{
    struct sock_tr_ctx *s = (struct sock_tr_ctx *)raw;
    if (data_len > sizeof(((struct dijun_euicc_apdu_req *)0)->data)) return -EMSGSIZE;
    struct dijun_euicc_apdu_req req;
    struct dijun_euicc_apdu_resp resp;
    memset(&req, 0, sizeof(req));
    memset(&resp, 0, sizeof(resp));
    req.channel_id = ch;
    req.cla = cla; req.ins = ins; req.p1 = p1; req.p2 = p2;
    req.p3 = (data_len > 0u) ? (int32_t)data_len : le;
    req.is_es10 = 1u;
    req.data_len = (uint32_t)data_len;
    if (data_len > 0u && data) memcpy(req.data, data, data_len);

    uint32_t rlen = 0u;
    int rc = sock_rpc(s->sock_path, slot_id, DIJUN_RIL_OP_ICC_TRANSMIT_APDU_LOGICAL,
                      &req, sizeof(req), &resp, sizeof(resp), &rlen);
    if (rc != 0) return rc;
    if (resp.data_len > out_cap) return -ENOSPC;
    if (resp.data_len > 0u) memcpy(out_resp, resp.data, resp.data_len);
    *out_len = resp.data_len;
    *out_sw1 = resp.sw1;
    *out_sw2 = resp.sw2;
    return 0;
}

static int sock_close_ch(void *raw, uint16_t slot_id, int ch)
{
    struct sock_tr_ctx *s = (struct sock_tr_ctx *)raw;
    struct dijun_euicc_close_ch_req req;
    req.channel_id = ch;
    return sock_rpc(s->sock_path, slot_id, DIJUN_RIL_OP_ICC_CLOSE_LOGICAL_CHANNEL,
                    &req, sizeof(req), NULL, 0u, NULL);
}

int euicc_sock_transport_init(struct euicc_apdu_transport *tr, const char *sock_path)
{
    if (!tr || !sock_path) return -EINVAL;
    struct sock_tr_ctx *s = (struct sock_tr_ctx *)calloc(1u, sizeof(*s));
    if (!s) return -ENOMEM;
    snprintf(s->sock_path, sizeof(s->sock_path), "%s", sock_path);
    tr->ctx           = s;
    tr->open_channel  = sock_open_ch;
    tr->transmit_apdu = sock_transmit;
    tr->close_channel = sock_close_ch;
    return 0;
}

void euicc_sock_transport_free(struct euicc_apdu_transport *tr)
{
    if (!tr) return;
    free(tr->ctx);
    memset(tr, 0, sizeof(*tr));
}

int euicc_sock_trigger_sim_refresh(const char *sock_path, uint16_t slot_id,
                                   uint32_t refresh_type,
                                   struct dijun_euicc_refresh_resp *out_resp)
{
    if (!sock_path || !out_resp) return -EINVAL;
    struct dijun_euicc_refresh_req req;
    memset(&req, 0, sizeof(req));
    req.refresh_type = refresh_type;
    memset(out_resp, 0, sizeof(*out_resp));
    uint32_t rlen = 0u;
    return sock_rpc(sock_path, slot_id, DIJUN_RIL_OP_ICC_SIM_REFRESH,
                    &req, sizeof(req), out_resp, sizeof(*out_resp), &rlen);
}

int euicc_sock_probe_slots(const char *sock_path, struct dijun_euicc_probe_resp *out_resp)
{
    if (!sock_path || !out_resp) return -EINVAL;
    memset(out_resp, 0, sizeof(*out_resp));
    uint32_t rlen = 0u;
    return sock_rpc(sock_path, 0u, DIJUN_RIL_OP_EUICC_PROBE_SLOTS,
                    NULL, 0u, out_resp, sizeof(*out_resp), &rlen);
}

int euicc_sock_json_rpc(const char *sock_path, const char *req_json,
                        char *resp_json, size_t resp_cap)
{
    if (!sock_path || !req_json || !resp_json || resp_cap < 4u) return -EINVAL;
    int fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    if (fd < 0) return -errno;

    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    if (strlen(sock_path) >= sizeof(addr.sun_path)) {
        close(fd);
        return -ENAMETOOLONG;
    }
    snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", sock_path);
    if (connect(fd, (const struct sockaddr *)&addr, sizeof(addr)) != 0) {
        int err = -errno;
        close(fd);
        return err;
    }

    size_t req_len = strlen(req_json);
    if (send(fd, req_json, req_len, MSG_NOSIGNAL) != (ssize_t)req_len) {
        close(fd);
        return -EIO;
    }

    struct pollfd pfd = { .fd = fd, .events = POLLIN, .revents = 0 };
    if (poll(&pfd, 1, 15000) <= 0) {
        close(fd);
        return -ETIMEDOUT;
    }

    ssize_t r = recv(fd, resp_json, resp_cap - 1u, 0);
    close(fd);
    if (r <= 0) return -EIO;
    resp_json[(size_t)r] = '\0';
    return 0;
}
