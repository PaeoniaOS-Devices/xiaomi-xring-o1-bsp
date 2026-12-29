/* SPDX-License-Identifier: Apache-2.0
 * hks_unwrap_suite.c - OpenHarmony 7.0 standard ImportWrappedKey HuksAlgSuite 1..4.
 *
 * Wire format (OHOS r206 hks_type_enum.h:259-291):
 *   Sequence of [u32_le len][bytes[len]] segments with ZERO padding and strict
 *   offset == wrapped_len at the end.
 *
 *   Suite 1 (X25519 + AES-256-GCM, 10 segments):
 *     0: x25519_plain_pubkey   1: agreekey_aad      2: agreekey_nonce   3: agreekey_aead_tag
 *     4: kek_enc_data          5: kek_aad           6: kek_nonce        7: kek_aead_tag
 *     8: key_material_size(4B) 9: key_mat_enc_data
 *
 *   Suite 2 (ECDH + AES-256-GCM, 10 segments):
 *     Same 10-segment layout with 0 = ECC_plain_pubkey.
 *
 *   Suite 3 (SM2 + SM4-128-CBC-PKCS7 + SM2/SM3 Verify, 10 segments):
 *     0: SM2_plain_pubkey      1: signData_size(4B) 2: kek_enc_data     3: kek_material_size(4B)
 *     4: factor1_data          5: factor2_data      6: mac_data         7: key_mat_enc_data
 *     8: iv_data               9: key_material_size(4B)
 *     (kek_enc_data decrypts to kekData[kek_material_size] || signData[signData_size];
 *      signData is verified over kekData using SM2_plain_pubkey + SM3;
 *      deriveKek1/2 = GMKDF(kekData, factor1/2, 16);
 *      mac_data == HMAC-SM3(deriveKek2, key_mat_enc_data);
 *      target key material = SM4-128-CBC-PKCS7-Decrypt(deriveKek1, iv_data, key_mat_enc_data).)
 *
 *   Suite 4 (SM2 + SM4-128-CBC-PKCS7, 8 segments):
 *     0: kek_enc_data          1: kek_material_size(4B)
 *     2: factor1_data          3: factor2_data      4: mac_data         5: key_mat_enc_data
 *     6: iv_data               7: key_material_size(4B)
 *
 *   Suite 5 / 255 / unknown: strictly Fail-Closed HKS_ERROR_NOT_SUPPORTED (-4).
 */
#include "hks_unwrap_suite.h"
#include "gm_sm2.h"
#include "gm_sm3.h"
#include "gm_sm4.h"

#include <stdlib.h>
#include <string.h>

#define HKS_UNWRAP_MAX_PART_BYTES  65536u
#define HKS_UNWRAP_MAX_KEY_MAT     8192u
#define HKS_UNWRAP_MAX_KEK_BYTES   2048u
#define HKS_UNWRAP_MAX_SM2_SIG     128u

struct unwrap_tlv_slice {
    const uint8_t *data;
    uint32_t       len;
};

static uint32_t read_le32(const uint8_t *p)
{
    return (uint32_t)p[0] |
           ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

static int parse_tlv_segments(const uint8_t *wrapped, uint32_t wrapped_len,
                              uint32_t expected_cnt,
                              struct unwrap_tlv_slice *out_segs)
{
    if (!wrapped || wrapped_len == 0u || !out_segs || expected_cnt == 0u) {
        return HKS_ERROR_INVALID_ARGUMENT;
    }
    uint64_t off = 0ULL;
    for (uint32_t i = 0u; i < expected_cnt; ++i) {
        if (off + 4ULL > (uint64_t)wrapped_len) {
            return HKS_ERROR_INVALID_ARGUMENT;
        }
        uint32_t slen = read_le32(wrapped + off);
        off += 4ULL;
        if (slen > HKS_UNWRAP_MAX_PART_BYTES ||
            off + (uint64_t)slen > (uint64_t)wrapped_len) {
            return HKS_ERROR_INVALID_ARGUMENT;
        }
        out_segs[i].data = wrapped + off;
        out_segs[i].len  = slen;
        off += (uint64_t)slen;
    }
    /* Strict trailing-byte rejection: exact offset == wrapped_len */
    if (off != (uint64_t)wrapped_len) {
        return HKS_ERROR_INVALID_ARGUMENT;
    }
    return HKS_SUCCESS;
}

static int read_u32_segment(const struct unwrap_tlv_slice *seg, uint32_t *out_val)
{
    if (!seg || !out_val || seg->len != 4u || !seg->data) {
        return HKS_ERROR_INVALID_ARGUMENT;
    }
    *out_val = read_le32(seg->data);
    return HKS_SUCCESS;
}

static int unwrap_agree_aes_gcm(uint32_t agree_alg,
                                uint32_t wrap_key_alg,
                                const uint8_t *wrap_priv, uint32_t wrap_priv_len,
                                const uint8_t *wrapped_data, uint32_t wrapped_len,
                                const struct hks_unwrap_ops *ops,
                                uint8_t *out_key_mat, uint32_t out_cap, uint32_t *out_len)
{
    if (!ops || !ops->agree_key || !ops->aes_gcm_decrypt) {
        return HKS_ERROR_BAD_STATE;
    }
    if (agree_alg == HKS_ALG_X25519) {
        if (wrap_key_alg != HKS_ALG_X25519) {
            return HKS_ERROR_INVALID_KEY_INFO;
        }
    } else {
        if (wrap_key_alg != HKS_ALG_ECDH && wrap_key_alg != HKS_ALG_ECC) {
            return HKS_ERROR_INVALID_KEY_INFO;
        }
    }

    struct unwrap_tlv_slice seg[10];
    int rc = parse_tlv_segments(wrapped_data, wrapped_len, 10u, seg);
    if (rc != HKS_SUCCESS) {
        return rc;
    }

    const struct unwrap_tlv_slice *s_peer_pub    = &seg[0];
    const struct unwrap_tlv_slice *s_agree_aad   = &seg[1];
    const struct unwrap_tlv_slice *s_agree_nonce = &seg[2];
    const struct unwrap_tlv_slice *s_agree_tag   = &seg[3];
    const struct unwrap_tlv_slice *s_kek_enc     = &seg[4];
    const struct unwrap_tlv_slice *s_kek_aad     = &seg[5];
    const struct unwrap_tlv_slice *s_kek_nonce   = &seg[6];
    const struct unwrap_tlv_slice *s_kek_tag     = &seg[7];
    const struct unwrap_tlv_slice *s_kmat_size   = &seg[8];
    const struct unwrap_tlv_slice *s_kmat_enc    = &seg[9];

    uint32_t kmat_size = 0u;
    if (read_u32_segment(s_kmat_size, &kmat_size) != HKS_SUCCESS) {
        return HKS_ERROR_INVALID_ARGUMENT;
    }
    if (s_peer_pub->len == 0u ||
        s_agree_nonce->len < 12u || s_agree_nonce->len > 64u ||
        s_agree_tag->len < 12u || s_agree_tag->len > 16u ||
        s_kek_enc->len != 32u ||
        s_kek_nonce->len < 12u || s_kek_nonce->len > 64u ||
        s_kek_tag->len < 12u || s_kek_tag->len > 16u ||
        kmat_size == 0u || kmat_size > HKS_UNWRAP_MAX_KEY_MAT ||
        s_kmat_enc->len != kmat_size) {
        return HKS_ERROR_INVALID_ARGUMENT;
    }
    if (kmat_size > out_cap) {
        return HKS_ERROR_BUFFER_TOO_SMALL;
    }

    uint8_t shared[64];
    uint32_t shared_len = 0u;
    uint8_t kek[32];
    uint32_t kek_len = 0u;
    uint32_t pt_len = 0u;

    rc = ops->agree_key(agree_alg, wrap_priv, wrap_priv_len,
                        s_peer_pub->data, s_peer_pub->len,
                        shared, sizeof(shared), &shared_len);
    if (rc == HKS_SUCCESS) {
        if (shared_len != 32u) {
            rc = HKS_ERROR_INVALID_KEY_INFO;
        }
    }
    if (rc == HKS_SUCCESS) {
        rc = ops->aes_gcm_decrypt(shared, 32u,
                                  s_agree_nonce->data, s_agree_nonce->len,
                                  s_agree_aad->data, s_agree_aad->len,
                                  s_agree_tag->data, s_agree_tag->len,
                                  s_kek_enc->data, s_kek_enc->len,
                                  kek, sizeof(kek), &kek_len);
        if (rc == HKS_SUCCESS && kek_len != 32u) {
            rc = HKS_ERROR_VERIFICATION_FAILED;
        }
    }
    if (rc == HKS_SUCCESS) {
        rc = ops->aes_gcm_decrypt(kek, 32u,
                                  s_kek_nonce->data, s_kek_nonce->len,
                                  s_kek_aad->data, s_kek_aad->len,
                                  s_kek_tag->data, s_kek_tag->len,
                                  s_kmat_enc->data, s_kmat_enc->len,
                                  out_key_mat, out_cap, &pt_len);
        if (rc == HKS_SUCCESS && pt_len != kmat_size) {
            gm_secure_zero(out_key_mat, pt_len <= out_cap ? pt_len : out_cap);
            rc = HKS_ERROR_VERIFICATION_FAILED;
        }
    }

    gm_secure_zero(shared, sizeof(shared));
    gm_secure_zero(kek, sizeof(kek));
    if (rc == HKS_SUCCESS) {
        *out_len = pt_len;
    } else {
        *out_len = 0u;
    }
    return rc;
}

static int unwrap_sm2_sm4_cbc(bool with_verify,
                              uint32_t wrap_key_alg,
                              const uint8_t *wrap_priv, uint32_t wrap_priv_len,
                              const uint8_t *wrapped_data, uint32_t wrapped_len,
                              uint8_t *out_key_mat, uint32_t out_cap, uint32_t *out_len)
{
    if (wrap_key_alg != HKS_ALG_SM2 || !wrap_priv || wrap_priv_len != GM_SM2_KEY_BYTES) {
        return HKS_ERROR_INVALID_KEY_INFO;
    }

    struct unwrap_tlv_slice seg[10];
    uint32_t expected_segs = with_verify ? 10u : 8u;
    int rc = parse_tlv_segments(wrapped_data, wrapped_len, expected_segs, seg);
    if (rc != HKS_SUCCESS) {
        return rc;
    }

    uint32_t idx = 0u;
    uint8_t peer_x[GM_SM2_KEY_BYTES];
    uint8_t peer_y[GM_SM2_KEY_BYTES];
    uint32_t sign_size = 0u;
    memset(peer_x, 0, sizeof(peer_x));
    memset(peer_y, 0, sizeof(peer_y));

    if (with_verify) {
        if (seg[0].len == 0u ||
            gm_sm2_decode_pub_any(seg[0].data, seg[0].len, peer_x, peer_y) != 0) {
            return HKS_ERROR_INVALID_PUBLIC_KEY;
        }
        if (read_u32_segment(&seg[1], &sign_size) != HKS_SUCCESS ||
            sign_size < GM_SM2_SIG_RAW_BYTES || sign_size > HKS_UNWRAP_MAX_SM2_SIG) {
            return HKS_ERROR_INVALID_ARGUMENT;
        }
        idx = 2u;
    }

    const struct unwrap_tlv_slice *s_kek_enc   = &seg[idx + 0u];
    const struct unwrap_tlv_slice *s_kek_size  = &seg[idx + 1u];
    const struct unwrap_tlv_slice *s_factor1   = &seg[idx + 2u];
    const struct unwrap_tlv_slice *s_factor2   = &seg[idx + 3u];
    const struct unwrap_tlv_slice *s_mac       = &seg[idx + 4u];
    const struct unwrap_tlv_slice *s_kmat_enc  = &seg[idx + 5u];
    const struct unwrap_tlv_slice *s_iv        = &seg[idx + 6u];
    const struct unwrap_tlv_slice *s_kmat_size = &seg[idx + 7u];

    uint32_t kek_size = 0u;
    uint32_t kmat_size = 0u;
    if (read_u32_segment(s_kek_size, &kek_size) != HKS_SUCCESS ||
        read_u32_segment(s_kmat_size, &kmat_size) != HKS_SUCCESS) {
        return HKS_ERROR_INVALID_ARGUMENT;
    }

    if (s_kek_enc->len == 0u ||
        kek_size == 0u || kek_size > HKS_UNWRAP_MAX_KEK_BYTES ||
        s_factor1->len == 0u || s_factor2->len == 0u ||
        s_mac->len != GM_SM3_DIGEST_SIZE ||
        s_kmat_enc->len < GM_SM4_BLOCK_SIZE ||
        (s_kmat_enc->len % GM_SM4_BLOCK_SIZE) != 0u ||
        s_kmat_enc->len > HKS_UNWRAP_MAX_KEY_MAT + GM_SM4_BLOCK_SIZE ||
        s_iv->len != GM_SM4_BLOCK_SIZE ||
        kmat_size == 0u || kmat_size > HKS_UNWRAP_MAX_KEY_MAT ||
        s_kmat_enc->len < kmat_size) {
        return HKS_ERROR_INVALID_ARGUMENT;
    }
    if (kmat_size > out_cap) {
        return HKS_ERROR_BUFFER_TOO_SMALL;
    }

    uint64_t expected_sm2_pt = (uint64_t)kek_size + (uint64_t)sign_size;
    if (expected_sm2_pt > (uint64_t)(HKS_UNWRAP_MAX_KEK_BYTES + HKS_UNWRAP_MAX_SM2_SIG)) {
        return HKS_ERROR_INVALID_ARGUMENT;
    }

    uint8_t *kek_and_sig = (uint8_t *)malloc((size_t)expected_sm2_pt);
    if (!kek_and_sig) {
        return HKS_ERROR_MALLOC_FAIL;
    }
    uint8_t *pt_buf = (uint8_t *)malloc(s_kmat_enc->len);
    if (!pt_buf) {
        free(kek_and_sig);
        return HKS_ERROR_MALLOC_FAIL;
    }

    uint8_t derive_kek1[GM_SM4_KEY_SIZE];
    uint8_t derive_kek2[GM_SM4_KEY_SIZE];
    uint8_t calc_mac[GM_SM3_DIGEST_SIZE];
    memset(derive_kek1, 0, sizeof(derive_kek1));
    memset(derive_kek2, 0, sizeof(derive_kek2));
    memset(calc_mac, 0, sizeof(calc_mac));

    do {
        size_t sm2_pt_len = 0u;
        int drc = gm_sm2_decrypt_auto(wrap_priv, s_kek_enc->data, s_kek_enc->len,
                                      kek_and_sig, (size_t)expected_sm2_pt, &sm2_pt_len);
        if (drc != 0) {
            rc = (drc == -2) ? HKS_ERROR_VERIFICATION_FAILED : HKS_ERROR_CRYPTO_ENGINE_ERROR;
            break;
        }
        if ((uint64_t)sm2_pt_len != expected_sm2_pt) {
            rc = HKS_ERROR_INVALID_ARGUMENT;
            break;
        }

        if (with_verify) {
            int vrc = gm_sm2_verify_msg_auto(peer_x, peer_y, NULL, 0u,
                                             kek_and_sig, kek_size,
                                             kek_and_sig + kek_size, sign_size);
            if (vrc != 0) {
                rc = HKS_ERROR_VERIFICATION_FAILED;
                break;
            }
        }

        if (gm_gmkdf(kek_and_sig, kek_size, s_factor1->data, s_factor1->len,
                     derive_kek1, sizeof(derive_kek1)) != 0 ||
            gm_gmkdf(kek_and_sig, kek_size, s_factor2->data, s_factor2->len,
                     derive_kek2, sizeof(derive_kek2)) != 0) {
            rc = HKS_ERROR_CRYPTO_ENGINE_ERROR;
            break;
        }

        if (gm_hmac_sm3(derive_kek2, sizeof(derive_kek2),
                        s_kmat_enc->data, s_kmat_enc->len, calc_mac) != 0) {
            rc = HKS_ERROR_CRYPTO_ENGINE_ERROR;
            break;
        }
        if (!gm_ct_memeq(calc_mac, s_mac->data, GM_SM3_DIGEST_SIZE)) {
            rc = HKS_ERROR_VERIFICATION_FAILED;
            break;
        }

        size_t dec_len = 0u;
        if (gm_sm4_cbc_crypt(false, derive_kek1, s_iv->data, true,
                             s_kmat_enc->data, s_kmat_enc->len,
                             pt_buf, s_kmat_enc->len, &dec_len) != 0) {
            rc = HKS_ERROR_VERIFICATION_FAILED;
            break;
        }
        if (dec_len != (size_t)kmat_size) {
            rc = HKS_ERROR_INVALID_ARGUMENT;
            break;
        }
        memcpy(out_key_mat, pt_buf, dec_len);
        *out_len = (uint32_t)dec_len;
        rc = HKS_SUCCESS;
    } while (0);

    gm_secure_zero(derive_kek1, sizeof(derive_kek1));
    gm_secure_zero(derive_kek2, sizeof(derive_kek2));
    gm_secure_zero(calc_mac, sizeof(calc_mac));
    gm_secure_zero(kek_and_sig, (size_t)expected_sm2_pt);
    gm_secure_zero(pt_buf, s_kmat_enc->len);
    free(kek_and_sig);
    free(pt_buf);
    if (rc != HKS_SUCCESS) {
        *out_len = 0u;
    }
    return rc;
}

int hks_unwrap_suite_execute(uint32_t suite,
                             uint32_t wrap_key_alg,
                             const uint8_t *wrap_priv, uint32_t wrap_priv_len,
                             const uint8_t *wrapped_data, uint32_t wrapped_len,
                             const struct hks_unwrap_ops *ops,
                             uint8_t *out_key_mat, uint32_t out_cap, uint32_t *out_len)
{
    if (!out_key_mat || !out_len) {
        return HKS_ERROR_NULL_POINTER;
    }
    *out_len = 0u;

    switch (suite) {
    case HKS_UNWRAP_SUITE_X25519_AES_256_GCM_NOPADDING:
        return unwrap_agree_aes_gcm(HKS_ALG_X25519, wrap_key_alg,
                                    wrap_priv, wrap_priv_len,
                                    wrapped_data, wrapped_len,
                                    ops, out_key_mat, out_cap, out_len);
    case HKS_UNWRAP_SUITE_ECDH_AES_256_GCM_NOPADDING:
        return unwrap_agree_aes_gcm(HKS_ALG_ECDH, wrap_key_alg,
                                    wrap_priv, wrap_priv_len,
                                    wrapped_data, wrapped_len,
                                    ops, out_key_mat, out_cap, out_len);
    case HKS_UNWRAP_SUITE_SM2_SM4_128_CBC_PKCS7_WITH_VERIFY_DIG_SM3:
        return unwrap_sm2_sm4_cbc(true, wrap_key_alg,
                                  wrap_priv, wrap_priv_len,
                                  wrapped_data, wrapped_len,
                                  out_key_mat, out_cap, out_len);
    case HKS_UNWRAP_SUITE_SM2_SM4_128_CBC_PKCS7:
        return unwrap_sm2_sm4_cbc(false, wrap_key_alg,
                                  wrap_priv, wrap_priv_len,
                                  wrapped_data, wrapped_len,
                                  out_key_mat, out_cap, out_len);
    case HKS_UNWRAP_SUITE_SM2_SM4_ECB_NOPADDING:
    case HKS_UNWRAP_SUITE_KEYSTORE:
    default:
        /* Strictly Fail-Closed on undocumented / unsupported unwrap suites */
        return HKS_ERROR_NOT_SUPPORTED;
    }
}
