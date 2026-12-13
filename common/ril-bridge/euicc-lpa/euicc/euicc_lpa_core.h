/* SPDX-License-Identifier: Apache-2.0
 * euicc_lpa_core.h - baseline Full GSMA SGP.22 v2.x ES10a/b/c APDU, BER-TLV & Dual-Slot Mock eUICC Engine
 *
 * Supports removable physical eUICC cards (9eSIM / ESTKme / 5ber) over:
 *   - Unix Socket bridge (dijun_euicc_bridge -> IRadioSim AIDL V3 / AT / Dual-Slot Mock)
 *   - 3GPP TS 27.007 AT commands (AT+CCHO / AT+CGLA / AT+CCHC)
 *   - Built-in deterministic dual-slot mock eUICC card (for ASan/TSan E2E verification)
 */
#ifndef DIJUN_EUICC_LPA_CORE_H
#define DIJUN_EUICC_LPA_CORE_H

#include "euicc_ril_ext_proto.h"

#ifdef __cplusplus
extern "C" {
#endif

#define EUICC_MAX_PROFILES      16u
#define EUICC_MAX_NOTIFICATIONS 16u
#define EUICC_MAX_DER_LEN       65536u

/* GSMA SGP.22 ES10c ProfileInfo */
struct euicc_profile_info {
    char    iccid[24];
    char    isdp_aid_hex[36];
    char    nickname[64];
    char    spn[64];
    char    profile_name[64];
    uint8_t state;         /* 0 = disabled, 1 = enabled */
    uint8_t profile_class; /* 0 = test, 1 = provisioning, 2 = operational */
};

/* GSMA SGP.22 ES10a GetEuiccConfiguredAddresses */
struct euicc_configured_addresses {
    char default_dp_address[128];
    char root_ds_address[128];
};

/* GSMA SGP.22 ES10b EUICCInfo2 parsed summary */
struct euicc_info2 {
    char     profile_version[16];
    char     svn[16];
    char     euicc_fw_ver[16];
    uint32_t free_nvram_bytes;
    uint32_t free_ram_bytes;
    uint32_t installed_apps;
    uint8_t  raw_der[512];
    size_t   raw_der_len;
};

/* GSMA SGP.22 ES10b ProfileInstallationResult (0xBF37) */
struct euicc_bpp_install_result {
    int      final_result;   /* 0 = ok, >0 = error */
    int      bpp_command_id; /* 0..5 */
    int      error_reason;   /* SGP.22 ErrorReason */
    char     iccid[24];
    uint64_t seq_number;
};

/* GSMA SGP.22 ES10b NotificationMetadata (0xBF2F) */
struct euicc_notification_meta {
    uint64_t seq_number;
    uint8_t  profile_mgmt_op; /* bitmask: 0x80=install, 0x40=enable, 0x20=disable, 0x10=delete */
    char     notification_address[128];
    char     iccid[24];
};

struct euicc_apdu_transport {
    void *ctx;
    int (*open_channel)(void *ctx, uint16_t slot_id, const char *aid_hex, int *out_ch);
    int (*transmit_apdu)(void *ctx, uint16_t slot_id, int ch,
                         uint8_t cla, uint8_t ins, uint8_t p1, uint8_t p2,
                         const uint8_t *data, size_t data_len, int le,
                         uint8_t *out_resp, size_t out_cap, size_t *out_len,
                         uint8_t *out_sw1, uint8_t *out_sw2);
    int (*close_channel)(void *ctx, uint16_t slot_id, int ch);
};

/* Minimal BER-TLV helper exposed for ES9+/ES10b */
struct euicc_ber_tlv {
    uint32_t       tag;
    const uint8_t *val;
    size_t         len;
};

int euicc_ber_next(const uint8_t *buf, size_t total, size_t *off, struct euicc_ber_tlv *out);
int euicc_ber_put_tlv(uint8_t *out, size_t cap, size_t *off, uint32_t tag,
                      const uint8_t *val, size_t len);

/* Utility codecs */
uint8_t euicc_encode_logical_cla(uint8_t base_cla, int channel_id);
int     euicc_hex_to_bytes(const char *hex, uint8_t *out, size_t cap, size_t *out_len);
int     euicc_bytes_to_hex(const uint8_t *in, size_t len, char *out, size_t cap);
int     euicc_bcd_swapped_to_ascii(const uint8_t *bcd, size_t len, char *out, size_t cap);
int     euicc_ascii_to_bcd_swapped(const char *ascii, uint8_t *out, size_t cap, size_t *out_len);

/* 3GPP TS 27.007 AT helpers */
int     euicc_at_format_ccho(const char *aid_hex, char *out, size_t cap);
int     euicc_at_parse_ccho(const char *resp, int *out_ch);
int     euicc_at_format_cgla(int ch, const uint8_t *apdu, size_t apdu_len, char *out, size_t cap);
int     euicc_at_parse_cgla(const char *resp, uint8_t *out_data, size_t cap, size_t *out_len,
                            uint8_t *out_sw1, uint8_t *out_sw2);
int     euicc_at_format_cchc(int ch, char *out, size_t cap);

/* ES10x Store Data (INS=0xE2) segmentation + SW1=0x61/0x6C GET RESPONSE reassembly */
int     euicc_es10x_transact(struct euicc_apdu_transport *tr,
                             uint16_t slot_id, int ch,
                             const uint8_t *cmd_der, size_t cmd_len,
                             size_t max_block_size,
                             uint8_t *resp_der, size_t resp_cap, size_t *resp_len);

/* ================= GSMA SGP.22 ES10a ================= */
int     euicc_es10a_get_configured_addresses(struct euicc_apdu_transport *tr,
                                             uint16_t slot_id, int ch,
                                             struct euicc_configured_addresses *out_addr);

/* ================= GSMA SGP.22 ES10b ================= */
int     euicc_es10b_get_challenge(struct euicc_apdu_transport *tr, uint16_t slot_id, int ch,
                                  uint8_t out_challenge[16]);

int     euicc_es10b_get_euicc_info1(struct euicc_apdu_transport *tr, uint16_t slot_id, int ch,
                                    uint8_t *out_der, size_t out_cap, size_t *out_len);

int     euicc_es10b_get_euicc_info2(struct euicc_apdu_transport *tr, uint16_t slot_id, int ch,
                                    struct euicc_info2 *out_info);

int     euicc_es10b_authenticate_server(struct euicc_apdu_transport *tr, uint16_t slot_id, int ch,
                                        const uint8_t *server_signed1, size_t ss1_len,
                                        const uint8_t *server_sig1, size_t sig1_len,
                                        const uint8_t *ci_pkid, size_t ci_len,
                                        const uint8_t *server_cert, size_t cert_len,
                                        const char *matching_id,
                                        uint8_t *out_resp_der, size_t out_cap, size_t *out_len);

int     euicc_es10b_prepare_download(struct euicc_apdu_transport *tr, uint16_t slot_id, int ch,
                                     const uint8_t *smdp_signed2, size_t ss2_len,
                                     const uint8_t *smdp_sig2, size_t sig2_len,
                                     const uint8_t *hash_cc32, /* NULL if no confirmation code */
                                     const uint8_t *smdp_cert, size_t cert_len,
                                     uint8_t *out_resp_der, size_t out_cap, size_t *out_len);

int     euicc_es10b_load_bpp(struct euicc_apdu_transport *tr, uint16_t slot_id, int ch,
                             const uint8_t *bpp_der, size_t bpp_len,
                             size_t max_apdu_block,
                             struct euicc_bpp_install_result *out_res);

int     euicc_es10b_list_notifications(struct euicc_apdu_transport *tr, uint16_t slot_id, int ch,
                                       struct euicc_notification_meta *out_list, size_t max_items,
                                       size_t *out_count);

int     euicc_es10b_retrieve_notification(struct euicc_apdu_transport *tr, uint16_t slot_id, int ch,
                                          uint64_t seq_number,
                                          uint8_t *out_der, size_t out_cap, size_t *out_len);

int     euicc_es10b_remove_notification(struct euicc_apdu_transport *tr, uint16_t slot_id, int ch,
                                        uint64_t seq_number, int *out_es10_rc);

/* ================= GSMA SGP.22 ES10c ================= */
int     euicc_es10c_get_eid(struct euicc_apdu_transport *tr, uint16_t slot_id, int ch,
                            char out_eid[40]);

int     euicc_es10c_get_profiles_info(struct euicc_apdu_transport *tr, uint16_t slot_id, int ch,
                                      struct euicc_profile_info *out_list, size_t max_items,
                                      size_t *out_count);

int     euicc_es10c_enable_profile(struct euicc_apdu_transport *tr, uint16_t slot_id, int ch,
                                   const char *iccid, bool refresh, int *out_es10_rc);

int     euicc_es10c_disable_profile(struct euicc_apdu_transport *tr, uint16_t slot_id, int ch,
                                    const char *iccid, bool refresh, int *out_es10_rc);

int     euicc_es10c_delete_profile(struct euicc_apdu_transport *tr, uint16_t slot_id, int ch,
                                   const char *iccid, int *out_es10_rc);

int     euicc_es10c_set_nickname(struct euicc_apdu_transport *tr, uint16_t slot_id, int ch,
                                 const char *iccid, const char *nickname, int *out_es10_rc);

/* ================= Deterministic Dual-Slot Mock eUICC Card ================= */
struct euicc_mock_card;
struct euicc_mock_card *euicc_mock_card_create(size_t max_resp_chunk);
struct euicc_mock_card *euicc_mock_card_create_dual(size_t max_resp_chunk, bool slot0_euicc, bool slot1_euicc);
void    euicc_mock_card_destroy(struct euicc_mock_card *card);
void    euicc_mock_card_bind_transport(struct euicc_mock_card *card, struct euicc_apdu_transport *tr);
void    euicc_mock_card_set_expected_cc(struct euicc_mock_card *card, uint16_t slot_id, const uint8_t hash_cc[32]);
int     euicc_mock_card_get_open_channels(const struct euicc_mock_card *card, uint16_t slot_id);
uint32_t euicc_mock_card_get_refresh_count(const struct euicc_mock_card *card, uint16_t slot_id);

/* AT-line mock simulator (executes AT+CCHO / AT+CGLA / AT+CCHC against mock_card) */
int     euicc_mock_card_handle_at(struct euicc_mock_card *card, const char *at_cmd,
                                  char *out_resp, size_t out_cap);

/* Unix socket client transport -> dijun_euicc_bridge */
int     euicc_sock_transport_init(struct euicc_apdu_transport *tr, const char *sock_path);
void    euicc_sock_transport_free(struct euicc_apdu_transport *tr);
int     euicc_sock_trigger_sim_refresh(const char *sock_path, uint16_t slot_id,
                                       uint32_t refresh_type,
                                       struct dijun_euicc_refresh_resp *out_resp);
int     euicc_sock_probe_slots(const char *sock_path, struct dijun_euicc_probe_resp *out_resp);
int     euicc_sock_json_rpc(const char *sock_path, const char *req_json,
                            char *resp_json, size_t resp_cap);

#ifdef __cplusplus
}
#endif

#endif /* DIJUN_EUICC_LPA_CORE_H */
