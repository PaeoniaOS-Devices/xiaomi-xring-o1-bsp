/* SPDX-License-Identifier: Apache-2.0
 * dijun_euicc_lpa_cli.c - baseline GSMA SGP.22 v2.x Removable Physical eUICC LPA CLI
 *
 * Full CLI for removable physical eUICC cards (9eSIM / ESTKme / 5ber) across Slot 0 & Slot 1:
 *   Commands:
 *     probe | eid | info | addresses | list | dual-status
 *     enable <iccid> | disable <iccid> | delete <iccid> | nickname <iccid> <name>
 *     download <LPA:1$...> [--cc <code>] [--auto-enable] [--insecure-http] [--override-host H] [--override-port P]
 *     notifications
 *
 * ZERO fchmod(), ZERO abort(), ZERO emutls, masks PII by default unless --raw.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "euicc_es9plus.h"
#include "euicc_lpa_core.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void print_masked_id(const char *s, bool raw_mode)
{
    size_t n = strlen(s);
    if (raw_mode || n <= 8u) {
        printf("%s", s);
        return;
    }
    printf("%.4s****%s", s, s + (n - 4u));
}

static void cli_progress_cb(void *ud, int step, int pct, const char *stage_msg)
{
    (void)ud;
    printf("DOWNLOAD_PROGRESS step=%d/4 pct=%d%% stage=%s\n", step, pct, stage_msg ? stage_msg : "");
}

int main(int argc, char **argv)
{
    const char *sock_path     = DIJUN_EUICC_DEFAULT_SOCK;
    const char *aid_hex       = DIJUN_EUICC_ISDR_AID_HEX;
    const char *cc_str        = NULL;
    const char *override_host = NULL;
    const char *ca_file       = NULL;
    uint16_t override_port    = 0u;
    uint16_t slot_id          = 0u;
    bool mock_mode            = false;
    bool raw_mode             = false;
    bool refresh              = true;
    bool auto_enable          = false;
    bool use_tls              = true;
    bool verify_peer          = true;
    const char *cmd           = NULL;
    const char *arg1          = NULL;
    const char *arg2          = NULL;

    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--version") == 0) {
            printf("dijun_euicc_lpa_cli %s\n", DIJUN_EUICC_CLI_BUILD_TAG);
            return 0;
        } else if (strcmp(argv[i], "--socket") == 0 && i + 1 < argc) {
            sock_path = argv[++i];
        } else if (strcmp(argv[i], "--aid") == 0 && i + 1 < argc) {
            aid_hex = argv[++i];
        } else if (strcmp(argv[i], "--slot") == 0 && i + 1 < argc) {
            slot_id = (uint16_t)atoi(argv[++i]);
        } else if (strcmp(argv[i], "--cc") == 0 && i + 1 < argc) {
            cc_str = argv[++i];
        } else if (strcmp(argv[i], "--override-host") == 0 && i + 1 < argc) {
            override_host = argv[++i];
        } else if (strcmp(argv[i], "--override-port") == 0 && i + 1 < argc) {
            override_port = (uint16_t)atoi(argv[++i]);
        } else if (strcmp(argv[i], "--ca-file") == 0 && i + 1 < argc) {
            ca_file = argv[++i];
        } else if (strcmp(argv[i], "--mock-euicc") == 0) {
            mock_mode = true;
        } else if (strcmp(argv[i], "--raw") == 0) {
            raw_mode = true;
        } else if (strcmp(argv[i], "--no-refresh") == 0) {
            refresh = false;
        } else if (strcmp(argv[i], "--auto-enable") == 0) {
            auto_enable = true;
        } else if (strcmp(argv[i], "--insecure-http") == 0) {
            use_tls = false;
        } else if (strcmp(argv[i], "--no-verify-peer") == 0) {
            verify_peer = false;
        } else if (!cmd) {
            cmd = argv[i];
        } else if (!arg1) {
            arg1 = argv[i];
        } else if (!arg2) {
            arg2 = argv[i];
        }
    }

    if (!cmd) {
        printf("Usage: dijun_euicc_lpa_cli [--socket <path>] [--slot 0|1] [--mock-euicc] [--raw]\n"
               "  Commands: probe | eid | info | addresses | list | dual-status |\n"
               "            enable <iccid> | disable <iccid> | delete <iccid> |\n"
               "            nickname <iccid> <name> | download <LPA:1$...> | notifications\n");
        return 2;
    }

    if (strcmp(cmd, "dual-status") == 0 && !mock_mode) {
        char jresp[4096];
        int rc = euicc_sock_json_rpc(sock_path, "{\"cmd\":\"dual_sim_status\"}", jresp, sizeof(jresp));
        if (rc == 0) printf("%s\n", jresp);
        return (rc == 0) ? 0 : 1;
    }

    if (strcmp(cmd, "probe") == 0 && !mock_mode) {
        struct dijun_euicc_probe_resp pr;
        int rc = euicc_sock_probe_slots(sock_path, &pr);
        if (rc != 0) {
            fprintf(stderr, "ERROR: probe_slots failed rc=%d\n", rc);
            return 1;
        }
        for (uint32_t s = 0u; s < pr.slot_count; ++s) {
            printf("SLOT[%u] present=%u euicc=%u backend=%s free_nvram=%u profiles=%u/%u eid=",
                   (unsigned)pr.slots[s].slot_id,
                   (unsigned)pr.slots[s].card_present,
                   (unsigned)pr.slots[s].is_euicc,
                   pr.slots[s].backend,
                   pr.slots[s].free_nvram_bytes,
                   pr.slots[s].active_profiles,
                   pr.slots[s].total_profiles);
            print_masked_id(pr.slots[s].eid, raw_mode);
            printf("\n");
        }
        return 0;
    }

    struct euicc_apdu_transport tr;
    memset(&tr, 0, sizeof(tr));
    struct euicc_mock_card *mcard = NULL;
    if (mock_mode) {
        mcard = euicc_mock_card_create(64u);
        if (!mcard) return 1;
        euicc_mock_card_bind_transport(mcard, &tr);
    } else {
        if (euicc_sock_transport_init(&tr, sock_path) != 0) return 1;
    }

    int rc = 0;
    if (strcmp(cmd, "download") == 0 && arg1) {
        struct euicc_es9_config ecfg;
        memset(&ecfg, 0, sizeof(ecfg));
        ecfg.use_tls       = use_tls;
        ecfg.verify_peer   = verify_peer;
        ecfg.ca_file       = ca_file;
        ecfg.timeout_ms    = 10000;
        ecfg.override_host = override_host;
        ecfg.override_port = override_port;
        struct euicc_download_result dres;
        rc = euicc_lpa_download_profile(&tr, slot_id, arg1, cc_str, &ecfg,
                                        auto_enable, cli_progress_cb, NULL, &dres);
        if (rc == 0) {
            printf("EUICC_DOWNLOAD ok=1 slot=%u tx=%s iccid=", (unsigned)slot_id, dres.transaction_id);
            print_masked_id(dres.installed_iccid, raw_mode);
            printf(" auto_enabled=%d notif=%d\n", dres.auto_enabled ? 1 : 0, dres.notification_sent ? 1 : 0);
        } else {
            fprintf(stderr, "ERROR: download failed rc=%d step=%d detail=%s\n",
                    rc, dres.final_step, dres.error_detail);
        }
        goto cleanup;
    }

    if (strcmp(cmd, "probe") == 0 && mock_mode) {
        for (uint16_t s = 0u; s < DIJUN_EUICC_MAX_SLOTS; ++s) {
            int pch = 0;
            if (tr.open_channel(tr.ctx, s, aid_hex, &pch) == 0) {
                char eid[40] = "";
                struct euicc_info2 info2;
                (void)euicc_es10c_get_eid(&tr, s, pch, eid);
                (void)euicc_es10b_get_euicc_info2(&tr, s, pch, &info2);
                printf("SLOT[%u] present=1 euicc=1 backend=mock free_nvram=%u eid=",
                       (unsigned)s, info2.free_nvram_bytes);
                print_masked_id(eid, raw_mode);
                printf("\n");
                (void)tr.close_channel(tr.ctx, s, pch);
            }
        }
        goto cleanup;
    }

    int ch = 0;
    rc = tr.open_channel(tr.ctx, slot_id, aid_hex, &ch);
    if (rc != 0) {
        fprintf(stderr, "ERROR: open_logical_channel(ISD-R, slot=%u) failed rc=%d\n", (unsigned)slot_id, rc);
        goto cleanup;
    }

    if (strcmp(cmd, "eid") == 0) {
        char eid[40];
        rc = euicc_es10c_get_eid(&tr, slot_id, ch, eid);
        if (rc == 0) {
            printf("EUICC_EID=");
            print_masked_id(eid, raw_mode);
            printf(" len=%zu slot=%u\n", strlen(eid), (unsigned)slot_id);
        }
    } else if (strcmp(cmd, "info") == 0) {
        struct euicc_info2 info2;
        rc = euicc_es10b_get_euicc_info2(&tr, slot_id, ch, &info2);
        if (rc == 0) {
            printf("EUICC_INFO2 slot=%u svn=%s profile_ver=%s fw=%s free_nvram=%u free_ram=%u\n",
                   (unsigned)slot_id, info2.svn, info2.profile_version, info2.euicc_fw_ver,
                   info2.free_nvram_bytes, info2.free_ram_bytes);
        }
    } else if (strcmp(cmd, "addresses") == 0) {
        struct euicc_configured_addresses addrs;
        rc = euicc_es10a_get_configured_addresses(&tr, slot_id, ch, &addrs);
        if (rc == 0) {
            printf("EUICC_ADDR slot=%u default_dp=%s root_ds=%s\n",
                   (unsigned)slot_id, addrs.default_dp_address, addrs.root_ds_address);
        }
    } else if (strcmp(cmd, "list") == 0) {
        struct euicc_profile_info list[EUICC_MAX_PROFILES];
        size_t cnt = 0u;
        rc = euicc_es10c_get_profiles_info(&tr, slot_id, ch, list, EUICC_MAX_PROFILES, &cnt);
        if (rc == 0) {
            printf("EUICC_PROFILES slot=%u count=%zu\n", (unsigned)slot_id, cnt);
            for (size_t i = 0; i < cnt; ++i) {
                printf("PROFILE[%zu] iccid=", i);
                print_masked_id(list[i].iccid, raw_mode);
                printf(" state=%s spn=%s nick=%s\n",
                       list[i].state ? "ENABLED" : "DISABLED",
                       list[i].spn, list[i].nickname);
            }
        }
    } else if (strcmp(cmd, "enable") == 0 && arg1) {
        int es_rc = -1;
        rc = euicc_es10c_enable_profile(&tr, slot_id, ch, arg1, refresh, &es_rc);
        if (rc == 0) {
            printf("EUICC_ENABLE slot=%u es10_rc=%d refresh=%d\n", (unsigned)slot_id, es_rc, refresh ? 1 : 0);
            if (es_rc == 0 && refresh && !mock_mode) {
                struct dijun_euicc_refresh_resp rresp;
                (void)euicc_sock_trigger_sim_refresh(sock_path, slot_id, 0u, &rresp);
            }
        }
    } else if (strcmp(cmd, "disable") == 0 && arg1) {
        int es_rc = -1;
        rc = euicc_es10c_disable_profile(&tr, slot_id, ch, arg1, refresh, &es_rc);
        if (rc == 0) {
            printf("EUICC_DISABLE slot=%u es10_rc=%d refresh=%d\n", (unsigned)slot_id, es_rc, refresh ? 1 : 0);
        }
    } else if (strcmp(cmd, "delete") == 0 && arg1) {
        int es_rc = -1;
        rc = euicc_es10c_delete_profile(&tr, slot_id, ch, arg1, &es_rc);
        if (rc == 0) printf("EUICC_DELETE slot=%u es10_rc=%d\n", (unsigned)slot_id, es_rc);
    } else if (strcmp(cmd, "nickname") == 0 && arg1 && arg2) {
        int es_rc = -1;
        rc = euicc_es10c_set_nickname(&tr, slot_id, ch, arg1, arg2, &es_rc);
        if (rc == 0) printf("EUICC_NICKNAME slot=%u es10_rc=%d\n", (unsigned)slot_id, es_rc);
    } else if (strcmp(cmd, "notifications") == 0) {
        struct euicc_notification_meta list[EUICC_MAX_NOTIFICATIONS];
        size_t cnt = 0u;
        rc = euicc_es10b_list_notifications(&tr, slot_id, ch, list, EUICC_MAX_NOTIFICATIONS, &cnt);
        if (rc == 0) {
            printf("EUICC_NOTIFICATIONS slot=%u count=%zu\n", (unsigned)slot_id, cnt);
            for (size_t i = 0; i < cnt; ++i) {
                printf("NOTIF[%zu] seq=%llu op=0x%02x addr=%s\n",
                       i, (unsigned long long)list[i].seq_number,
                       (unsigned)list[i].profile_mgmt_op, list[i].notification_address);
            }
        }
    } else {
        fprintf(stderr, "ERROR: unknown command or missing argument\n");
        rc = -EINVAL;
    }

    (void)tr.close_channel(tr.ctx, slot_id, ch);

cleanup:
    if (mcard) euicc_mock_card_destroy(mcard);
    else euicc_sock_transport_free(&tr);
    return (rc == 0) ? 0 : 1;
}
