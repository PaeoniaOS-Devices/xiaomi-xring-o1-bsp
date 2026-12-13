/* SPDX-License-Identifier: Apache-2.0
 * euicc_napi.c - N-API bindings for libeuiccnapi.so (@app:com.dijun.euicclpa/entry/euiccnapi)
 * ZERO fchmod(), ZERO abort(), ZERO emutls.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "euicc_napi_bridge.h"

#include <napi/native_api.h>
#include <stdlib.h>
#include <string.h>

static napi_value make_utf8_ret(napi_env env, const char *s)
{
    napi_value ret = NULL;
    if (!s) s = "{}";
    napi_create_string_utf8(env, s, strlen(s), &ret);
    return ret;
}

static napi_value napi_euicc_rpc(napi_env env, napi_callback_info info)
{
    size_t argc = 2;
    napi_value args[2];
    napi_get_cb_info(env, info, &argc, args, NULL, NULL);

    char *req = (char *)calloc(1u, 2048u);
    char sock[256] = { 0 };
    size_t len = 0;
    if (!req) return make_utf8_ret(env, "{\"ok\":false,\"err\":\"oom\"}");
    if (argc >= 1) (void)napi_get_value_string_utf8(env, args[0], req, 2048u, &len);
    if (argc >= 2) (void)napi_get_value_string_utf8(env, args[1], sock, sizeof(sock), &len);

    char *out = (char *)malloc(16384u);
    if (!out) {
        free(req);
        return make_utf8_ret(env, "{\"ok\":false,\"err\":\"oom\"}");
    }
    (void)euicc_napi_rpc(sock[0] ? sock : NULL, req, out, 16384u);
    napi_value ret = make_utf8_ret(env, out);
    free(out);
    free(req);
    return ret;
}

static napi_value napi_parse_ac(napi_env env, napi_callback_info info)
{
    size_t argc = 1;
    napi_value args[1];
    napi_get_cb_info(env, info, &argc, args, NULL, NULL);

    char ac[512] = { 0 };
    size_t len = 0;
    if (argc >= 1) (void)napi_get_value_string_utf8(env, args[0], ac, sizeof(ac), &len);

    char out[1024];
    (void)euicc_napi_parse_ac_json(ac, out, sizeof(out));
    return make_utf8_ret(env, out);
}

static napi_value napi_hash_cc(napi_env env, napi_callback_info info)
{
    size_t argc = 2;
    napi_value args[2];
    napi_get_cb_info(env, info, &argc, args, NULL, NULL);

    char cc[128] = { 0 };
    char tx[128] = { 0 };
    size_t len = 0;
    if (argc >= 1) (void)napi_get_value_string_utf8(env, args[0], cc, sizeof(cc), &len);
    if (argc >= 2) (void)napi_get_value_string_utf8(env, args[1], tx, sizeof(tx), &len);

    char hex[80] = { 0 };
    (void)euicc_napi_hash_cc_hex(cc, tx, hex, sizeof(hex));
    return make_utf8_ret(env, hex);
}

static napi_value napi_dual_sim_status(napi_env env, napi_callback_info info)
{
    size_t argc = 1;
    napi_value args[1];
    napi_get_cb_info(env, info, &argc, args, NULL, NULL);

    char sock[256] = { 0 };
    size_t len = 0;
    if (argc >= 1) (void)napi_get_value_string_utf8(env, args[0], sock, sizeof(sock), &len);

    char *out = (char *)malloc(4096u);
    if (!out) return make_utf8_ret(env, "{\"ok\":false,\"err\":\"oom\"}");
    (void)euicc_napi_get_dual_sim_status(sock[0] ? sock : NULL, out, 4096u);
    napi_value ret = make_utf8_ret(env, out);
    free(out);
    return ret;
}

static napi_value euicc_napi_init(napi_env env, napi_value exports)
{
    napi_property_descriptor desc[] = {
        { "rpc", NULL, napi_euicc_rpc, NULL, NULL, NULL, napi_default, NULL },
        { "parseActivationCode", NULL, napi_parse_ac, NULL, NULL, NULL, napi_default, NULL },
        { "hashConfirmationCode", NULL, napi_hash_cc, NULL, NULL, NULL, napi_default, NULL },
        { "getDualSimStatus", NULL, napi_dual_sim_status, NULL, NULL, NULL, napi_default, NULL },
    };
    napi_define_properties(env, exports, sizeof(desc) / sizeof(desc[0]), desc);
    return exports;
}

static napi_module g_euiccnapi_module = {
    .nm_version       = NAPI_MODULE_VERSION,
    .nm_flags         = 0,
    .nm_filename      = NULL,
    .nm_register_func = euicc_napi_init,
    .nm_modname       = "euiccnapi",
    .nm_priv          = NULL,
    .reserved         = { 0 },
};

__attribute__((constructor)) static void register_euiccnapi_module(void)
{
    napi_module_register(&g_euiccnapi_module);
}
