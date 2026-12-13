/* SPDX-License-Identifier: Apache-2.0 */
/* Pure C11 client for Android KeyMint V3 & Gatekeeper V1 AIDL HALs via runtime dlopen(libbinder_ndk.so). */
#ifndef DIJUN_AIDL_KM3_GK_CLIENT_H
#define DIJUN_AIDL_KM3_GK_CLIENT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* KeyMint V3 AIDL instances & interface descriptors */
#define KM3_SERVICE_INSTANCE     "android.hardware.security.keymint.IKeyMintDevice/default"
#define KM3_DEVICE_DESCRIPTOR    "android.hardware.security.keymint.IKeyMintDevice"
#define KM3_OPERATION_DESCRIPTOR "android.hardware.security.keymint.IKeyMintOperation"
#define GK1_SERVICE_INSTANCE     "android.hardware.gatekeeper.IGatekeeper/default"
#define GK1_DESCRIPTOR           "android.hardware.gatekeeper.IGatekeeper"

/* Error & status codes */
#define KM3_OK                      0
#define KM3_ERR_OFFLINE           (-11)
#define KM3_ERR_INVALID_ARG       (-22)
#define KM3_ERR_VERIFICATION      (-30)
#define KM3_ERR_KEY_REQUIRES_UPG  (-62)

/* Gatekeeper V1 status & service-specific codes (IGatekeeper.aidl) */
#define GK1_STATUS_OK               0
#define GK1_STATUS_REENROLL         1
#define GK1_ERR_GENERAL_FAILURE   (-1)
#define GK1_ERR_RETRY_TIMEOUT     (-2)

/* SecurityLevel */
#define KM3_SEC_LEVEL_SOFTWARE            0
#define KM3_SEC_LEVEL_TRUSTED_ENVIRONMENT 1
#define KM3_SEC_LEVEL_STRONGBOX           2

/* KeyPurpose */
#define KM3_PURPOSE_ENCRYPT    0
#define KM3_PURPOSE_DECRYPT    1
#define KM3_PURPOSE_SIGN       2
#define KM3_PURPOSE_VERIFY     3
#define KM3_PURPOSE_WRAP_KEY   5
#define KM3_PURPOSE_ATTEST_KEY 7

/* Algorithm */
#define KM3_ALG_RSA        1
#define KM3_ALG_EC         3
#define KM3_ALG_AES        32
#define KM3_ALG_TRIPLE_DES 33
#define KM3_ALG_HMAC       128

/* BlockMode */
#define KM3_MODE_ECB 1
#define KM3_MODE_CBC 2
#define KM3_MODE_CTR 3
#define KM3_MODE_GCM 32

/* PaddingMode */
#define KM3_PAD_NONE              1
#define KM3_PAD_RSA_OAEP          2
#define KM3_PAD_RSA_PSS           3
#define KM3_PAD_RSA_PKCS1_ENCRYPT 4
#define KM3_PAD_RSA_PKCS1_SIGN    5
#define KM3_PAD_PKCS7             64

/* Digest */
#define KM3_DIGEST_NONE      0
#define KM3_DIGEST_MD5       1
#define KM3_DIGEST_SHA1      2
#define KM3_DIGEST_SHA_2_224 3
#define KM3_DIGEST_SHA_2_256 4
#define KM3_DIGEST_SHA_2_384 5
#define KM3_DIGEST_SHA_2_512 6

/* EcCurve */
#define KM3_EC_CURVE_P_224 0
#define KM3_EC_CURVE_P_256 1
#define KM3_EC_CURVE_P_384 2
#define KM3_EC_CURVE_P_521 3
#define KM3_EC_CURVE_25519 4

/* KeyFormat */
#define KM3_KEY_FORMAT_X509  0
#define KM3_KEY_FORMAT_PKCS8 1
#define KM3_KEY_FORMAT_RAW   3

/* KeyMint Tags (verified against lib_android_keymaster_keymint_utils.so) */
#define KM3_TAG_PURPOSE                     0x20000001u
#define KM3_TAG_ALGORITHM                   0x10000002u
#define KM3_TAG_KEY_SIZE                    0x30000003u
#define KM3_TAG_BLOCK_MODE                  0x20000004u
#define KM3_TAG_DIGEST                      0x20000005u
#define KM3_TAG_PADDING                     0x20000006u
#define KM3_TAG_CALLER_NONCE                0x70000007u
#define KM3_TAG_MIN_MAC_LENGTH              0x30000008u
#define KM3_TAG_EC_CURVE                    0x1000000au
#define KM3_TAG_RSA_PUBLIC_EXPONENT         0x500000c8u
#define KM3_TAG_RSA_OAEP_MGF_DIGEST         0x200000cbu /* Tag::RSA_OAEP_MGF_DIGEST = (ENUM_REP | 203), verified in kmutils.so:0x54a8 & km3:0x10120 */
#define KM3_TAG_ACTIVE_DATETIME             0x60000190u
#define KM3_TAG_ORIGINATION_EXPIRE_DATETIME 0x60000191u
#define KM3_TAG_USAGE_EXPIRE_DATETIME       0x60000192u
#define KM3_TAG_USER_ID                     0x300001f5u
#define KM3_TAG_USER_SECURE_ID              0xa00001f6u
#define KM3_TAG_NO_AUTH_REQUIRED            0x700001f7u
#define KM3_TAG_USER_AUTH_TYPE              0x100001f8u
#define KM3_TAG_AUTH_TIMEOUT                0x300001f9u
#define KM3_TAG_CREATION_DATETIME           0x600002bdu
#define KM3_TAG_ORIGIN                      0x100002beu
#define KM3_TAG_ATTESTATION_CHALLENGE       0x900002c4u
#define KM3_TAG_ATTESTATION_APPLICATION_ID  0x900002c5u
#define KM3_TAG_NONCE                       0x900003e9u
#define KM3_TAG_MAC_LENGTH                  0x300003ebu
#define KM3_TAG_CERTIFICATE_SERIAL          0x800003eeu
#define KM3_TAG_CERTIFICATE_SUBJECT         0x900003efu
#define KM3_TAG_CERTIFICATE_NOT_BEFORE      0x600003f0u
#define KM3_TAG_CERTIFICATE_NOT_AFTER       0x600003f1u
#define KM3_TAG_STORAGE_KEY                 0x700002d2u

struct km3_key_param {
    uint32_t tag;
    int32_t  i32;
    int64_t  i64;
    const uint8_t *blob;
    uint32_t blob_len;
};

static inline struct km3_key_param km3_param_i32(uint32_t tag, int32_t v) {
    struct km3_key_param p = { tag, v, 0, NULL, 0 };
    return p;
}

static inline struct km3_key_param km3_param_bool(uint32_t tag, bool b) {
    struct km3_key_param p = { tag, b ? 1 : 0, 0, NULL, 0 };
    return p;
}

static inline struct km3_key_param km3_param_i64(uint32_t tag, int64_t v) {
    struct km3_key_param p = { tag, 0, v, NULL, 0 };
    return p;
}

static inline struct km3_key_param km3_param_bytes(uint32_t tag, const uint8_t *data, uint32_t len) {
    struct km3_key_param p = { tag, 0, 0, data, len };
    return p;
}

struct km3_hw_info {
    int32_t version_number;
    int32_t security_level;
    char    keymint_name[128];
    char    keymint_author[128];
    bool    timestamp_token_required;
};

struct km3_cert {
    uint8_t *der;
    uint32_t der_len;
};

struct km3_key_result {
    uint8_t        *key_blob;
    uint32_t        key_blob_len;
    struct km3_cert *certs;
    uint32_t        cert_count;
    int32_t         highest_sec_level;
    int32_t         characteristic_count;
};

struct gk1_hw_auth_token {
    int64_t challenge;
    int64_t user_id;
    int64_t authenticator_id;
    int32_t authenticator_type;
    int64_t timestamp_ms;
    uint8_t mac[32];
};

struct gk1_enroll_res {
    int32_t  status_code;
    int32_t  timeout_ms;
    int64_t  secure_user_id;
    uint8_t *handle;
    uint32_t handle_len;
};

struct gk1_verify_res {
    int32_t status_code;
    int32_t timeout_ms;
    bool    has_auth_token;
    struct gk1_hw_auth_token auth_token;
};

typedef struct km3_op_handle km3_op_t;

/* Lifecycle & health probes (return 0 / true on live service) */
int  km3_init(void);
void km3_shutdown(void);
bool km3_is_online(void);
bool gk1_is_online(void);

/* Helper converters & strict KeyMint V3 Tag sanitizer */
void km3_free_key_result(struct km3_key_result *res);
void gk1_free_enroll_res(struct gk1_enroll_res *res);
void km3_auth_token_serialize_69b(const struct gk1_hw_auth_token *tok, uint8_t out69[69]);
int  km3_auth_token_deserialize_69b(const uint8_t in69[69], struct gk1_hw_auth_token *out);
bool km3_is_valid_tag(uint32_t tag);
uint32_t km3_sanitize_params(const struct km3_key_param *in_params, uint32_t in_count,
                             struct km3_key_param *out_params, uint32_t out_cap,
                             uint32_t *out_dropped);

/* KeyMint V3 operations: return 0 on AIDL OK, negative binder/service error otherwise */
int32_t km3_get_hardware_info(struct km3_hw_info *out);

int32_t km3_generate_key(const struct km3_key_param *params, uint32_t param_count,
                         const uint8_t *attest_key_blob, uint32_t attest_key_blob_len,
                         const struct km3_key_param *attest_params, uint32_t attest_param_count,
                         const uint8_t *issuer_subject, uint32_t issuer_subject_len,
                         struct km3_key_result *out);

int32_t km3_import_key(const struct km3_key_param *params, uint32_t param_count,
                       int32_t key_format,
                       const uint8_t *key_data, uint32_t key_data_len,
                       struct km3_key_result *out);

int32_t km3_upgrade_key(const uint8_t *key_blob, uint32_t key_blob_len,
                        const struct km3_key_param *upgrade_params, uint32_t param_count,
                        uint8_t **out_new_blob, uint32_t *out_new_len);

int32_t km3_delete_key(const uint8_t *key_blob, uint32_t key_blob_len);

int32_t km3_convert_storage_key_to_ephemeral(const uint8_t *storage_blob, uint32_t storage_blob_len,
                                             uint8_t **out_ephemeral, uint32_t *out_ephemeral_len);

int32_t km3_begin(int32_t purpose,
                  const uint8_t *key_blob, uint32_t key_blob_len,
                  const struct km3_key_param *params, uint32_t param_count,
                  const struct gk1_hw_auth_token *auth_token,
                  km3_op_t **out_op,
                  int64_t *out_challenge,
                  uint8_t *out_nonce, uint32_t *out_nonce_len);

int32_t km3_op_update_aad(km3_op_t *op,
                          const uint8_t *aad, uint32_t aad_len,
                          const struct gk1_hw_auth_token *auth_token);

int32_t km3_op_update(km3_op_t *op,
                      const uint8_t *input, uint32_t input_len,
                      const struct gk1_hw_auth_token *auth_token,
                      uint8_t **out_buf, uint32_t *out_len);

int32_t km3_op_finish(km3_op_t *op,
                      const uint8_t *input, uint32_t input_len,
                      const uint8_t *signature, uint32_t signature_len,
                      const struct gk1_hw_auth_token *auth_token,
                      uint8_t **out_buf, uint32_t *out_len);

int32_t km3_op_abort(km3_op_t *op);

/* Gatekeeper V1 operations */
int32_t gk1_enroll(int32_t uid,
                   const uint8_t *cur_handle, uint32_t cur_handle_len,
                   const uint8_t *cur_secret, uint32_t cur_secret_len,
                   const uint8_t *new_secret, uint32_t new_secret_len,
                   struct gk1_enroll_res *out);

int32_t gk1_verify(int32_t uid,
                   int64_t challenge,
                   const uint8_t *enrolled_handle, uint32_t enrolled_handle_len,
                   const uint8_t *provided_secret, uint32_t provided_secret_len,
                   struct gk1_verify_res *out);

int32_t gk1_delete_user(int32_t uid);

#ifdef DIJUN_HOST_TEST_BUILD
struct aidl_km3_mock_ops {
    bool    (*km3_is_online)(void);
    bool    (*gk1_is_online)(void);
    int32_t (*km3_get_hardware_info)(struct km3_hw_info *out);
    int32_t (*km3_generate_key)(const struct km3_key_param *params, uint32_t param_count,
                                const uint8_t *attest_key_blob, uint32_t attest_key_blob_len,
                                const struct km3_key_param *attest_params, uint32_t attest_param_count,
                                const uint8_t *issuer_subject, uint32_t issuer_subject_len,
                                struct km3_key_result *out);
    int32_t (*km3_import_key)(const struct km3_key_param *params, uint32_t param_count,
                              int32_t key_format,
                              const uint8_t *key_data, uint32_t key_data_len,
                              struct km3_key_result *out);
    int32_t (*km3_upgrade_key)(const uint8_t *key_blob, uint32_t key_blob_len,
                               const struct km3_key_param *upgrade_params, uint32_t param_count,
                               uint8_t **out_new_blob, uint32_t *out_new_len);
    int32_t (*km3_delete_key)(const uint8_t *key_blob, uint32_t key_blob_len);
    int32_t (*km3_convert_storage_key_to_ephemeral)(const uint8_t *storage_blob, uint32_t storage_blob_len,
                                                    uint8_t **out_ephemeral, uint32_t *out_ephemeral_len);
    int32_t (*km3_begin)(int32_t purpose,
                         const uint8_t *key_blob, uint32_t key_blob_len,
                         const struct km3_key_param *params, uint32_t param_count,
                         const struct gk1_hw_auth_token *auth_token,
                         km3_op_t **out_op,
                         int64_t *out_challenge,
                         uint8_t *out_nonce, uint32_t *out_nonce_len);
    int32_t (*km3_op_update_aad)(km3_op_t *op, const uint8_t *aad, uint32_t aad_len,
                                 const struct gk1_hw_auth_token *auth_token);
    int32_t (*km3_op_update)(km3_op_t *op, const uint8_t *input, uint32_t input_len,
                             const struct gk1_hw_auth_token *auth_token,
                             uint8_t **out_buf, uint32_t *out_len);
    int32_t (*km3_op_finish)(km3_op_t *op, const uint8_t *input, uint32_t input_len,
                             const uint8_t *signature, uint32_t signature_len,
                             const struct gk1_hw_auth_token *auth_token,
                             uint8_t **out_buf, uint32_t *out_len);
    int32_t (*km3_op_abort)(km3_op_t *op);
    int32_t (*gk1_enroll)(int32_t uid,
                          const uint8_t *cur_handle, uint32_t cur_handle_len,
                          const uint8_t *cur_secret, uint32_t cur_secret_len,
                          const uint8_t *new_secret, uint32_t new_secret_len,
                          struct gk1_enroll_res *out);
    int32_t (*gk1_verify)(int32_t uid, int64_t challenge,
                          const uint8_t *enrolled_handle, uint32_t enrolled_handle_len,
                          const uint8_t *provided_secret, uint32_t provided_secret_len,
                          struct gk1_verify_res *out);
    int32_t (*gk1_delete_user)(int32_t uid);
};

void aidl_km3_set_mock_ops(const struct aidl_km3_mock_ops *ops);

typedef struct AIBinder AIBinder;
typedef struct AIBinder_Class AIBinder_Class;
typedef struct AParcel AParcel;
typedef struct AStatus AStatus;

struct aidl_binder_test_api {
    AIBinder *(*checkService)(const char *instance);
    bool (*isAlive)(const AIBinder *binder);
    AIBinder_Class *(*classDefine)(const char *desc,
                                   void *(*onCreate)(void *args),
                                   void (*onDestroy)(void *userData),
                                   int32_t (*onTransact)(AIBinder *binder, uint32_t code,
                                                         const AParcel *in, AParcel *out));
    bool (*associateClass)(AIBinder *binder, const AIBinder_Class *clazz);
    void (*incStrong)(AIBinder *binder);
    void (*decStrong)(AIBinder *binder);
    int32_t (*prepareTransaction)(AIBinder *binder, AParcel **in);
    int32_t (*transact)(AIBinder *binder, uint32_t code,
                        AParcel **in, AParcel **out, uint32_t flags);
    void (*parcelDelete)(AParcel *parcel);
    int32_t (*markSensitive)(const AParcel *parcel);
    int32_t (*getDataPosition)(const AParcel *parcel);
    int32_t (*setDataPosition)(const AParcel *parcel, int32_t position);
    int32_t (*writeInt32)(AParcel *p, int32_t v);
    int32_t (*readInt32)(const AParcel *p, int32_t *v);
    int32_t (*writeInt64)(AParcel *p, int64_t v);
    int32_t (*readInt64)(const AParcel *p, int64_t *v);
    int32_t (*writeBool)(AParcel *p, bool v);
    int32_t (*readBool)(const AParcel *p, bool *v);
    int32_t (*writeByteArray)(AParcel *p, const int8_t *data, int32_t length);
    int32_t (*readByteArray)(const AParcel *p, void *arrayData,
                             bool (*alloc)(void *arrayData, int32_t length, int8_t **outBuffer));
    int32_t (*readString)(const AParcel *p, void *stringData,
                          bool (*alloc)(void *stringData, int32_t length, char **buffer));
    int32_t (*readStrongBinder)(const AParcel *p, AIBinder **binder);
    int32_t (*readStatusHeader)(const AParcel *p, AStatus **status);
    bool (*statusIsOk)(const AStatus *status);
    int32_t (*statusGetStatus)(const AStatus *status);
    int32_t (*statusGetExceptionCode)(const AStatus *status);
    int32_t (*statusGetServiceSpecificError)(const AStatus *status);
    void (*statusDelete)(AStatus *status);
};

/* Install in-memory libbinder_ndk simulator so host ASan/UBSan/TSan tests execute
 * the exact production AParcel serialization/deserialization & AStatus handling paths. */
void aidl_km3_set_test_binder_api(const struct aidl_binder_test_api *api);
#endif

#ifdef __cplusplus
}
#endif

#endif /* DIJUN_AIDL_KM3_GK_CLIENT_H */
