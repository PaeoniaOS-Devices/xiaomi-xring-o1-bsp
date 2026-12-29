/* SPDX-License-Identifier: Apache-2.0
 * dijun_sec_fp_proto.h — Phase 2 (U9) MiTEE (W1 KeyMint@3.0 + Gatekeeper + W5 Goodix
 * Ultrasonic Fingerprint) <-> HarmonyOS HUKS HDI & UserIAM (PIN + Fingerprint)
 * 24-byte SOCK_SEQPACKET + SO_PEERCRED Cross-Runtime Wire Contract.
 */
#ifndef DIJUN_SEC_FP_PROTO_H
#define DIJUN_SEC_FP_PROTO_H

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>

#ifdef __cplusplus
extern "C" {
#endif

#if defined(__cplusplus)
#define DIJUN_STATIC_ASSERT(cond, msg) static_assert(cond, msg)
#elif defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
#define DIJUN_STATIC_ASSERT(cond, msg) _Static_assert(cond, msg)
#else
#define DIJUN_STATIC_ASSERT(cond, msg)
#endif

/* ============================================================================
 * 1. Canonical 24-Byte Bionic Sidecar Frame Header (100% U6 Aligned)
 * ============================================================================ */
#define DIJUN_SC_MAGIC        0x444A5343u /* "DJSC" */
#define DIJUN_SC_VERSION      0x0001u
#define DIJUN_SC_MAX_PAYLOAD  65536u
#define DIJUN_SC_MAX_FDS      16u
#define DIJUN_SC_SOCK_DIR     "/dev/unix/socket/dijun"

#define DIJUN_KM_SOCK_NAME    "keymint.v1"
#define DIJUN_GK_SOCK_NAME    "gatekeeper.v1"
#define DIJUN_FP_SOCK_NAME    "fp.v1"

/* Production .115 UID constants (verified from system:/system/etc/passwd) */
#define DIJUN_UID_ROOT                0u    /* storage_daemon */
#define DIJUN_UID_USERIAM             1088u /* useriam SA */
#define DIJUN_UID_USER_AUTH_HOST      1112u /* user_auth_host */
#define DIJUN_UID_PIN_AUTH_HOST       1113u /* pin_auth_host */
#define DIJUN_UID_FP_AUTH_HOST        1115u /* fingerprint_auth_host */
#define DIJUN_UID_HUKS_SERVICE        3510u /* huks_service SA */

enum dijun_sc_subsys {
    DIJUN_SUBSYS_CORE  = 0,
    DIJUN_SUBSYS_KM    = 1, /* keymint.v1 */
    DIJUN_SUBSYS_GK    = 2, /* gatekeeper.v1 */
    DIJUN_SUBSYS_FP    = 3, /* fp.v1 */
    DIJUN_SUBSYS_AUDIO = 4, /* audio.v1 */
    DIJUN_SUBSYS_RIL   = 5, /* ril.v1 */
    DIJUN_SUBSYS_CAM   = 6, /* camera.v1 */
};

enum dijun_sc_msg_type {
    DIJUN_MSG_REQ       = 1,
    DIJUN_MSG_RESP      = 2,
    DIJUN_MSG_ASYNC_EVT = 3,
    DIJUN_MSG_CANCEL    = 4,
    DIJUN_MSG_PING_PONG = 5,
};

struct dijun_sc_hdr {
    uint32_t magic;        /* 0x444A5343 ("DJSC") */
    uint16_t version;      /* 0x0001 */
    uint8_t  subsys;       /* enum dijun_sc_subsys */
    uint8_t  msg_type;     /* enum dijun_sc_msg_type */
    uint16_t opcode;       /* subsystem method opcode */
    uint16_t fd_count;     /* exact SCM_RIGHTS fd count (0..16) */
    uint32_t req_id;       /* client monotonic request id (0 for async evt) */
    uint32_t payload_len;  /* payload byte length (<= 65536) */
    int32_t  status;       /* 0 on REQ/OK, negative HksErrorCode or -errno on error */
} __attribute__((packed));

DIJUN_STATIC_ASSERT(sizeof(struct dijun_sc_hdr) == 24, "dijun_sc_hdr must be 24 bytes");

struct dijun_ping_resp {
    uint32_t bridge_pid;
    uint32_t active_sessions;
    uint32_t reaped_sessions;
    uint32_t stage_mask;
    uint64_t uptime_ms;
    char     build_tag[40];
} __attribute__((packed));

DIJUN_STATIC_ASSERT(sizeof(struct dijun_ping_resp) == 64, "dijun_ping_resp must be 64 bytes");

/* ============================================================================
 * 2. OpenHarmony HUKS Binary ABI Types (.115 Verified)
 * ============================================================================ */

/* IDL Passthrough Layer (libhuks_hdi_service_1.2.z.so): data at +0x00, dataLen at +0x08 */
struct HuksBlob {
    uint8_t *data;
    uint32_t dataLen;
};

struct HuksParamSet {
    uint8_t *data;
    uint32_t dataLen;
};

struct HuksEncapsulationResult {
    struct HuksBlob encapsulatedData;
    struct HuksBlob sharedSecret;
};

/* Vendor CA Engine Layer (libhuks_ca_hdi.z.so @@1.0): size at +0x00, data at +0x08 */
struct HksBlob {
    uint32_t size;
    uint8_t *data;
};

struct HksParam {
    uint32_t tag;
    union {
        bool           boolParam;
        int32_t        int32Param;
        uint32_t       uint32Param;
        uint64_t       uint64Param;
        struct HksBlob blob;
    };
};

struct HksParamSet {
    uint32_t        paramSetSize;
    uint32_t        paramsCnt;
    struct HksParam params[];
};

struct HksEncapsulationResult {
    struct HksBlob encapsulatedData;
    struct HksBlob sharedSecret;
};

DIJUN_STATIC_ASSERT(sizeof(struct HuksBlob) == 16, "HuksBlob must be 16 bytes");
DIJUN_STATIC_ASSERT(sizeof(struct HksBlob) == 16, "HksBlob must be 16 bytes");
DIJUN_STATIC_ASSERT(sizeof(struct HksParam) == 24, "HksParam must be 24 bytes on LP64");

enum HksErrorCode {
    HKS_SUCCESS                      = 0,
    HKS_FAILURE                      = -1,
    HKS_ERROR_BAD_STATE              = -2,
    HKS_ERROR_INVALID_ARGUMENT       = -3,
    HKS_ERROR_NOT_SUPPORTED          = -4,
    HKS_ERROR_NO_PERMISSION          = -5,
    HKS_ERROR_INSUFFICIENT_DATA      = -6,
    HKS_ERROR_BUFFER_TOO_SMALL       = -7,
    HKS_ERROR_INSUFFICIENT_MEMORY    = -8,
    HKS_ERROR_COMMUNICATION_FAILURE  = -9,
    HKS_ERROR_STORAGE_FAILURE        = -10,
    HKS_ERROR_HARDWARE_FAILURE       = -11,
    HKS_ERROR_ALREADY_EXISTS         = -12,
    HKS_ERROR_NOT_EXIST              = -13,
    HKS_ERROR_NULL_POINTER           = -14,
    HKS_ERROR_INVALID_PUBLIC_KEY     = -17,
    HKS_ERROR_INVALID_PRIVATE_KEY    = -18,
    HKS_ERROR_INVALID_KEY_INFO       = -19,
    HKS_ERROR_HASH_NOT_EQUAL         = -20,
    HKS_ERROR_MALLOC_FAIL            = -21,
    HKS_ERROR_INVALID_KEY_FILE       = -27,
    HKS_ERROR_PARAM_NOT_EXIST        = -30,
    HKS_ERROR_CRYPTO_ENGINE_ERROR    = -31,
    HKS_ERROR_COMMUNICATION_TIMEOUT  = -32,
    HKS_ERROR_VERIFICATION_FAILED    = -38,
    HKS_ERROR_SESSION_REACHED_LIMIT  = -39,
    HKS_ERROR_KEY_AUTH_VERIFY_FAILED = -47,
    HKS_ERROR_KEY_USER_NOT_AUTHENTICATED = -62,
};

enum HksTagType {
    HKS_TAG_TYPE_INVALID = 0u << 28,
    HKS_TAG_TYPE_INT     = 1u << 28,
    HKS_TAG_TYPE_UINT    = 2u << 28,
    HKS_TAG_TYPE_ULONG   = 3u << 28,
    HKS_TAG_TYPE_BOOL    = 4u << 28,
    HKS_TAG_TYPE_BYTES   = 5u << 28,
};

enum HksTag {
    HKS_TAG_ALGORITHM                  = (2u << 28) | 1u,
    HKS_TAG_PURPOSE                    = (2u << 28) | 2u,
    HKS_TAG_KEY_SIZE                   = (2u << 28) | 3u,
    HKS_TAG_DIGEST                     = (2u << 28) | 4u,
    HKS_TAG_PADDING                    = (2u << 28) | 5u,
    HKS_TAG_BLOCK_MODE                 = (2u << 28) | 6u,
    HKS_TAG_KEY_TYPE                   = (2u << 28) | 7u,
    HKS_TAG_ASSOCIATED_DATA            = (5u << 28) | 8u,
    HKS_TAG_NONCE                      = (5u << 28) | 9u,
    HKS_TAG_IV                         = (5u << 28) | 10u,
    HKS_TAG_INFO                       = (5u << 28) | 11u,
    HKS_TAG_SALT                       = (5u << 28) | 12u,
    HKS_TAG_PWD                        = (5u << 28) | 13u,
    HKS_TAG_ITERATION                  = (2u << 28) | 14u,
    HKS_TAG_KEY_GENERATE_TYPE          = (2u << 28) | 15u,
    HKS_TAG_DERIVE_MAIN_KEY            = (5u << 28) | 16u,
    HKS_TAG_DERIVE_FACTOR              = (5u << 28) | 17u,
    HKS_TAG_DERIVE_ALG                 = (2u << 28) | 18u,
    HKS_TAG_AGREE_ALG                  = (2u << 28) | 19u,
    HKS_TAG_AGREE_PUBLIC_KEY_IS_KEY_ALIAS = (4u << 28) | 20u,
    HKS_TAG_AGREE_PRIVATE_KEY_ALIAS    = (5u << 28) | 21u,
    HKS_TAG_AGREE_PUBLIC_KEY           = (5u << 28) | 22u,
    HKS_TAG_KEY_ALIAS                  = (5u << 28) | 23u,
    HKS_TAG_DERIVE_KEY_SIZE            = (2u << 28) | 24u,
    HKS_TAG_IMPORT_KEY_TYPE            = (2u << 28) | 25u,
    HKS_TAG_UNWRAP_ALGORITHM_SUITE     = (2u << 28) | 26u,
    HKS_TAG_RSA_PSS_SALT_LEN_TYPE      = (2u << 28) | 30u, /* 0x2000001e: 0=DIGEST, 1=MAX */
    HKS_TAG_MGF_DIGEST                 = (2u << 28) | 31u, /* 0x2000001f */
    HKS_TAG_USER_ID                    = (2u << 28) | 302u, /* 0x2000012e */
    HKS_TAG_NO_AUTH_REQUIRED           = (4u << 28) | 303u, /* 0x4000012f */
    HKS_TAG_USER_AUTH_TYPE             = (2u << 28) | 304u, /* 0x20000130 */
    HKS_TAG_AUTH_TIMEOUT               = (2u << 28) | 305u, /* 0x20000131: seconds (verified libhuks.z.so & libhuks_service.z.so) */
    HKS_TAG_AUTH_TOKEN                 = (5u << 28) | 306u, /* 0x50000132 */
    HKS_TAG_KEY_AUTH_ACCESS_TYPE       = (2u << 28) | 307u, /* 0x20000133: 1=CLEAR_PWD, 2=NEW_BIO, 4=ALWAYS */
    HKS_TAG_KEY_SECURE_SIGN_TYPE       = (2u << 28) | 308u, /* 0x20000134: 1=WITH_AUTHINFO */
    HKS_TAG_CHALLENGE_TYPE             = (2u << 28) | 309u, /* 0x20000135: 0=NORMAL, 1=CUSTOM, 2=NONE */
    HKS_TAG_CHALLENGE_POS              = (2u << 28) | 310u, /* 0x20000136: 0..3 (8B slice offset for CUSTOM) */
    HKS_TAG_KEY_AUTH_PURPOSE           = (2u << 28) | 311u, /* 0x20000137: subset of key purpose requiring auth */
    HKS_TAG_FRONT_USER_ID              = (1u << 28) | 312u, /* 0x10000138: int32 foreground userId (ALWAYS_VALID isolation) */
    /* Exact .115 / OHOS SDK native_huks_type.h verified definitions:
     *   0x2000013c = UINT | 316 = HKS_TAG_AUTH_STORAGE_LEVEL (0=DE, 1=CE, 2=ECE, 99=OLD_DE_TMP)
     *   0x1000013d = INT  | 317 = HKS_TAG_SPECIFIC_USER_ID   (int32 osAccountId, e.g. 100) */
    HKS_TAG_AUTH_STORAGE_LEVEL         = (2u << 28) | 316u, /* 0x2000013c: 0=DE, 1=CE, 2=ECE, 99=OLD */
    HKS_TAG_SPECIFIC_USER_ID           = (1u << 28) | 317u, /* 0x1000013d: int32 storage userid (e.g. 100) */
    HKS_TAG_USER_AUTH_MODE             = (2u << 28) | 319u, /* 0x2000013f */
    HKS_TAG_ATTESTATION_CHALLENGE      = (5u << 28) | 501u,
    HKS_TAG_ATTESTATION_APPLICATION_ID = (5u << 28) | 502u,
    HKS_TAG_ATTESTATION_ID_BRAND       = (5u << 28) | 503u,
    HKS_TAG_ATTESTATION_ID_DEVICE      = (5u << 28) | 504u,
    HKS_TAG_ATTESTATION_ID_PRODUCT     = (5u << 28) | 505u,
    HKS_TAG_ATTESTATION_ID_MODEL       = (5u << 28) | 510u,
    HKS_TAG_ATTESTATION_MODE           = (2u << 28) | 517u, /* 0x20000205: 0=DEFAULT, 1=ANONYMOUS */
    HKS_TAG_KEY_OVERRIDE               = (4u << 28) | 520u, /* 0x40000208: bool override existing alias */
    HKS_TAG_AE_TAG_LEN                 = (2u << 28) | 521u,
    HKS_TAG_KEY_ACCESS_GROUP           = (5u << 28) | 523u, /* 0x5000020b: OHOS group key isolation */
    HKS_TAG_DEVELOPER_ID               = (5u << 28) | 524u, /* 0x5000020c: OHOS developer id */
    HKS_TAG_AAD                        = (5u << 28) | 527u,
    HKS_TAG_IS_KEY_ALIAS               = (4u << 28) | 1001u,
    HKS_TAG_KEY_STORAGE_FLAG           = (2u << 28) | 1002u,
    HKS_TAG_KEY_FLAG                   = (2u << 28) | 1007u,
    HKS_TAG_PROCESS_NAME               = (5u << 28) | 10001u,
    HKS_TAG_PACKAGE_NAME               = (5u << 28) | 10002u,
    HKS_TAG_KEY                        = (5u << 28) | 10006u,
    HKS_TAG_KEY_VERSION                = (2u << 28) | 10007u,
    HKS_TAG_PAYLOAD_LEN                = (2u << 28) | 10008u,
    HKS_TAG_AE_TAG                     = (5u << 28) | 10009u,
    HKS_TAG_IS_KEY_HANDLE              = (3u << 28) | 10010u,
    /* Exact API 26 libhuks_service.z.so OnSecUserInfo (0x81e2c..0x81e90) + AddEnrolledInfoInParamSet (0x53518..0x53860):
     *   0x5000271e = BYTES | 10014 = u32 count + count * { u32 hksUserAuthType (1=FP,2=FACE,4=PIN), u64 enrolledId } (12B/entry)
     *   0x5000271f = BYTES | 10015 = 8B LE uint64_t secureUid */
    HKS_TAG_USER_AUTH_ENROLL_ID_INFO   = (5u << 28) | 10014u, /* 0x5000271e */
    HKS_TAG_USER_AUTH_SECURE_UID       = (5u << 28) | 10015u, /* 0x5000271f */
    HKS_TAG_USER_AUTH_TYPE_ATL         = (2u << 28) | 10031u, /* 0x2000272f: 1..4 -> ATL1..ATL4 (10000..40000), storage_daemon v1.2 */
    HKS_TAG_OS_VERSION                 = (2u << 28) | 10101u,
    HKS_TAG_OS_PATCHLEVEL              = (2u << 28) | 10102u,
    HKS_TAG_SYMMETRIC_KEY_DATA         = (5u << 28) | 20001u,
    HKS_TAG_ASYMMETRIC_PUBLIC_KEY_DATA = (5u << 28) | 20002u,
    HKS_TAG_ASYMMETRIC_PRIVATE_KEY_DATA= (5u << 28) | 20003u,
    /* .115 libhuks_service.z.so internal IPC context tags (verified via llvm-objdump @ 0x50860..0x508f8, 0xb7a80):
     *   0x20007545 (UINT | 30021) = HKS_TAG_ACCESS_TOKEN_ID (IPCSkeleton::GetCallingTokenID(), processInfo+0x28)
     *   0x40007548 (BOOL | 30024) = HKS_TAG_SCREEN_STATE    (g_isScreenOn @ 0xc7ee8: SCREEN_ON=1 / SCREEN_OFF=0) */
    HKS_TAG_ACCESS_TIME                = (2u << 28) | 30006u, /* 0x20007536 */
    HKS_TAG_USES_TIME                  = (2u << 28) | 30007u, /* 0x20007537 */
    HKS_TAG_CRYPTO_CTX                 = (3u << 28) | 30010u, /* 0x3000753a */
    HKS_TAG_ACCESS_TOKEN_ID            = (2u << 28) | 30021u, /* 0x20007545 */
    HKS_TAG_CALLING_UID                = (2u << 28) | 30021u, /* legacy alias for HKS_TAG_ACCESS_TOKEN_ID */
    HKS_TAG_SCREEN_STATE               = (4u << 28) | 30024u, /* 0x40007548 (BOOL, 0 extra blob bytes) */
    HKS_TAG_CALLING_PKG_TYPE           = (2u << 28) | 30026u, /* 0x2000754a */
};

/* Compile-time ABI anchors verified against HarmonyOS 7.0 API 26 libhuks.z.so,
 * libhuks_service.z.so, and OpenHarmony hks_tag.h (prevent silent tag scrambling). */
DIJUN_STATIC_ASSERT(HKS_TAG_USER_AUTH_TYPE           == 0x20000130u, "HKS_TAG_USER_AUTH_TYPE ABI");
DIJUN_STATIC_ASSERT(HKS_TAG_AUTH_TIMEOUT             == 0x20000131u, "HKS_TAG_AUTH_TIMEOUT ABI");
DIJUN_STATIC_ASSERT(HKS_TAG_AUTH_TOKEN               == 0x50000132u, "HKS_TAG_AUTH_TOKEN ABI");
DIJUN_STATIC_ASSERT(HKS_TAG_KEY_AUTH_ACCESS_TYPE     == 0x20000133u, "HKS_TAG_KEY_AUTH_ACCESS_TYPE ABI");
DIJUN_STATIC_ASSERT(HKS_TAG_KEY_SECURE_SIGN_TYPE     == 0x20000134u, "HKS_TAG_KEY_SECURE_SIGN_TYPE ABI");
DIJUN_STATIC_ASSERT(HKS_TAG_CHALLENGE_TYPE           == 0x20000135u, "HKS_TAG_CHALLENGE_TYPE ABI");
DIJUN_STATIC_ASSERT(HKS_TAG_CHALLENGE_POS            == 0x20000136u, "HKS_TAG_CHALLENGE_POS ABI");
DIJUN_STATIC_ASSERT(HKS_TAG_KEY_AUTH_PURPOSE         == 0x20000137u, "HKS_TAG_KEY_AUTH_PURPOSE ABI");
DIJUN_STATIC_ASSERT(HKS_TAG_FRONT_USER_ID            == 0x10000138u, "HKS_TAG_FRONT_USER_ID ABI");
DIJUN_STATIC_ASSERT(HKS_TAG_AUTH_STORAGE_LEVEL       == 0x2000013cu, "HKS_TAG_AUTH_STORAGE_LEVEL ABI");
DIJUN_STATIC_ASSERT(HKS_TAG_SPECIFIC_USER_ID         == 0x1000013du, "HKS_TAG_SPECIFIC_USER_ID ABI");
DIJUN_STATIC_ASSERT(HKS_TAG_USER_AUTH_MODE           == 0x2000013fu, "HKS_TAG_USER_AUTH_MODE ABI");
DIJUN_STATIC_ASSERT(HKS_TAG_USER_AUTH_ENROLL_ID_INFO == 0x5000271eu, "HKS_TAG_USER_AUTH_ENROLL_ID_INFO ABI");
DIJUN_STATIC_ASSERT(HKS_TAG_USER_AUTH_SECURE_UID     == 0x5000271fu, "HKS_TAG_USER_AUTH_SECURE_UID ABI");
DIJUN_STATIC_ASSERT(HKS_TAG_USER_AUTH_TYPE_ATL       == 0x2000272fu, "HKS_TAG_USER_AUTH_TYPE_ATL ABI");
DIJUN_STATIC_ASSERT(HKS_TAG_PWD                      == 0x5000000du, "HKS_TAG_PWD ABI");
DIJUN_STATIC_ASSERT(HKS_TAG_KEY_GENERATE_TYPE        == 0x2000000fu, "HKS_TAG_KEY_GENERATE_TYPE ABI");
DIJUN_STATIC_ASSERT(HKS_TAG_DERIVE_ALG               == 0x20000012u, "HKS_TAG_DERIVE_ALG ABI");
DIJUN_STATIC_ASSERT(HKS_TAG_AGREE_ALG                == 0x20000013u, "HKS_TAG_AGREE_ALG ABI");
DIJUN_STATIC_ASSERT(HKS_TAG_IMPORT_KEY_TYPE          == 0x20000019u, "HKS_TAG_IMPORT_KEY_TYPE ABI");
DIJUN_STATIC_ASSERT(HKS_TAG_UNWRAP_ALGORITHM_SUITE   == 0x2000001au, "HKS_TAG_UNWRAP_ALGORITHM_SUITE ABI");
DIJUN_STATIC_ASSERT(HKS_TAG_RSA_PSS_SALT_LEN_TYPE    == 0x2000001eu, "HKS_TAG_RSA_PSS_SALT_LEN_TYPE ABI");
DIJUN_STATIC_ASSERT(HKS_TAG_MGF_DIGEST               == 0x2000001fu, "HKS_TAG_MGF_DIGEST ABI");
DIJUN_STATIC_ASSERT(HKS_TAG_ATTESTATION_MODE         == 0x20000205u, "HKS_TAG_ATTESTATION_MODE ABI");
DIJUN_STATIC_ASSERT(HKS_TAG_KEY_OVERRIDE             == 0x40000208u, "HKS_TAG_KEY_OVERRIDE ABI");
DIJUN_STATIC_ASSERT(HKS_TAG_KEY_ACCESS_GROUP         == 0x5000020bu, "HKS_TAG_KEY_ACCESS_GROUP ABI");
DIJUN_STATIC_ASSERT(HKS_TAG_DEVELOPER_ID             == 0x5000020cu, "HKS_TAG_DEVELOPER_ID ABI");

#define DIJUN_HKS_TAG_KEY_ACCESS_GROUP ((5u << 28) | 523u) /* 0x5000020b: OHOS group key isolation */
#define DIJUN_HKS_TAG_DEVELOPER_ID     ((5u << 28) | 524u) /* 0x5000020c: OHOS developer id */
DIJUN_STATIC_ASSERT(DIJUN_HKS_TAG_KEY_ACCESS_GROUP == HKS_TAG_KEY_ACCESS_GROUP, "DIJUN_HKS_TAG_KEY_ACCESS_GROUP ABI");
DIJUN_STATIC_ASSERT(DIJUN_HKS_TAG_DEVELOPER_ID     == HKS_TAG_DEVELOPER_ID,     "DIJUN_HKS_TAG_DEVELOPER_ID ABI");

enum HksRsaPssSaltLenType {
    HKS_RSA_PSS_SALTLEN_DIGEST = 0u,
    HKS_RSA_PSS_SALTLEN_MAX    = 1u,
};

enum HksAttestationMode {
    HKS_ATTESTATION_MODE_DEFAULT   = 0u,
    HKS_ATTESTATION_MODE_ANONYMOUS = 1u,
};

/* OpenHarmony hks_type.h Curve25519 key material header (20B + pubKey + priKey) */
struct HksKeyMaterial25519 {
    uint32_t keyAlg;
    uint32_t keySize;
    uint32_t pubKeySize;
    uint32_t priKeySize;
    uint32_t reserved;
} __attribute__((packed));
DIJUN_STATIC_ASSERT(sizeof(struct HksKeyMaterial25519) == 20, "HksKeyMaterial25519 must be 20 bytes");

enum HksKeyGenerateType {
    HKS_KEY_GENERATE_TYPE_DEFAULT = 0u,
    HKS_KEY_GENERATE_TYPE_DERIVE  = 1u,
    HKS_KEY_GENERATE_TYPE_AGREE   = 2u,
};

enum HuksAlgSuite {
    HKS_UNWRAP_SUITE_X25519_AES_256_GCM_NOPADDING                = 1u,
    HKS_UNWRAP_SUITE_ECDH_AES_256_GCM_NOPADDING                  = 2u,
    HKS_UNWRAP_SUITE_SM2_SM4_128_CBC_PKCS7_WITH_VERIFY_DIG_SM3   = 3u,
    HKS_UNWRAP_SUITE_SM2_SM4_128_CBC_PKCS7                       = 4u,
    HKS_UNWRAP_SUITE_SM2_SM4_ECB_NOPADDING                       = 5u,
    HKS_UNWRAP_SUITE_KEYSTORE                                    = 255u,
};

struct Hks25519KeyPair {
    uint32_t publicBufferSize;
    uint32_t privateBufferSize;
} __attribute__((packed));
DIJUN_STATIC_ASSERT(sizeof(struct Hks25519KeyPair) == 8, "Hks25519KeyPair must be 8 bytes");

enum HksKeyAlg {
    HKS_ALG_RSA    = 1,
    HKS_ALG_ECC    = 2,
    HKS_ALG_DSA    = 3,
    HKS_ALG_AES    = 20,
    HKS_ALG_HMAC   = 50,
    HKS_ALG_HKDF   = 51,
    HKS_ALG_PBKDF2 = 52,
    HKS_ALG_GMKDF  = 53,
    HKS_ALG_ECDH   = 100,
    HKS_ALG_X25519 = 101,
    HKS_ALG_ED25519= 102,
    HKS_ALG_DH     = 103,
    HKS_ALG_SM2    = 150,
    HKS_ALG_SM3    = 151,
    HKS_ALG_SM4    = 152,
};

DIJUN_STATIC_ASSERT(HKS_ALG_GMKDF  == 53u,  "HKS_ALG_GMKDF ABI");
DIJUN_STATIC_ASSERT(HKS_ALG_X25519 == 101u, "HKS_ALG_X25519 ABI");
DIJUN_STATIC_ASSERT(HKS_ALG_SM2    == 150u, "HKS_ALG_SM2 ABI");
DIJUN_STATIC_ASSERT(HKS_ALG_SM3    == 151u, "HKS_ALG_SM3 ABI");
DIJUN_STATIC_ASSERT(HKS_ALG_SM4    == 152u, "HKS_ALG_SM4 ABI");

/* OHOS HUKS user-auth bitmask (HKS_TAG_USER_AUTH_TYPE) */
enum HksUserAuthType {
    HKS_USER_AUTH_TYPE_FINGERPRINT = 1u << 0, /* 1 */
    HKS_USER_AUTH_TYPE_FACE        = 1u << 1, /* 2 */
    HKS_USER_AUTH_TYPE_PIN         = 1u << 2, /* 4 */
    HKS_USER_AUTH_TYPE_TUI_PIN     = 1u << 5, /* 32 */
};

enum HksChallengeType {
    HKS_CHALLENGE_TYPE_NORMAL = 0u,
    HKS_CHALLENGE_TYPE_CUSTOM = 1u,
    HKS_CHALLENGE_TYPE_NONE   = 2u,
};

enum HksAuthAccessType {
    HKS_AUTH_ACCESS_INVALID_CLEAR_PASSWORD = 1u,
    HKS_AUTH_ACCESS_INVALID_NEW_BIO_ENROLL = 2u,
    HKS_AUTH_ACCESS_ALWAYS_VALID           = 4u,
};

/* OHOS UserAuth V4_0::AuthType values embedded inside 140B "DJTK" tokens */
enum DijunUserAuthTokenType {
    DIJUN_UA_AUTH_TYPE_PIN          = 1,
    DIJUN_UA_AUTH_TYPE_FACE         = 2,
    DIJUN_UA_AUTH_TYPE_FINGERPRINT  = 4,
    DIJUN_UA_AUTH_TYPE_RECOVERY_KEY = 8,
    DIJUN_UA_AUTH_TYPE_PRIVATE_PIN  = 16,
};

#define DIJUN_DJTK_MAGIC                 0x4B544A44u /* "DJTK" */
#define DIJUN_DJTF_MAGIC                 0x46544A44u /* "DJTF" failure envelope (MUST reject) */
#define DIJUN_DJTK_VERSION               1u
#define DIJUN_DJTK_WIRE_SIZE             140u
#define DIJUN_DJTK_HMAC_KEY_SIZE         32u
#define DIJUN_DJTK_DOMAIN_STR            "dijun-userauth-token-v1"
#define DIJUN_DJTK_DOMAIN_LEN            23u
#define DIJUN_DJTK_DEFAULT_HMAC_KEY_PATH "/data/chipset/el1/userauth/hmac.key"

/* 140-byte UserAuth Stage-B AuthToken wire format (user_auth_interface_service_4_1.cpp) */
struct dijun_userauth_djtk_token {
    uint32_t magic;            /* [0..4)   0x4B544A44 ("DJTK") */
    uint32_t version;          /* [4..8)   1 */
    int32_t  user_id;          /* [8..12)  OS userId */
    uint32_t auth_trust_level; /* [12..16) ATL1..ATL4 (10000..40000) */
    int32_t  auth_type;        /* [16..20) V4_0::AuthType (1=PIN, 2=FACE, 4=FP) */
    int32_t  auth_mode;        /* [20..24) 0=enroll, 1=auth */
    uint32_t security_level;   /* [24..28) >= 3 */
    int32_t  token_type;       /* [28..32) */
    uint64_t issued_ms;        /* [32..40) CLOCK_BOOTTIME (fallback CLOCK_MONOTONIC) ms */
    uint64_t secure_uid;       /* [40..48) non-zero UserIAM secureUid */
    uint64_t enrolled_id;      /* [48..56) non-zero enrolledId */
    uint64_t credential_id;    /* [56..64) */
    uint32_t challenge_len;    /* [64..68) <= 32 */
    uint32_t reserved;         /* [68..72) must be 0 */
    uint8_t  challenge[32];    /* [72..104) zero-padded past challenge_len */
    uint32_t pad_align;        /* [104..108) must be 0 (zero-initialized in 108B MAC body) */
    uint8_t  hmac[32];         /* [108..140) HMAC-SHA256(hmac.key, "dijun-userauth-token-v1" || tok[0..108]) */
} __attribute__((packed));

DIJUN_STATIC_ASSERT(sizeof(struct dijun_userauth_djtk_token) == DIJUN_DJTK_WIRE_SIZE,
                    "dijun_userauth_djtk_token must be exactly 140 bytes");

enum HksKeyPurpose {
    HKS_KEY_PURPOSE_ENCRYPT = 1,
    HKS_KEY_PURPOSE_DECRYPT = 2,
    HKS_KEY_PURPOSE_SIGN    = 4,
    HKS_KEY_PURPOSE_VERIFY  = 8,
    HKS_KEY_PURPOSE_DERIVE  = 16,
    HKS_KEY_PURPOSE_WRAP    = 32,
    HKS_KEY_PURPOSE_UNWRAP  = 64,
    HKS_KEY_PURPOSE_MAC     = 128,
    HKS_KEY_PURPOSE_AGREE   = 256,
};

enum HksKeyDigest {
    HKS_DIGEST_NONE   = 0,
    HKS_DIGEST_MD5    = 1,
    HKS_DIGEST_SM3    = 2,
    HKS_DIGEST_SHA1   = 10,
    HKS_DIGEST_SHA224 = 11,
    HKS_DIGEST_SHA256 = 12,
    HKS_DIGEST_SHA384 = 13,
    HKS_DIGEST_SHA512 = 14,
};

DIJUN_STATIC_ASSERT(HKS_DIGEST_MD5 == 1u, "HKS_DIGEST_MD5 ABI");
DIJUN_STATIC_ASSERT(HKS_DIGEST_SM3 == 2u, "HKS_DIGEST_SM3 must be 2 per OHOS r206");

enum HksKeyPadding {
    HKS_PADDING_NONE       = 0,
    HKS_PADDING_OAEP       = 1,
    HKS_PADDING_PSS        = 2,
    HKS_PADDING_PKCS1_V1_5 = 3,
    HKS_PADDING_PKCS5      = 4,
    HKS_PADDING_PKCS7      = 5,
};

enum HksCipherMode {
    HKS_MODE_ECB = 1,
    HKS_MODE_CBC = 2,
    HKS_MODE_CTR = 3,
    HKS_MODE_OFB = 4,
    HKS_MODE_CFB = 5,
    HKS_MODE_CCM = 31,
    HKS_MODE_GCM = 32,
};

enum HksImportKeyType {
    HKS_KEY_TYPE_PUBLIC_KEY  = 0,
    HKS_KEY_TYPE_PRIVATE_KEY = 1,
    HKS_KEY_TYPE_KEY_PAIR    = 2,
};

/* ============================================================================
 * 3. KeyMint Subsystem Wire Contract (keymint.v1, subsys == 1)
 * ============================================================================
 * Generic multi-blob wire packing for KM requests & responses:
 *   struct dijun_km_wire_msg {
 *       uint32_t blob_lens[4];   // byte length of each of up to 4 blobs (0 if absent)
 *       uint32_t flags;          // bitmask of which blobs were non-NULL pointers
 *       uint32_t reserved;
 *       uint8_t  bytes[];        // blob[0] || blob[1] || blob[2] || blob[3]
 *   };
 */
enum dijun_km_opcode {
    DIJUN_KM_OP_MODULE_INIT        = 0x0101,
    DIJUN_KM_OP_MODULE_DESTROY     = 0x0102,
    DIJUN_KM_OP_GENERATE_KEY       = 0x0103, /* in: [alias, paramSet, keyIn, -] -> out: [keyOut] */
    DIJUN_KM_OP_IMPORT_KEY         = 0x0104, /* in: [alias, paramSet, key, -]   -> out: [keyOut] */
    DIJUN_KM_OP_IMPORT_WRAPPED_KEY = 0x0105, /* in: [wrapAlias, wrapKey, wrappedData, paramSet] -> out: [keyOut] */
    DIJUN_KM_OP_EXPORT_PUBLIC_KEY  = 0x0106, /* in: [key, paramSet, -, -]       -> out: [pubKey] */
    DIJUN_KM_OP_DELETE_KEY         = 0x0107, /* in: [alias, paramSet, -, -]     -> out: [] */
    DIJUN_KM_OP_GET_KEY_PROPS      = 0x0108, /* in: [paramSet, key, -, -]       -> out: [] */
    DIJUN_KM_OP_INIT               = 0x0109, /* in: [key, paramSet, -, -]       -> out: [handle(8B), token] */
    DIJUN_KM_OP_UPDATE             = 0x010A, /* in: [handle, paramSet, inData,-]-> out: [outData] */
    DIJUN_KM_OP_FINISH             = 0x010B, /* in: [handle, paramSet, inData,-]-> out: [outData] */
    DIJUN_KM_OP_ABORT              = 0x010C, /* in: [handle, paramSet, -, -]    -> out: [] */
    DIJUN_KM_OP_ATTEST_KEY         = 0x010D, /* in: [key, paramSet, -, -]       -> out: [certChain] */
    DIJUN_KM_OP_GENERATE_RANDOM    = 0x010E, /* in: [paramSet, reqLen(4B), -, -]-> out: [random] */
    DIJUN_KM_OP_SIGN               = 0x010F, /* in: [key, paramSet, srcData, -] -> out: [sig] */
    DIJUN_KM_OP_VERIFY             = 0x0110, /* in: [key, paramSet, srcData,sig]-> out: [] */
    DIJUN_KM_OP_ENCRYPT            = 0x0111, /* in: [key, paramSet, plain, -]   -> out: [cipher] */
    DIJUN_KM_OP_DECRYPT            = 0x0112, /* in: [key, paramSet, cipher, -]  -> out: [plain] */
    DIJUN_KM_OP_AGREE_KEY          = 0x0113, /* in: [paramSet, privKey, peerPub]-> out: [agreed] */
    DIJUN_KM_OP_DERIVE_KEY         = 0x0114, /* in: [paramSet, kdfKey, -, -]    -> out: [derived] */
    DIJUN_KM_OP_MAC                = 0x0115, /* in: [key, paramSet, srcData, -] -> out: [mac] */
    DIJUN_KM_OP_UPGRADE_KEY        = 0x0116, /* in: [oldKey, paramSet, -, -]    -> out: [newKey] */
};

struct dijun_km_wire_hdr {
    uint32_t blob_lens[4];
    uint32_t present_mask;
    uint32_t aux_u32; /* e.g., requested output buffer capacity */
} __attribute__((packed));

DIJUN_STATIC_ASSERT(sizeof(struct dijun_km_wire_hdr) == 24, "dijun_km_wire_hdr must be 24 bytes");

/* Inner sealed keyblob stored inside HKS_TAG_KEY of the returned HksParamSet:
 * Encrypted under Sidecar/KeyMint master_kek using AES-256-GCM with both
 * this inner header (magic..pub_len) AND outer HksParamSet metadata as AAD.
 * Contains ZERO plaintext key bytes!
 */
#define DIJUN_MTKB_MAGIC            0x4D544B42u /* "MTKB" */
#define DIJUN_MTKB_VERSION          0x0001u
#define DIJUN_MTKB_FLAG_HW_KEYMINT  0x0001u /* bit0: MiTEE HW KeyMint active */
#define DIJUN_MTKB_FLAG_AEAD_SEALED 0x0002u /* bit1: Sidecar AEAD sealed */
#define DIJUN_MTKB_FLAG_EXTERNAL_REF 0x0004u /* bit2: A2 ct holds 32B external key_ref handle */

struct dijun_mtkb_hdr {
    uint32_t magic;       /* DIJUN_MTKB_MAGIC */
    uint16_t version;     /* DIJUN_MTKB_VERSION */
    uint16_t backend_flg; /* bit0: MiTEE HW KeyMint active, bit1: Sidecar AEAD sealed */
    uint32_t alg;
    uint32_t key_size;
    uint32_t purpose;
    uint32_t digest;
    uint32_t padding;
    uint32_t block_mode;
    uint32_t owner_uid;   /* SO_PEERCRED uid bound in GCM AAD */
    uint32_t ct_len;      /* AES-256-GCM encrypted secret/private key length */
    uint32_t pub_len;     /* Unencrypted SPKI public key length (0 for symmetric/HMAC) */
    uint8_t  iv[12];      /* 96-bit CSPRNG nonce */
    uint8_t  gcm_tag[16]; /* 128-bit AES-256-GCM authentication tag */
    /* Followed immediately by uint8_t ct[ct_len] and uint8_t pub[pub_len] */
} __attribute__((packed));

DIJUN_STATIC_ASSERT(sizeof(struct dijun_mtkb_hdr) == 72, "dijun_mtkb_hdr must be 72 bytes");

#define DIJUN_MTHW_MAGIC             0x4D544857u /* "MTHW" */
#define DIJUN_MTHW_VERSION           0x0002u
#define DIJUN_MTHW_FLAG_HW_KEYMINT   0x0001u /* bit0: MiTEE HW KeyMint V3 active */
#define DIJUN_MTHW_FLAG_KM3_SEALED   0x0002u /* bit1: Sealed inside MiTEE TEE */
#define DIJUN_MTHW_FLAG_EXTERNAL_REF 0x0004u /* bit2: ct holds 32B external key_ref handle */
#define DIJUN_MTHW_KIND_DIRECT_KM3   1u      /* Direct MiTEE KeyMint V3 asymmetric keyblob */
#define DIJUN_MTHW_KIND_KM3_WRAPPED  2u      /* Secret material wrapped via hw_wrap.km3blob */

struct dijun_mthw_hdr {
    uint32_t magic;        /* DIJUN_MTHW_MAGIC */
    uint16_t version;      /* DIJUN_MTHW_VERSION */
    uint16_t backend_flg;  /* DIJUN_MTHW_FLAG_* */
    uint32_t alg;
    uint32_t key_size;
    uint32_t purpose;
    uint32_t digest;
    uint32_t padding;
    uint32_t block_mode;
    uint32_t key_kind;     /* DIJUN_MTHW_KIND_* */
    uint32_t owner_uid;
    uint8_t  nonce[12];    /* MiTEE KM3 GCM 12B nonce for KM3_WRAPPED payloads */
    uint8_t  reserved[12]; /* zero reserved */
    uint32_t ct_len;       /* external: 32 (ext_ref), inline: sealed ciphertext+tag len */
    uint32_t pub_len;      /* 0 for external/symmetric */
} __attribute__((packed));

DIJUN_STATIC_ASSERT(sizeof(struct dijun_mthw_hdr) == 72, "dijun_mthw_hdr must be 72 bytes");

#define DIJUN_OUTER_MTHW_FIXED_LEN   352u /* 8B HksParamSet + 10*24B HksParam + 72B mthw_hdr + 32B ext_ref */
DIJUN_STATIC_ASSERT(8u + 10u * sizeof(struct HksParam) + sizeof(struct dijun_mthw_hdr) + 32u == DIJUN_OUTER_MTHW_FIXED_LEN,
                    "DIJUN_OUTER_MTHW_FIXED_LEN must equal exact serialized outer MTHW blob size");

/* ============================================================================
 * 4. Gatekeeper / PIN Subsystem Wire Contract (gatekeeper.v1, subsys == 2)
 * ============================================================================ */
enum dijun_gk_opcode {
    DIJUN_GK_OP_GET_EXECUTOR_INFO = 0x0201,
    DIJUN_GK_OP_ENROLL            = 0x0202,
    DIJUN_GK_OP_VERIFY            = 0x0203,
    DIJUN_GK_OP_DELETE            = 0x0204,
    DIJUN_GK_OP_GET_PROPERTY      = 0x0205,
    DIJUN_GK_OP_SET_FRAMEWORK_KEY = 0x0206,
};

/* Standard 69-byte HardwareAuthToken + extra UserIAM metadata */
struct dijun_hw_auth_token {
    uint8_t  version;         /* 0 */
    uint64_t challenge;
    uint64_t user_id;         /* secure UID */
    uint64_t authenticator_id;
    uint32_t authenticator_type; /* 1=PIN, 2=FACE, 4=FINGERPRINT (network byte order or host) */
    uint64_t timestamp_ms;
    uint8_t  hmac[32];        /* HMAC-SHA256 under HardwareAuthToken key */
} __attribute__((packed));

DIJUN_STATIC_ASSERT(sizeof(struct dijun_hw_auth_token) == 69, "hw_auth_token must be 69 bytes");

struct dijun_gk_enroll_req {
    uint64_t schedule_id;
    uint64_t auth_sub_type; /* e.g., 10000 = 6-digit PIN */
    uint32_t user_id;
    uint32_t pin_len;
    uint32_t pin_digits;    /* Raw PIN character count (e.g., 6 for PIN_SIX) */
    uint8_t  pin_data[128];
    uint8_t  challenge[32];
} __attribute__((packed));

struct dijun_gk_enroll_resp {
    uint64_t template_id;
    uint64_t sec_user_id;
    uint64_t auth_sub_type;
    struct dijun_hw_auth_token auth_token;
    uint8_t  ed25519_pub[32];
} __attribute__((packed));

struct dijun_gk_verify_req {
    uint64_t schedule_id;
    uint64_t template_id;
    uint32_t pin_len;
    uint8_t  pin_data[128];
    uint64_t challenge;
} __attribute__((packed));

struct dijun_gk_verify_resp {
    int32_t  verify_result;    /* 0 = SUCCESS, non-zero = FAIL / LOCKED */
    int32_t  remain_attempts;  /* default 5 */
    int32_t  lockout_duration_ms;
    uint32_t pad;
    uint64_t next_fail_lockout_ms;
    uint64_t template_id;
    struct dijun_hw_auth_token auth_token;
} __attribute__((packed));

struct dijun_gk_prop_req {
    uint64_t template_id;
} __attribute__((packed));

struct dijun_gk_prop_resp {
    uint64_t auth_sub_type;
    int32_t  lockout_duration_ms;
    int32_t  remain_attempts;
    uint64_t next_fail_lockout_ms;
    uint8_t  executor_pub_key[32];
    uint32_t esl;
    uint32_t max_template_acl;
    uint32_t credential_length;
} __attribute__((packed));

/* ============================================================================
 * 5. Goodix Ultrasonic Fingerprint Wire Contract (fp.v1, subsys == 3)
 *    Hardware: mi_fp.ko + mfp-daemon + fingerprint.goodix_us.so + libgf_hal.so
 *    Ultrasonic acoustic sensor -> ZERO OLED high-brightness spot -> burn-in immune!
 * ============================================================================ */
#ifndef DIJUN_FP_SENSOR_INFO_JSON
#define DIJUN_FP_SENSOR_INFO_JSON \
    "{\"sensorType\":\"UNDER_SCREEN_SENSOR\",\"udSensorCenterXInThousandth\":500," \
    "\"udSensorCenterYInThousandth\":782,\"udSensorRadiusInPx\":92," \
    "\"udSensorInTouchLocation\":\"underScreenSensorHigh\"}"
#endif

#ifndef DIJUN_FP_ENROLL_PROGRESS_IDLE_JSON
#define DIJUN_FP_ENROLL_PROGRESS_IDLE_JSON \
    "{\"enrollPercentage\":0,\"remainingSamples\":0}"
#endif

enum dijun_fp_opcode {
    DIJUN_FP_OP_GET_EXECUTOR_INFO = 0x0301,
    DIJUN_FP_OP_ENROLL_START      = 0x0302, /* triggers async progress tips + final result */
    DIJUN_FP_OP_AUTHENTICATE      = 0x0303,
    DIJUN_FP_OP_IDENTIFY          = 0x0304,
    DIJUN_FP_OP_CANCEL            = 0x0305,
    DIJUN_FP_OP_DELETE            = 0x0306,
    DIJUN_FP_OP_GET_PROPERTY      = 0x0307,
    DIJUN_FP_OP_SCREEN_COMMAND    = 0x0308, /* SCREEN_ON / SCREEN_OFF / LOCK / UNLOCK / SIM_TOUCH */
    DIJUN_FP_OP_SET_CACHED_TMPLS  = 0x0309,
    DIJUN_FP_OP_TOUCH_EVENT       = 0x030A,
    DIJUN_FP_OP_GET_HW_STATUS     = 0x030B,
};

enum dijun_fp_async_evt_kind {
    DIJUN_FP_EVT_TIP        = 1, /* OnTip: step progress (remaining 75% -> 50% -> 25% -> 0%) */
    DIJUN_FP_EVT_RESULT     = 2, /* OnResult: final completion / match / mismatch / canceled */
    DIJUN_FP_EVT_LONG_PRESS = 3, /* Long-press >= 400ms shortcut wheel event */
};

enum dijun_fp_screen_cmd_id {
    DIJUN_FP_CMD_LOCK_TEMPLATE   = 1,
    DIJUN_FP_CMD_UNLOCK_TEMPLATE = 2,
    DIJUN_FP_CMD_INIT_ALGORITHM  = 3,
    DIJUN_FP_CMD_SCREEN_ON       = 100,
    DIJUN_FP_CMD_SCREEN_OFF      = 101,
    /* Host simulation acoustic sample injection for deterministic ASan testing */
    DIJUN_FP_CMD_SIM_FINGER_SAMPLE = 200,
    DIJUN_FP_CMD_TOUCH_DOWN        = 201,
    DIJUN_FP_CMD_TOUCH_UP          = 202,
};

struct dijun_fp_info_resp {
    uint16_t sensor_id;         /* 1 */
    uint16_t ultrasonic_flag;   /* 1 = Goodix Ultrasonic, 0 OLED illumination spot */
    uint32_t executor_matcher;  /* 0x0101 (Goodix US) */
    uint32_t max_template_acl;  /* 5 */
    int32_t  executor_role;     /* 3 = ALL_IN_ONE */
    int32_t  auth_type;         /* 4 = FINGERPRINT */
    int32_t  esl;               /* 3 = ESL3 (TEE hardware backed, unlocks ATL4) */
    uint8_t  public_key[32];
    char     sensor_info[256];  /* DIJUN_FP_SENSOR_INFO_JSON */
} __attribute__((packed));

DIJUN_STATIC_ASSERT(sizeof(struct dijun_fp_info_resp) == 312, "dijun_fp_info_resp must be 312 bytes");

struct dijun_fp_enroll_req {
    uint64_t schedule_id;
    uint32_t user_id;
    uint32_t total_steps;       /* default 4 acoustic touches */
    uint64_t challenge;
    uint64_t finger_sample_id;  /* simulated acoustic ridge pattern id (or 0 for HW live) */
} __attribute__((packed));

struct dijun_fp_auth_req {
    uint64_t schedule_id;
    uint32_t template_count;
    uint32_t end_after_first_fail;
    uint64_t template_ids[8];
    uint64_t challenge;
    uint64_t finger_sample_id;  /* simulated acoustic ridge pattern id presented */
} __attribute__((packed));

struct dijun_fp_cancel_req {
    uint64_t schedule_id;
} __attribute__((packed));

struct dijun_fp_delete_req {
    uint32_t template_count;
    uint32_t pad;
    uint64_t template_ids[8];
} __attribute__((packed));

struct dijun_fp_screen_cmd_req {
    int32_t  command_id;
    uint32_t flags;
    uint64_t finger_sample_id;
} __attribute__((packed));

struct dijun_fp_screen_cmd_resp {
    int32_t  screen_state;            /* 1 = ON, 0 = OFF */
    uint32_t oled_hbm_spot_requested; /* ALWAYS 0 on ultrasonic sensor! */
    uint32_t templates_locked;
    uint32_t netlink_forwarded;
} __attribute__((packed));

struct dijun_fp_prop_req {
    uint32_t template_count;
    uint32_t pad;
    uint64_t template_ids[8];
} __attribute__((packed));

struct dijun_fp_prop_resp {
    uint64_t auth_sub_type;
    int32_t  lockout_duration_ms;
    int32_t  remain_attempts;
    char     enrollment_progress[96];
    char     sensor_info[256];
} __attribute__((packed));

DIJUN_STATIC_ASSERT(sizeof(struct dijun_fp_prop_resp) == 368, "dijun_fp_prop_resp must be 368 bytes");

struct dijun_fp_async_evt {
    uint32_t evt_kind;           /* enum dijun_fp_async_evt_kind */
    int32_t  result_or_tip_code; /* 0=SUCCESS/TIP_GOOD, 1=FAIL, 2=CANCELED, 3=LOCKED */
    uint64_t schedule_id;
    uint64_t template_id;
    uint32_t remaining_pct;      /* 75 -> 50 -> 25 -> 0 (or press_duration_ms on LONG_PRESS) */
    uint32_t remaining_samples;  /* steps - s (e.g., 3 -> 2 -> 1 -> 0) */
    int32_t  remain_attempts;
    int32_t  lockout_duration_ms;
    uint32_t oled_hbm_spot;      /* ALWAYS 0 */
    struct dijun_hw_auth_token auth_token;
} __attribute__((packed));

DIJUN_STATIC_ASSERT(sizeof(struct dijun_fp_async_evt) == 113, "dijun_fp_async_evt must be 113 bytes");

#ifdef __cplusplus
}
#endif

#endif /* DIJUN_SEC_FP_PROTO_H */
