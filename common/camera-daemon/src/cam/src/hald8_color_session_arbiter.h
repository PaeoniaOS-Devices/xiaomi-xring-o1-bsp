/* SPDX-License-Identifier: Apache-2.0 */
#ifndef DIJUN_HALD8_COLOR_SESSION_ARBITER_H
#define DIJUN_HALD8_COLOR_SESSION_ARBITER_H

/* ============================================================================
 * dijun Dual-Stack Hald8Color Camera Session Arbiter & Zero-Copy
 * Shared DCIM Gallery Indexer (`DijunHald8ColorSessionArbiter`)
 *
 * Pure C/C++ (-nostdlib++ safe, zero STL, zero fchmod/abort/exit):
 *   1. Package-level camera routing for Android 17 container (`anco_hmos`):
 *      - `com.android.camera` (Xiaomi Hald8Color Camera v6.7) -> `DIJUN_CAM_ROUTE_ANCO_B`
 *        (priority=100, <120ms exclusive `/dev/xrisp-manager` handover, 0 EBUSY).
 *      - Ordinary container apps (WeChat/Douyin/scanners) -> `DIJUN_CAM_ROUTE_A_SHARE`
 *        (non-preempting `BorrowSharedFrame` over `camera_borrow.sock`, 0 ISP touch).
 *   2. Automatic ISP reclaim (<120ms, emits 0x8401 DEVICE_AVAILABLE, 0 x 7400201):
 *      - `com.android.camera` exits foreground / process dies;
 *      - Screen-off / lock duration exceeds `lock_yield_ms` (default 3000 ms);
 *      - Native cellular / VoLTE video call preempts (`priority = 200 > 100`).
 *   3. Zero-copy (<300ms) `inotify` + `link()` hardlink sync from container
 *      `/data/dijun-shared/DCIM/Camera/` into HarmonyOS MediaLibrary intake dir.
 * ============================================================================ */

#include "cam_client_session.h"

#include <pthread.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

enum dijun_hald8_color_arb_state {
    DIJUN_HALD8_COLOR_ARB_IDLE_HMOS_A   = 0u, /* Default: ISP owned by/available to HMOS Route A */
    DIJUN_HALD8_COLOR_ARB_ACTIVE_HALD8_COLOR  = 1u, /* Exclusive Route B ISP owned by com.android.camera */
    DIJUN_HALD8_COLOR_ARB_BORROW_SHARE  = 2u, /* Non-preempting Route A-Share active */
};

struct dijun_hald8_color_arb_cfg {
    const char *cam_sock_path;        /* Default: /dev/unix/socket/dijun/cam.v1 */
    const char *shared_dcim_dir;      /* Default: /data/dijun-shared/DCIM/Camera */
    const char *hmos_gallery_dir;     /* Default: /data/hmos_cam/hald8_color_dcim */
    const char *gallery_index_path;   /* Default: /data/vendor/dijun/hald8_color_gallery_index.tsv */
    const char *scanner_notify_path;  /* Default: /data/vendor/dijun/medialib_scan.trigger */
    const char *provider_ctl_path;    /* Optional container camera provider state file */
    uint32_t    screen_lock_yield_ms; /* Default: 3000 ms */
};

struct dijun_hald8_color_arb_stats {
    uint32_t state;                   /* enum dijun_hald8_color_arb_state */
    uint64_t active_route_b_sid;
    uint32_t route_b_acquires;
    uint32_t route_b_releases;
    uint32_t route_a_share_borrows;
    uint32_t screen_lock_yields;
    uint32_t cellular_call_yields;
    uint32_t gallery_files_synced;
    uint32_t gallery_hardlinks;
    uint32_t gallery_copy_fallbacks;
    uint64_t last_handover_us;
    uint64_t max_handover_us;
    uint64_t last_yield_handover_us;
    uint64_t max_yield_handover_us;
    uint32_t handover_budget_ms;
    uint32_t handover_budget_exceeded_count;
    uint64_t last_gallery_sync_us;
    uint64_t max_gallery_sync_us;
    char     active_package[64];
    char     last_synced_file[128];
};

#ifdef __cplusplus
} /* extern "C" */

class DijunHald8ColorSessionArbiter {
public:
    DijunHald8ColorSessionArbiter();
    ~DijunHald8ColorSessionArbiter();

    DijunHald8ColorSessionArbiter(const DijunHald8ColorSessionArbiter &) = delete;
    DijunHald8ColorSessionArbiter &operator=(const DijunHald8ColorSessionArbiter &) = delete;

    int Init(const struct dijun_hald8_color_arb_cfg *cfg);
    void Shutdown();

    /* Classify package: returns DIJUN_CAM_ROUTE_ANCO_B for `com.android.camera`,
     * DIJUN_CAM_ROUTE_A_SHARE for all other container apps. */
    static uint32_t ClassifyContainerPackage(const char *package_name);

    /* Notify container app foreground transition:
     *   - `com.android.camera` + foreground=true  -> Acquire Route B (<120ms)
     *   - `com.android.camera` + foreground=false -> Yield Route B & wake HMOS Route A
     *   - other package + foreground=true         -> Route A-Share non-preempting mode */
    int NotifyContainerAppState(const char *package_name, bool is_foreground, uint32_t sensor_id = 0u);

    /* Borrow a single 256B-aligned NV12 frame for non-Hald8Color container apps (0 ISP touch) */
    int BorrowFrameForContainerApp(
        const char *package_name,
        uint32_t sensor_id,
        uint32_t width,
        uint32_t height,
        int *out_dmabuf_fd,
        struct dijun_cam_borrow_resp *resp_out);

    /* Screen state & periodic watchdog tick: yields Route B if screen off > screen_lock_yield_ms
     * or if preempted by native cellular video call (0x8400). */
    void NotifyScreenState(bool screen_on, uint64_t now_mono_ms = 0ULL);
    int Tick(uint64_t now_mono_ms = 0ULL);
    void SetHandoverBudgetMs(uint32_t budget_ms);

    /* Drain pending inotify events + scan `shared_dcim_dir` once for zero-copy hardlink sync */
    int SyncGalleryOnce();

    struct dijun_hald8_color_arb_stats stats() const;

private:
    static void OnPreemptedStatic(uint64_t victim_sid, uint32_t new_route, void *ctx);
    int YieldRouteBLocked(const char *reason, bool is_screen_lock, bool is_call_preempt);
    void WriteProviderStateLocked(const char *state_str);
    bool IsAlreadySyncedLocked(const char *filename, uint64_t ino, uint64_t size_b) const;
    void RecordSyncedFileLocked(const char *filename, uint64_t ino, uint64_t size_b);
    int SyncSingleMediaFileLocked(const char *filename);

    struct SyncedEntry {
        char     name[96];
        uint64_t ino;
        uint64_t size_b;
    };

    mutable pthread_mutex_t mu_;
    DijunCamClientSession cam_cli_;
    bool initialized_;
    int inotify_fd_;
    int inotify_wd_;
    bool screen_on_;
    uint64_t screen_off_since_ms_;
    uint32_t screen_lock_yield_ms_;
    volatile int async_preempted_;

    char cam_sock_path_[108];
    char shared_dcim_dir_[192];
    char hmos_gallery_dir_[192];
    char gallery_index_path_[192];
    char scanner_notify_path_[192];
    char provider_ctl_path_[192];

    struct dijun_hald8_color_arb_stats stats_;
    SyncedEntry synced_ring_[64];
    size_t synced_pos_;
};

#endif /* __cplusplus */

#endif /* DIJUN_HALD8_COLOR_SESSION_ARBITER_H */
