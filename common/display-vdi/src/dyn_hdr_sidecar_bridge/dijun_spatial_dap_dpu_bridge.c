/* SPDX-License-Identifier: Apache-2.0
 * dijun_spatial_dap_dpu_bridge.c - Bionic Sidecar helper bridging Xiaomi OS4.0.5.0
 * /vendor/lib64/libspatial_dapdpu.so (IDK SW_4.5.2 / DM 4.0) + /odm/etc/spatial_dap_vision.cfg (Tmax=1700,
 * zero Keybox / zero MiTEE) onto xring-drm.ko blk_pre_3dlut 31,216 B format.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "dijun_dyn_hdr_3dlut.h"
#include "dijun_cb1_bridge.h"

#include <dirent.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

typedef size_t (*fn_dyn_hdr_get_size_ctrl_cfg_t)(void);
typedef int (*fn_dyn_hdr_init_cfg_from_buf_t)(void *ctrl_cfg, char *cfg_buf,
	char *aux_buf, int pic_mode);
typedef void *(*fn_get_spatial_dap_dpu_intf_t)(void);

static int count_open_fds(void)
{
	DIR *d = opendir("/proc/self/fd");
	int n = 0;
	struct dirent *e;

	if (!d)
		return -1;
	while ((e = readdir(d)) != NULL) {
		if (e->d_name[0] != '.')
			n++;
	}
	closedir(d);
	return n;
}

static char *read_text_bounded(const char *path, size_t *out_len)
{
	int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
	struct stat st;
	char *buf;
	ssize_t n;

	if (fd < 0)
		return NULL;
	if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size <= 0 || st.st_size > 65536) {
		close(fd);
		return NULL;
	}
	buf = (char *)calloc(1u, (size_t)st.st_size + 1u);
	if (!buf) {
		close(fd);
		return NULL;
	}
	n = read(fd, buf, (size_t)st.st_size);
	close(fd);
	if (n <= 0) {
		free(buf);
		return NULL;
	}
	buf[(size_t)n] = '\0';
	if (out_len)
		*out_len = (size_t)n;
	return buf;
}

static void *dlopen_dpu_lib(const char *path)
{
#ifdef __ANDROID__
	return dlopen(path, RTLD_NOW | RTLD_LOCAL | RTLD_NODELETE);
#else
	return dlopen(path, RTLD_NOW | RTLD_LOCAL);
#endif
}

static int run_probe(const char *lib_path, const char *cfg_path)
{
	size_t cfg_len = 0u;
	char *cfg_buf = read_text_bounded(cfg_path, &cfg_len);
	struct dijun_dyn_hdr_display_cfg disp_cfg;
	void *dl;
	fn_dyn_hdr_get_size_ctrl_cfg_t fn_sz;
	fn_dyn_hdr_init_cfg_from_buf_t fn_init_cfg;
	void *sym_intf;
	void *sym_gen;
	size_t ctrl_sz;
	void *ctrl_cfg;
	int rc_m0, rc_m1, rc_m2;
	struct dijun_dyn_hdr_rpu_meta rpu;
	struct dijun_dpu_lut_3d_cfg *hw_lut = NULL;
	uint64_t lut_hash = 0ULL;
	enum dijun_dyn_hdr_route route = DIJUN_DYN_HDR_ROUTE_NONE;
	enum dijun_dyn_hdr_lut_source src = DIJUN_DYN_HDR_LUT_SRC_NONE;

	if (!cfg_buf) {
		fprintf(stderr, "ERR: failed to read spatial_dap_vision.cfg: %s\n", cfg_path);
		return 1;
	}
	if (dijun_dyn_hdr_parse_cfg_text(cfg_buf, cfg_len, &disp_cfg) != 0) {
		fprintf(stderr, "ERR: failed to parse spatial_dap_vision.cfg\n");
		free(cfg_buf);
		return 2;
	}

	dl = dlopen_dpu_lib(lib_path);
	if (!dl) {
		fprintf(stderr, "ERR: dlopen(%s) failed: %s\n", lib_path, dlerror());
		free(cfg_buf);
		return 3;
	}

	fn_sz = (fn_dyn_hdr_get_size_ctrl_cfg_t)dlsym(dl, "dyn_hdr_get_size_control_config");
	fn_init_cfg = (fn_dyn_hdr_init_cfg_from_buf_t)dlsym(dl, "dyn_hdr_init_config_from_buffer");
	sym_intf = dlsym(dl, "GetSpatialDapDpuInterface");
	sym_gen = dlsym(dl, "dyn_hdr_util_generate_dm_comp_luts");
	if (!fn_sz || !fn_init_cfg || !sym_intf || !sym_gen) {
		fprintf(stderr, "ERR: missing libspatial_dapdpu symbols sz=%p init=%p intf=%p gen=%p\n",
			(void *)fn_sz, (void *)fn_init_cfg, sym_intf, sym_gen);
		dlclose(dl);
		free(cfg_buf);
		return 4;
	}

	ctrl_sz = fn_sz();
	if (ctrl_sz != 5600u) {
		fprintf(stderr, "ERR: unexpected dyn_hdr_get_size_control_config=%zu (expected 5600)\n", ctrl_sz);
		dlclose(dl);
		free(cfg_buf);
		return 5;
	}

	ctrl_cfg = calloc(1u, ctrl_sz);
	if (!ctrl_cfg) {
		dlclose(dl);
		free(cfg_buf);
		return 6;
	}

	/* Invoke REAL libspatial_dapdpu.so dyn_hdr_init_config_from_buffer across Bright(0)/Vivid(1)/Dark(2) */
	rc_m0 = fn_init_cfg(ctrl_cfg, cfg_buf, NULL, 0);
	rc_m1 = fn_init_cfg(ctrl_cfg, cfg_buf, NULL, 1);
	rc_m2 = fn_init_cfg(ctrl_cfg, cfg_buf, NULL, 2);

	/* Build & pack a cleartext Profile 8.1 17x17x17 -> 31,216 B hardware 3DLUT on heap (R4P10 P2-02) */
	hw_lut = (struct dijun_dpu_lut_3d_cfg *)calloc(1u, sizeof(*hw_lut));
	if (!hw_lut) {
		free(ctrl_cfg);
		dlclose(dl);
		free(cfg_buf);
		return 6;
	}
	memset(&rpu, 0, sizeof(rpu));
	rpu.profile = DIJUN_DYN_HDR_PROFILE_8_1;
	rpu.pic_mode = 0u;
	rpu.l1_min_pq = 12u;
	rpu.l1_max_pq = 3400u; /* ~2000 nit content tone-mapped to Tmax=1700 */
	rpu.l1_avg_pq = 1500u;

	if (dijun_dyn_hdr_build_hw_lut3d(&rpu, &disp_cfg, NULL, NULL,
			hw_lut, &lut_hash, &route, &src) != 0) {
		fprintf(stderr, "ERR: dijun_dyn_hdr_build_hw_lut3d failed\n");
		free(hw_lut);
		free(ctrl_cfg);
		dlclose(dl);
		free(cfg_buf);
		return 7;
	}

	printf("DIJUN_SPATIAL_DAP_DPU_PROBE idk=%s dm=%s tmax=%.1f ctrl_sz=%zu "
	       "init_cfg_rc=(%d,%d,%d) sym_intf=1 sym_gen=1 "
	       "hw_lut_bytes=%zu route=%d lut_hash=0x%016llx\n",
	       disp_cfg.idk_version, disp_cfg.dm_sw_version, disp_cfg.tmax_nits, ctrl_sz,
	       rc_m0, rc_m1, rc_m2, sizeof(*hw_lut), (int)route, (unsigned long long)lut_hash);

	free(hw_lut);
	free(ctrl_cfg);
	dlclose(dl);
	free(cfg_buf);
	return (rc_m0 == 0 && rc_m1 == 0 && rc_m2 == 0 &&
	        route == DIJUN_DYN_HDR_ROUTE_HW_3DLUT && sizeof(*hw_lut) == 31216u) ? 0 : 8;
}

static int run_cb1_probe(const char *cb1_lib_path, const char *cfg_path)
{
	struct dijun_cb1_bridge_ctx cb1;
	struct dijun_dyn_hdr_display_cfg disp_cfg;
	struct dijun_dyn_hdr_rpu_meta rpu;
	struct dijun_cb1_cmv4_ext_meta cmv4;
	struct dijun_cb1_bridge_report rep;
	struct dijun_dpu_lut_3d_cfg *hw_lut;
	uint32_t hist_bins[DIJUN_HIST_BIN_COUNT];
	struct dijun_hist_metrics hm;
	char *cfg_buf = NULL;
	size_t cfg_len = 0u;
	uint32_t i;
	int rc;

	dijun_dyn_hdr_cfg_seed_defaults(&disp_cfg);
	if (cfg_path != NULL && cfg_path[0] != '\0') {
		cfg_buf = read_text_bounded(cfg_path, &cfg_len);
		if (cfg_buf != NULL) {
			(void)dijun_dyn_hdr_parse_cfg_text(cfg_buf, cfg_len, &disp_cfg);
			free(cfg_buf);
		}
	}

	if (dijun_cb1_bridge_init(&cb1) != 0)
		return 10;
	dijun_cb1_bridge_set_enabled(&cb1, 1);
	if (cb1_lib_path != NULL && cb1_lib_path[0] != '\0') {
		dijun_cb1_bridge_set_lib_path(&cb1, cb1_lib_path);
		rc = dijun_cb1_bridge_probe_runtime(&cb1);
		if (rc != 0) {
			fprintf(stderr, "ERR: CB1 2.4 dlopen(%s) failed rc=%d\n", cb1_lib_path, rc);
			dijun_cb1_bridge_fini(&cb1);
			return 10;
		}
	}

	memset(hist_bins, 0, sizeof(hist_bins));
	for (i = 16u; i < 240u; i++)
		hist_bins[i] = 1024u + (i * 8u);
	memset(&hm, 0, sizeof(hm));
	(void)dijun_hist_analyze_256(hist_bins, 0u, &hm);
	(void)dijun_cb1_bridge_push_hist_stats(&cb1, &hm, 1ull, 100000ll, 2000.0f);
	(void)dijun_cb1_bridge_push_hist_stats(&cb1, &hm, 2ull, 200000ll, 2000.0f);

	memset(&rpu, 0, sizeof(rpu));
	rpu.profile = DIJUN_DYN_HDR_PROFILE_8_1;
	rpu.pic_mode = 0u;
	rpu.l1_min_pq = 12u;
	rpu.l1_max_pq = 3400u;
	rpu.l1_avg_pq = 1500u;

	memset(&cmv4, 0, sizeof(cmv4));
	cmv4.has_l8 = 1u;
	cmv4.l8_trim_slope = 64;
	cmv4.l8_trim_offset = 0;
	cmv4.l8_trim_power = 32;
	cmv4.enable_l8_mid_clip = 1u;
	cmv4.has_l9 = 1u;
	cmv4.l9_primary_index = 1u;
	cmv4.has_l10 = 1u;
	cmv4.l10_min_pq = 12u;
	cmv4.l10_max_pq = 3260u;

	hw_lut = (struct dijun_dpu_lut_3d_cfg *)calloc(1u, sizeof(*hw_lut));
	if (hw_lut == NULL) {
		dijun_cb1_bridge_fini(&cb1);
		return 11;
	}
	memset(&rep, 0, sizeof(rep));
	rc = dijun_cb1_bridge_build_hw_lut3d(&cb1, &rpu, &cmv4, &disp_cfg,
		2ull, 200000ll, hw_lut, &rep);
	printf("DIJUN_CB1_24_PROBE version=%s lib_loaded=%u l8=%u l9=%u l10=%u lookahead=%u "
	       "hw_lut_bytes=%zu lut_hash=0x%016llx rc=%d\n",
	       cb1.engine_tag[0] != '\0' ? cb1.engine_tag : "builtin-cmv4",
	       (unsigned)rep.used_dlopen_lib,
	       (unsigned)rep.l8_applied,
	       (unsigned)rep.l9_applied,
	       (unsigned)rep.l10_applied,
	       (unsigned)rep.lookahead_dtm_used,
	       sizeof(*hw_lut), (unsigned long long)rep.lut_hash, rc);
	free(hw_lut);
	dijun_cb1_bridge_fini(&cb1);
	return rc == 0 ? 0 : 12;
}

int main(int argc, char **argv)
{
	const char *lib_path = DIJUN_DYN_HDR_LIB_PRIMARY_PATH;
	const char *cfg_path = DIJUN_DYN_HDR_CFG_PRIMARY_PATH;
	const char *cb1_lib_path = NULL;
	int cb1_enable = 0;
	int fd0, fd1, fd2, rc1, rc2;

	for (int i = 1; i < argc; i++) {
		if (strcmp(argv[i], "--lib") == 0 && i + 1 < argc) {
			lib_path = argv[++i];
		} else if (strcmp(argv[i], "--cfg") == 0 && i + 1 < argc) {
			cfg_path = argv[++i];
		} else if (strcmp(argv[i], "--cb1-enable") == 0) {
			cb1_enable = 1;
		} else if (strcmp(argv[i], "--cb1-lib") == 0 && i + 1 < argc) {
			cb1_lib_path = argv[++i];
			cb1_enable = 1;
		}
	}

	fd0 = count_open_fds();
	if (cb1_enable) {
		rc1 = run_cb1_probe(cb1_lib_path, cfg_path);
		fd1 = count_open_fds();
		rc2 = run_cb1_probe(cb1_lib_path, cfg_path);
		fd2 = count_open_fds();
		printf("SUMMARY_SPATIAL_DAP_DPU_BRIDGE mode=cb1_24 rc1=%d rc2=%d fd0=%d fd1=%d fd2=%d steady_fd_delta=%d\n",
		       rc1, rc2, fd0, fd1, fd2, fd2 - fd1);
		return (rc1 == 0 && rc2 == 0 && fd2 == fd1) ? 0 : 1;
	}
	rc1 = run_probe(lib_path, cfg_path);
	fd1 = count_open_fds();
	rc2 = run_probe(lib_path, cfg_path);
	fd2 = count_open_fds();

	printf("SUMMARY_SPATIAL_DAP_DPU_BRIDGE rc1=%d rc2=%d fd0=%d fd1=%d fd2=%d steady_fd_delta=%d\n",
	       rc1, rc2, fd0, fd1, fd2, fd2 - fd1);
	return (rc1 == 0 && rc2 == 0 && fd2 == fd1) ? 0 : 1;
}
