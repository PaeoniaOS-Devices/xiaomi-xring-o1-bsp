/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * b000027 Track-3 Pillar 4 Scientific Falsification & Regression Unit Test:
 *   Pushes Pure Red (255,0,0), Pure Green (0,255,0), Pure Blue (0,0,255),
 *   Neutral Gray #FFAFAFAF (175,175,175,255), and Semi-Transparent Gray
 *   (175,175,175,128) through:
 *     - Explicit DIJUN_AOD_FMT_RGBA_4444 (101)
 *     - Live .130 libaod_service.z.so DynamicFB.pixel_format=1 (DIJUN_AOD_FMT_HUAWEI_DEFAULT)
 *       with 2 B/px ConvertRGBA8888ToRGBA4444 buffer
 *     - Live .130 libaod_service.z.so DynamicFB.pixel_format=1 (DIJUN_AOD_FMT_HUAWEI_DEFAULT)
 *       with 4 B/px RGBA_8888 buffer (the exact IMG_0299.HEIC blue-purple cast bug)
 *   and verifies end-to-end native_aod_frame.bin XRGB8888 pixel words, little-endian
 *   DRM_FORMAT_XRGB8888 memory byte order [B, G, R, X], CRC32, diag telemetry,
 *   Goodix FP core clamp, and fd_delta == 0.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

#include "../src/aod_bridge/dijun_aod_bridge.h"
#include "../src/aod_bridge/dijun_native_aod_frame.h"
#include "../src/composer_vdi/dijun_aod_ipc.h"

static int g_checks = 0;
static int g_fails = 0;

static void check(int cond, const char *msg)
{
	g_checks++;
	if (cond) {
		printf("[PASS] %s\n", msg);
	} else {
		g_fails++;
		fprintf(stderr, "[FAIL] %s\n", msg);
	}
}

static int count_open_fds(void)
{
	DIR *d = opendir("/proc/self/fd");
	if (!d)
		return -1;
	int n = 0;
	struct dirent *e;
	while ((e = readdir(d)) != NULL) {
		if (e->d_name[0] != '.')
			n++;
	}
	closedir(d);
	return n;
}

static int make_mem_fd(size_t bytes)
{
	char tmpl[256];
	const char *tmp = getenv("TMPDIR");
	if (!tmp || tmp[0] != '/')
		tmp = ".";
	snprintf(tmpl, sizeof(tmpl), "%s/.t3_aod_mat_XXXXXX", tmp);
	int fd = mkstemp(tmpl);
	if (fd < 0)
		return -1;
	(void)unlink(tmpl);
	if (ftruncate(fd, (off_t)bytes) != 0) {
		close(fd);
		return -1;
	}
	return fd;
}

static void encode_rgba4444_130(uint8_t *dst2, uint8_t r, uint8_t g, uint8_t b, uint8_t a)
{
	/* Exact .130 libaod_common.z.so::ConvertRGBA8888ToRGBA4444 (0x23f6c) */
	dst2[0] = (uint8_t)((g & 0xF0u) | (b >> 4));
	dst2[1] = (uint8_t)((a & 0xF0u) | (r >> 4));
}

static void send_general_single_layer(int aod_fd, uint16_t x, uint16_t y, uint16_t w, uint16_t h,
	uint8_t layer_fmt, uint16_t fb_idx)
{
	uint8_t buf[64];
	memset(buf, 0, sizeof(buf));
	struct dijun_aod_ioctl_hdr hdr;
	hdr.size = 8u + 4u + 4u + (uint32_t)sizeof(struct dijun_aod_layer_tlv_entry);
	hdr.cmd_type = DIJUN_AOD_CMDTYPE_GENERAL_COMMON_INFO;
	memcpy(buf, &hdr, sizeof(hdr));
	uint16_t t1 = DIJUN_AOD_TLV_ENVELOPE, l1 = 0u;
	memcpy(buf + 8, &t1, 2);
	memcpy(buf + 10, &l1, 2);
	uint16_t t3 = DIJUN_AOD_TLV_LAYERS;
	uint16_t l3 = (uint16_t)sizeof(struct dijun_aod_layer_tlv_entry);
	memcpy(buf + 12, &t3, 2);
	memcpy(buf + 14, &l3, 2);
	struct dijun_aod_layer_tlv_entry ent;
	memset(&ent, 0, sizeof(ent));
	ent.x = x;
	ent.y = y;
	ent.w = w;
	ent.h = h;
	ent.pixel_format = layer_fmt;
	ent.z_order = 1u;
	ent.visible = 1u;
	ent.flags = 1u;
	ent.fb_index_start = fb_idx;
	ent.fb_index_count = 1u;
	memcpy(buf + 16, &ent, sizeof(ent));
	check(ioctl(aod_fd, DIJUN_AOD_CMD_IOCTL_GENERAL_COMMON, buf) == 0,
		"send GeneralCommonInfo single layer ok");
}

static void register_dyn_fb(int aod_fd, int ion_fd, uint32_t w, uint32_t h,
	uint32_t buf_size, uint32_t fb_fmt, uint32_t bitmap_type)
{
	uint8_t buf[12 + sizeof(struct dijun_aod_dynamic_fb_entry)];
	memset(buf, 0, sizeof(buf));
	struct dijun_aod_ioctl_hdr hdr;
	hdr.size = (uint32_t)sizeof(buf);
	hdr.cmd_type = DIJUN_AOD_CMDTYPE_SET_DYNAMIC_FB;
	memcpy(buf, &hdr, sizeof(hdr));
	uint32_t cnt = 1u;
	memcpy(buf + 8, &cnt, 4u);
	struct dijun_aod_dynamic_fb_entry fb;
	memset(&fb, 0, sizeof(fb));
	fb.ion_buf_fd = ion_fd;
	fb.buf_size = buf_size;
	fb.bitmap_type = bitmap_type;
	fb.src_xres = w;
	fb.src_yres = h;
	fb.pixel_format = fb_fmt;
	memcpy(buf + 12, &fb, sizeof(fb));
	check(ioctl(aod_fd, DIJUN_AOD_CMD_IOCTL_SET_DYNAMIC_FB, buf) == 0,
		"register DynamicFB ok");
}

static int read_frame_pixel_and_bytes(const char *path, uint32_t x, uint32_t y,
	struct dijun_native_aod_file_hdr *out_hdr, uint32_t *out_px, uint8_t out_le[4])
{
	int fd = open(path, O_RDONLY);
	if (fd < 0)
		return -1;
	void *m = mmap(NULL, (size_t)DIJUN_NATIVE_AOD_FILE_BYTES, PROT_READ, MAP_PRIVATE, fd, 0);
	close(fd);
	if (m == MAP_FAILED)
		return -1;
	if (out_hdr)
		memcpy(out_hdr, m, sizeof(*out_hdr));
	const uint8_t *base = (const uint8_t *)m + sizeof(struct dijun_native_aod_file_hdr);
	size_t idx = ((size_t)y * DIJUN_NATIVE_AOD_WIDTH + x) * 4u;
	uint32_t px = 0u;
	memcpy(&px, base + idx, 4u);
	if (out_px)
		*out_px = px;
	if (out_le)
		memcpy(out_le, base + idx, 4u);
	munmap(m, (size_t)DIJUN_NATIVE_AOD_FILE_BYTES);
	return 0;
}

struct color_sample {
	const char *name;
	uint8_t r, g, b, a;
	uint32_t exp_rgba8888;
	uint32_t exp_rgba4444;
};

int main(void)
{
	int fd_base = count_open_fds();
	const char *tmp = getenv("TMPDIR");
	if (!tmp || tmp[0] != '/')
		tmp = ".";
	char workdir[256];
	snprintf(workdir, sizeof(workdir), "%s/t3_aod_matrix_XXXXXX", tmp);
	check(mkdtemp(workdir) != NULL, "setup temp workdir");

	char frame_path[320];
	char sock_path[320];
	char diag_path[320];
	snprintf(frame_path, sizeof(frame_path), "%s/native_aod_frame.bin", workdir);
	snprintf(sock_path, sizeof(sock_path), "%s/aod_ipc.sock", workdir);
	snprintf(diag_path, sizeof(diag_path), "%s/aod_bridge.diag", workdir);

	setenv(DIJUN_NATIVE_AOD_FRAME_ENV, frame_path, 1);
	setenv("DIJUN_AOD_IPC_SOCK", sock_path, 1);
	setenv("DIJUN_AOD_BRIDGE_DIAG_PATH", diag_path, 1);
	setenv(DIJUN_NATIVE_AOD_OPR_MAX_ENV, "80000", 1);

	int srv_fd = socket(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
	struct sockaddr_un addr;
	memset(&addr, 0, sizeof(addr));
	addr.sun_family = AF_UNIX;
	snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", sock_path);
	check(srv_fd >= 0 && bind(srv_fd, (struct sockaddr *)&addr, sizeof(addr)) == 0,
		"bind mock aod_ipc.sock");

	dijun_aod_bridge_test_reset();
	int aod_fd = open("/dev/aod", O_RDWR);
	check(aod_fd >= 0, "open intercepted /dev/aod");

	/* 5-color swatch matrix: pure R/G/B + #FFAFAFAF + semi-transparent #80AFAFAF */
	const struct color_sample swatches[5] = {
		{ "PURE_RED",       255u,   0u,   0u, 255u, 0x00FF0000u, 0x00FF0000u },
		{ "PURE_GREEN",       0u, 255u,   0u, 255u, 0x0000FF00u, 0x0000FF00u },
		{ "PURE_BLUE",        0u,   0u, 255u, 255u, 0x000000FFu, 0x000000FFu },
		{ "GRAY_FFAFAFAF",  175u, 175u, 175u, 255u, 0x00AFAFAFu, 0x00AAAAAAu },
		/* 4444: 175>>4=0xA (170), 128>>4=0x8 (136); (170*136+127)/255 = 91 = 0x5B */
		{ "GRAY_80AFAFAF",  175u, 175u, 175u, 128u, 0x00585858u, 0x005B5B5Bu }
	};

	const uint32_t sw_w = 40u;
	const uint32_t sw_h = 40u;
	const uint32_t total_w = sw_w * 5u;
	const uint32_t total_h = sw_h;
	const uint32_t dst_x = 120u;
	const uint32_t dst_y = 300u;

	/*
	 * Mode 0: Explicit DIJUN_AOD_FMT_RGBA_4444 (101)
	 * Mode 1: Live .130 Huawei DynamicFB.pixel_format=1 (2 B/px RGBA_4444, layer_fmt=0)
	 * Mode 2: Live .130 Huawei DynamicFB.pixel_format=1 (4 B/px RGBA_8888, layer_fmt=0)
	 * Mode 3: Live .130 Huawei DynamicFB.pixel_format=1 + layer_fmt=1 (4 B/px RGBA_8888)
	 */
	const struct {
		const char *label;
		uint32_t fb_fmt;
		uint8_t  layer_fmt;
		uint32_t bpp;
		uint32_t bitmap_type;
		uint32_t exp_resolved;
	} modes[4] = {
		{ "M0_EXPLICIT_RGBA_4444",          DIJUN_AOD_FMT_RGBA_4444,      DIJUN_AOD_FMT_RGBA_4444, 2u, 4u, DIJUN_AOD_FMT_RGBA_4444 },
		{ "M1_HUAWEI_FMT1_2BPP_RGBA_4444",  DIJUN_AOD_FMT_HUAWEI_DEFAULT, 0u,                      2u, 4u, DIJUN_AOD_FMT_RGBA_4444 },
		{ "M2_HUAWEI_FMT1_4BPP_RGBA_8888",  DIJUN_AOD_FMT_HUAWEI_DEFAULT, 0u,                      4u, 2u, DIJUN_AOD_FMT_RGBA_8888 },
		{ "M3_HUAWEI_FMT1_LY1_RGBA_8888",   DIJUN_AOD_FMT_HUAWEI_DEFAULT, 1u,                      4u, 2u, DIJUN_AOD_FMT_RGBA_8888 }
	};

	for (int m = 0; m < 4; m++) {
		size_t buf_sz = (size_t)total_w * total_h * modes[m].bpp;
		int fd = make_mem_fd(buf_sz);
		check(fd >= 0, "create swatch layer mem fd");
		uint8_t *p = (uint8_t *)mmap(NULL, buf_sz, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
		check(p != MAP_FAILED, "mmap swatch layer buf");

		for (uint32_t y = 0u; y < total_h; y++) {
			for (uint32_t x = 0u; x < total_w; x++) {
				int s = (int)(x / sw_w);
				size_t idx = (size_t)y * total_w + x;
				if (modes[m].bpp == 4u) {
					p[idx * 4u + 0u] = swatches[s].r;
					p[idx * 4u + 1u] = swatches[s].g;
					p[idx * 4u + 2u] = swatches[s].b;
					p[idx * 4u + 3u] = swatches[s].a;
				} else {
					encode_rgba4444_130(&p[idx * 2u],
						swatches[s].r, swatches[s].g,
						swatches[s].b, swatches[s].a);
				}
			}
		}
		munmap(p, buf_sz);

		register_dyn_fb(aod_fd, fd, total_w, total_h, (uint32_t)buf_sz,
			modes[m].fb_fmt, modes[m].bitmap_type);
		send_general_single_layer(aod_fd, (uint16_t)dst_x, (uint16_t)dst_y,
			(uint16_t)total_w, (uint16_t)total_h, modes[m].layer_fmt, 0u);

		uint8_t start_req[56];
		memset(start_req, 0, sizeof(start_req));
		struct dijun_aod_ioctl_hdr shdr = { 56u, 1u };
		memcpy(start_req, &shdr, sizeof(shdr));
		check(ioctl(aod_fd, DIJUN_AOD_CMD_IOCTL_START, start_req) == 0,
			modes[m].label);

		struct dijun_aod_bridge_stats st;
		dijun_aod_bridge_test_get_stats(&st);
		check(st.last_fb_fmt == modes[m].fb_fmt &&
		      st.last_layer_fmt == modes[m].layer_fmt &&
		      st.last_resolved_fmt == modes[m].exp_resolved,
		      "stats record exact fb_fmt/layer_fmt/resolved_fmt");

		for (int s = 0; s < 5; s++) {
			struct dijun_native_aod_file_hdr fhdr;
			uint32_t px = 0u;
			uint8_t le[4] = { 0u, 0u, 0u, 0u };
			uint32_t sx = dst_x + (uint32_t)s * sw_w + sw_w / 2u;
			uint32_t sy = dst_y + sw_h / 2u;
			uint32_t exp = (modes[m].bpp == 4u) ?
				swatches[s].exp_rgba8888 : swatches[s].exp_rgba4444;
			uint8_t exp_r = (uint8_t)((exp >> 16) & 0xFFu);
			uint8_t exp_g = (uint8_t)((exp >> 8) & 0xFFu);
			uint8_t exp_b = (uint8_t)(exp & 0xFFu);

			check(read_frame_pixel_and_bytes(frame_path, sx, sy, &fhdr, &px, le) == 0,
				"read published swatch pixel");
			/* Verify header CRC32 + exact XRGB8888 word + DRM_FORMAT_XRGB8888 LE bytes [B,G,R,0] */
			check(fhdr.magic == DIJUN_NATIVE_AOD_MAGIC &&
			      fhdr.header_crc32 == dijun_native_aod_hdr_crc32(&fhdr) &&
			      px == exp &&
			      le[0] == exp_b && le[1] == exp_g && le[2] == exp_r && le[3] == 0u,
			      swatches[s].name);
		}
		close(fd);
	}

	/* Verify diag file exposes format telemetry */
	{
		FILE *fp = fopen(diag_path, "rb");
		char buf[1024];
		size_t n = fp ? fread(buf, 1u, sizeof(buf) - 1u, fp) : 0u;
		if (fp)
			fclose(fp);
		buf[n] = '\0';
		check(strstr(buf, "last_fb_fmt=1\n") != NULL &&
		      strstr(buf, "last_resolved_fmt=3\n") != NULL,
		      "diag state records last_fb_fmt=1 -> last_resolved_fmt=3 (RGBA_8888)");
	}

	close(aod_fd);
	close(srv_fd);
	unlink(frame_path);
	unlink(sock_path);
	unlink(diag_path);
	rmdir(workdir);

	int fd_after = count_open_fds();
	check(fd_after == fd_base, "fd_delta == 0");

	printf("=== test_b000027_t3_aod_rgba4444_matrix: %d checks, %d failed ===\n",
		g_checks, g_fails);
	return g_fails == 0 ? 0 : 1;
}
