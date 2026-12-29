/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * Host unit & concurrency test for display_engine_bridge
 * (dijun_color_math.c + display_engine_wrapper_service.cpp).
 */
#include "dijun_de_wrapper_abi.h"
#include "dijun_color_math.h"
#include "../composer_vdi/dijun_aod_ipc.h"

#include <atomic>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dirent.h>
#include <fcntl.h>
#include <string>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <thread>
#include <unistd.h>
#include <vector>

extern "C" void *DisplayEngineWrapperImplGetInstance(void);
extern "C" void dijun_de_wrapper_test_reset(void);

static int g_pass = 0;
static int g_fail = 0;

static void Check(bool cond, const char *msg)
{
	if (cond) {
		g_pass++;
	} else {
		g_fail++;
		std::fprintf(stderr, "FAIL: %s\n", msg);
	}
}

static int CountOpenFds()
{
	DIR *d = opendir("/proc/self/fd");
	if (!d)
		return -1;
	int n = 0;
	while (struct dirent *e = readdir(d)) {
		if (e->d_name[0] != '.')
			n++;
	}
	closedir(d);
	return n;
}

/* Mock vendor backend DisplayEngineWrapperOH */
static std::atomic<int32_t> g_backendGetSuppRc{0};
static std::atomic<int32_t> g_backendSetRc{-1};
static std::atomic<int32_t> g_backendSetCalls{0};
static std::atomic<int32_t> g_backendLastFeat{0};
static std::atomic<int32_t> g_backendExtCalls{0};
static std::atomic<size_t> g_backendExtLastSize{0};
static std::atomic<int> g_hilogCalls{0};
static std::atomic<int> g_hilogBadType{0};

extern "C" __attribute__((visibility("default")))
int HiLogPrint(int type, int level, unsigned int domain, const char *tag, const char *fmt, ...)
{
	(void)level;
	(void)domain;
	(void)tag;
	(void)fmt;
	if (type != 3)
		g_hilogBadType.fetch_add(1, std::memory_order_relaxed);
	g_hilogCalls.fetch_add(1, std::memory_order_relaxed);
	errno = EPIPE;
	return 0;
}

DisplayEngineWrapperOH::DisplayEngineWrapperOH() = default;

int32_t DisplayEngineWrapperOH::GetSupported(int32_t feature)
{
	(void)feature;
	return g_backendGetSuppRc.load(std::memory_order_acquire);
}

int32_t DisplayEngineWrapperOH::SetHardwareEffect(int32_t feature, int32_t mode,
	const std::vector<uint8_t> &data)
{
	(void)mode;
	(void)data;
	g_backendLastFeat.store(feature, std::memory_order_release);
	g_backendSetCalls.fetch_add(1, std::memory_order_relaxed);
	return g_backendSetRc.load(std::memory_order_acquire);
}

int32_t DisplayEngineWrapperOH::GetHardwareEffect(int32_t feature, int32_t mode,
	std::vector<uint8_t> &data)
{
	(void)feature;
	(void)mode;
	data.assign({1u, 2u, 3u});
	return 0;
}

int32_t DisplayEngineWrapperOH::GetHardwareEffectExt(int32_t feature, int32_t mode,
	int32_t size, std::vector<uint8_t> &data)
{
	(void)feature;
	(void)mode;
	(void)size;
	g_backendExtCalls.fetch_add(1, std::memory_order_relaxed);
	g_backendExtLastSize.store(data.size(), std::memory_order_release);
	if (!data.empty())
		data[0] = 0x5Au;
	return 0;
}

int32_t DisplayEngineWrapperOH::RegisterCallback(
	const OHOS::sptr<OHOS::HDI::Displayengine::V1_0::IDisplayEngineCallback> &callback)
{
	(void)callback;
	return 0;
}

static std::vector<uint8_t> MakeXccQ15(const int32_t rows[12])
{
	std::vector<uint8_t> v(48u, 0u);
	std::memcpy(v.data(), rows, 48u);
	return v;
}

static std::vector<uint8_t> WrapDimming(const std::vector<uint8_t> &payload, uint32_t realMode)
{
	std::vector<uint8_t> v = payload;
	uint32_t tail[4] = {realMode, 1u, 10u, 0u};
	size_t off = v.size();
	v.resize(off + 16u);
	std::memcpy(v.data() + off, tail, 16u);
	return v;
}

static bool ReadStateFile(const std::string &path, dijun_color_effect_state &out)
{
	int fd = open(path.c_str(), O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
	if (fd < 0)
		return false;
	ssize_t n = read(fd, &out, sizeof(out));
	close(fd);
	return n == static_cast<ssize_t>(sizeof(out)) && dijun_color_state_is_valid(&out);
}

int main()
{
	(void)umask(0022);
	const char *tmpBase = std::getenv("TMPDIR");
	const char *sockBase = std::getenv("R3_SHORT_SOCKDIR");
	std::string workDir = std::string(tmpBase ? tmpBase : ".") + "/de_wrap_" +
		std::to_string(static_cast<long>(getpid()));
	std::string sockDir = std::string(sockBase ? sockBase : workDir.c_str());
	(void)mkdir(workDir.c_str(), 0755);
	(void)mkdir(sockDir.c_str(), 0755);
	std::string statePath = workDir + "/display_color.state";
	std::string sockPath = sockDir + "/dew_" + std::to_string(static_cast<long>(getpid())) + ".sock";
	(void)unlink(statePath.c_str());
	(void)unlink(sockPath.c_str());

	setenv("DIJUN_COLOR_STATE_PATH", statePath.c_str(), 1);
	setenv("DIJUN_AOD_IPC_SOCK", sockPath.c_str(), 1);

	int fdBase = CountOpenFds();

	/* W1 & W2 & W3: Pure pipeline math */
	dijun_color_pipeline pipe{};
	dijun_color_pipeline_init(&pipe);
	dijun_color_effect_state st{};
	int changed = 0;

	/* Warm XCC 48B Q15: R=1.0 (32768), G=0.875 (28672), B=0.75 (24576) */
	const int32_t warmRows[12] = {
		0, 32768, 0, 0,
		0, 0, 28672, 0,
		0, 0, 0, 24576
	};
	auto warmBuf = MakeXccQ15(warmRows);
	Check(dijun_color_pipeline_apply(&pipe, DIJUN_DE_FEATURE_XCC, DIJUN_DE_MODE_XCC_CHANGE,
		warmBuf.data(), warmBuf.size(), &st, &changed) == 1 && changed == 1,
		"W1: XCC 48B Q15 accepted");
	Check((st.flags & (DIJUN_COLOR_FLAG_ACTIVE | DIJUN_COLOR_FLAG_HAS_XCC)) ==
		(DIJUN_COLOR_FLAG_ACTIVE | DIJUN_COLOR_FLAG_HAS_XCC) &&
		st.matrix[0] == 4096 && st.matrix[4] == 3584 && st.matrix[8] == 3072 &&
		dijun_color_state_is_valid(&st),
		"W1: XCC Q15->Q12 conversion exact");

	/* Duplicate payload does not bump seq */
	uint32_t seqAfterWarm = st.seq;
	Check(dijun_color_pipeline_apply(&pipe, DIJUN_DE_FEATURE_XCC, DIJUN_DE_MODE_XCC_CHANGE,
		warmBuf.data(), warmBuf.size(), &st, &changed) == 1 &&
		changed == 0 && st.seq == seqAfterWarm,
		"W1: identical XCC payload is idempotent");

	/* Compose GMP EBOOK_COLOR (0xab) on top of warm XCC orthogonally */
	Check(dijun_color_pipeline_apply(&pipe, DIJUN_DE_FEATURE_GMP, DIJUN_DE_MODE_EBOOK_COLOR,
		nullptr, 0u, &st, &changed) == 1 && changed == 1,
		"W2: GMP EBOOK_COLOR applied");
	Check((st.flags & (DIJUN_COLOR_FLAG_HAS_XCC | DIJUN_COLOR_FLAG_HAS_GMP | DIJUN_COLOR_FLAG_EBOOK)) ==
		(DIJUN_COLOR_FLAG_HAS_XCC | DIJUN_COLOR_FLAG_HAS_GMP | DIJUN_COLOR_FLAG_EBOOK) &&
		st.matrix[0] == 2645 && st.matrix[4] == 3125 && st.matrix[8] == 1790,
		"W2: XCC * GMP orthogonal composition matches Q12 rounded math");

	/* EBOOK_DISABLE clears GMP only, preserving warm XCC */
	Check(dijun_color_pipeline_apply(&pipe, DIJUN_DE_FEATURE_GMP, DIJUN_DE_MODE_EBOOK_DISABLE,
		nullptr, 0u, &st, &changed) == 1 && changed == 1 &&
		(st.flags & DIJUN_COLOR_FLAG_HAS_GMP) == 0u &&
		(st.flags & DIJUN_COLOR_FLAG_HAS_XCC) != 0u &&
		st.matrix[0] == 4096 && st.matrix[4] == 3584 && st.matrix[8] == 3072,
		"W2: EBOOK_DISABLE preserves active XCC");

	/* MODE_DIMMING (0xcd) unwrapping */
	const int32_t coolRows[12] = {
		0, 29491, 0, 0,
		0, 0, 31130, 0,
		0, 0, 0, 32768
	};
	auto dimBuf = WrapDimming(MakeXccQ15(coolRows), DIJUN_DE_MODE_3D_COLORTMP);
	Check(dijun_color_pipeline_apply(&pipe, DIJUN_DE_FEATURE_XCC, DIJUN_DE_MODE_DIMMING,
		dimBuf.data(), dimBuf.size(), &st, &changed) == 1 && changed == 1 &&
		st.xcc_mode == DIJUN_DE_MODE_3D_COLORTMP &&
		st.matrix[0] == 3686 && st.matrix[4] == 3891 && st.matrix[8] == 4096,
		"W1: MODE_DIMMING (0xcd) unwraps 48B payload and real_mode");

	/* W3: Anti-blackout & overflow rejection preserves prior state */
	const int32_t zeroRows[12] = {};
	auto zeroBuf = MakeXccQ15(zeroRows);
	Check(dijun_color_pipeline_apply(&pipe, DIJUN_DE_FEATURE_XCC, DIJUN_DE_MODE_XCC_CHANGE,
		zeroBuf.data(), zeroBuf.size(), &st, &changed) == -EINVAL &&
		pipe.last_state.matrix[0] == 3686,
		"W3: all-zero XCC rejected preserving state");

	const int32_t darkRows[12] = {
		0, 1000, 0, 0,
		0, 0, 1000, 0,
		0, 0, 0, 1000
	};
	auto darkBuf = MakeXccQ15(darkRows);
	Check(dijun_color_pipeline_apply(&pipe, DIJUN_DE_FEATURE_XCC, DIJUN_DE_MODE_XCC_CHANGE,
		darkBuf.data(), darkBuf.size(), &st, &changed) == -EINVAL,
		"W3: ultra-dark XCC rejected by anti-blackout guard");

	const int32_t oobRows[12] = {
		0, 90000, 0, 0,
		0, 0, 32768, 0,
		0, 0, 0, 32768
	};
	auto oobBuf = MakeXccQ15(oobRows);
	Check(dijun_color_pipeline_apply(&pipe, DIJUN_DE_FEATURE_XCC, DIJUN_DE_MODE_XCC_CHANGE,
		oobBuf.data(), oobBuf.size(), &st, &changed) == -EINVAL,
		"W3: out-of-range Q15 XCC rejected");

	uint8_t shortBuf[12] = {};
	Check(dijun_color_pipeline_apply(&pipe, DIJUN_DE_FEATURE_XCC, DIJUN_DE_MODE_DATA_XCC,
		shortBuf, sizeof(shortBuf), &st, &changed) == -EINVAL,
		"W3: truncated XCC rejected");

	/* W3b (P1-4): Anti-blackout offset bypass & 13-bit signed [-4096, 4095] guard */
	const int32_t zeroContrastOffRows[12] = {
		32760, 8, 0, 0,
		32760, 0, 0, 0,
		32760, 0, 0, 0
	};
	auto zcBuf = MakeXccQ15(zeroContrastOffRows);
	Check(dijun_color_pipeline_apply(&pipe, DIJUN_DE_FEATURE_XCC, DIJUN_DE_MODE_XCC_CHANGE,
		zcBuf.data(), zcBuf.size(), &st, &changed) == -EINVAL &&
		pipe.last_state.matrix[0] == 3686,
		"W3b: diag(1,0,0) + max offset rejected preserving state");

	const int32_t lowLumaOffRows[12] = {
		32760, 4000, 0, 0,
		32760, 0, 4000, 0,
		32760, 0, 0, 4000
	};
	auto llBuf = MakeXccQ15(lowLumaOffRows);
	Check(dijun_color_pipeline_apply(&pipe, DIJUN_DE_FEATURE_XCC, DIJUN_DE_MODE_XCC_CHANGE,
		llBuf.data(), llBuf.size(), &st, &changed) == -EINVAL,
		"W3b: low linear luma (500 < 1024) + large offset rejected");

	const int32_t negLinPosOffRows[12] = {
		32760, -32768, 0, 0,
		0, 0, 32768, 0,
		0, 0, 0, 32768
	};
	auto nlBuf = MakeXccQ15(negLinPosOffRows);
	Check(dijun_color_pipeline_apply(&pipe, DIJUN_DE_FEATURE_XCC, DIJUN_DE_MODE_XCC_CHANGE,
		nlBuf.data(), nlBuf.size(), &st, &changed) == -EINVAL,
		"W3b: negative linear row + large positive offset rejected");

	const int32_t off4096Rows[12] = {
		32768, 32768, 0, 0,
		0, 0, 32768, 0,
		0, 0, 0, 32768
	};
	auto off4096Buf = MakeXccQ15(off4096Rows);
	Check(dijun_color_pipeline_apply(&pipe, DIJUN_DE_FEATURE_XCC, DIJUN_DE_MODE_XCC_CHANGE,
		off4096Buf.data(), off4096Buf.size(), &st, &changed) == -EINVAL,
		"W3b: Q12 offset 4096 (> 13-bit signed 4095) rejected");
	{
		const int32_t idMat[9] = {4096, 0, 0, 0, 4096, 0, 0, 0, 4096};
		const int32_t offBad[3] = {4096, 0, 0};
		const int32_t offOk[3] = {4095, 0, 0};
		const int32_t diag1[9] = {1, 0, 0, 0, 0, 0, 0, 0, 0};
		const int32_t offBig[3] = {4095, 4095, 4095};
		Check(!dijun_color_matrix_is_safe(idMat, offBad) &&
			dijun_color_matrix_is_safe(idMat, offOk) &&
			!dijun_color_matrix_is_safe(diag1, offBig),
			"W3b: dijun_color_matrix_is_safe enforces 4095 cap and linear guard");
	}

	/* Truncated 0xcd dimming packet (< 16B) rejected */
	uint8_t tinyDim[8] = {};
	Check(dijun_color_pipeline_apply(&pipe, DIJUN_DE_FEATURE_XCC, DIJUN_DE_MODE_DIMMING,
		tinyDim, sizeof(tinyDim), &st, &changed) == -EINVAL,
		"W3b: 0xcd dimming packet < 16B rejected");

	/* W3c (P1-4): XCC DISABLE/DEFAULT checked before 48B payload (even all-zero 48B) */
	Check(dijun_color_pipeline_apply(&pipe, DIJUN_DE_FEATURE_XCC, DIJUN_DE_MODE_DISABLE,
		zeroBuf.data(), zeroBuf.size(), &st, &changed) == 1 && changed == 1 &&
		(st.flags & DIJUN_COLOR_FLAG_HAS_XCC) == 0u &&
		st.matrix[0] == 4096 && st.matrix[4] == 4096 && st.matrix[8] == 4096,
		"W3c: XCC DISABLE with 48B all-zero payload resets XCC");

	Check(dijun_color_pipeline_apply(&pipe, DIJUN_DE_FEATURE_XCC, DIJUN_DE_MODE_XCC_CHANGE,
		warmBuf.data(), warmBuf.size(), &st, &changed) == 1 && changed == 1,
		"W3c: re-arm warm XCC");
	Check(dijun_color_pipeline_apply(&pipe, DIJUN_DE_FEATURE_XCC, DIJUN_DE_MODE_DEFAULT,
		zeroBuf.data(), zeroBuf.size(), &st, &changed) == 1 && changed == 1 &&
		(st.flags & DIJUN_COLOR_FLAG_HAS_XCC) == 0u,
		"W3c: XCC DEFAULT with 48B all-zero payload resets XCC");

	Check(dijun_color_pipeline_apply(&pipe, DIJUN_DE_FEATURE_XCC, DIJUN_DE_MODE_XCC_CHANGE,
		warmBuf.data(), warmBuf.size(), &st, &changed) == 1 && changed == 1,
		"W3c: re-arm warm XCC 2");
	Check(dijun_color_pipeline_apply(&pipe, DIJUN_DE_FEATURE_XCC, 0x00010000,
		zeroBuf.data(), zeroBuf.size(), &st, &changed) == 1 && changed == 1 &&
		(st.flags & DIJUN_COLOR_FLAG_HAS_XCC) == 0u,
		"W3c: XCC 0x00010000 (low byte 0) with 48B all-zero resets XCC");

	/* Reset XCC -> identity inactive */
	Check(dijun_color_pipeline_apply(&pipe, DIJUN_DE_FEATURE_XCC, DIJUN_DE_MODE_DEFAULT,
		nullptr, 0u, &st, &changed) == 1 &&
		(st.flags & DIJUN_COLOR_FLAG_ACTIVE) == 0u &&
		st.matrix[0] == 4096 && st.matrix[4] == 4096 && st.matrix[8] == 4096,
		"W1: MODE_DEFAULT resets XCC to identity inactive");

	/* GMP presets: EBOOK mono, direct vs 0xcd dimming high-bit decode, high+low disable, multi-bit */
	Check(dijun_color_pipeline_apply(&pipe, DIJUN_DE_FEATURE_GMP, DIJUN_DE_MODE_EBOOK,
		nullptr, 0u, &st, &changed) == 1 &&
		(st.flags & DIJUN_COLOR_FLAG_EBOOK) != 0u &&
		st.matrix[0] == 871 && st.matrix[1] == 2929 && st.matrix[2] == 296 &&
		st.matrix[0] + st.matrix[1] + st.matrix[2] == 4096,
		"W2: GMP EBOOK mono BT.709 matrix row sum 4096");
	/* Direct call with low byte 0x00 (0x00100000 / 0x00200000) hits IsDisableMode(0, 0) per SetGmp @ 0x2abc00 */
	Check(dijun_color_pipeline_apply(&pipe, DIJUN_DE_FEATURE_GMP, DIJUN_DE_MODE_COLOR_ENHANCE,
		nullptr, 0u, &st, &changed) == 1 &&
		(st.flags & DIJUN_COLOR_FLAG_ACTIVE) == 0u,
		"W2: direct GMP 0x00100000 (low byte 0) disables per SetGmp @ 0x2abc00");
	/* 0xcd dimming packet carrying real_mode = 0x00100000 enables kVivid */
	auto dimVivid = WrapDimming({}, static_cast<uint32_t>(DIJUN_DE_MODE_COLOR_ENHANCE));
	Check(dijun_color_pipeline_apply(&pipe, DIJUN_DE_FEATURE_GMP, DIJUN_DE_MODE_DIMMING,
		dimVivid.data(), dimVivid.size(), &st, &changed) == 1 &&
		(st.flags & DIJUN_COLOR_FLAG_HAS_GMP) != 0u &&
		st.matrix[0] == 4580 &&
		st.matrix[0] + st.matrix[1] + st.matrix[2] == 4096 &&
		st.matrix[3] + st.matrix[4] + st.matrix[5] == 4096 &&
		st.matrix[6] + st.matrix[7] + st.matrix[8] == 4096,
		"W2: 0xcd dimming GMP COLOR_ENHANCE vivid rows sum 4096");
	/* Direct 0x00200000 also disables */
	Check(dijun_color_pipeline_apply(&pipe, DIJUN_DE_FEATURE_GMP, DIJUN_DE_MODE_EYE_PROTECT,
		nullptr, 0u, &st, &changed) == 1 &&
		(st.flags & DIJUN_COLOR_FLAG_ACTIVE) == 0u,
		"W2: direct GMP 0x00200000 (low byte 0) disables per SetGmp @ 0x2abc00");
	/* 0x0020004a (high EYE_PROTECT + low EYE_PROTECT_DISABLE) must NOT enable eye protect */
	Check(dijun_color_pipeline_apply(&pipe, DIJUN_DE_FEATURE_GMP, 0x0020004a,
		nullptr, 0u, &st, &changed) == 1 &&
		(st.flags & DIJUN_COLOR_FLAG_HAS_GMP) == 0u,
		"W2: GMP 0x0020004a does NOT enable eye protect");
	/* 0x00200049 enables eye protect, and 0x4a / 0x0020004a disables it */
	Check(dijun_color_pipeline_apply(&pipe, DIJUN_DE_FEATURE_GMP, 0x00200049,
		nullptr, 0u, &st, &changed) == 1 &&
		(st.flags & DIJUN_COLOR_FLAG_HAS_GMP) != 0u && st.matrix[8] == 2949,
		"W2: GMP 0x00200049 enables eye protect");
	Check(dijun_color_pipeline_apply(&pipe, DIJUN_DE_FEATURE_GMP, DIJUN_DE_MODE_EYE_PROTECT_DISABLE,
		nullptr, 0u, &st, &changed) == 1 &&
		(st.flags & DIJUN_COLOR_FLAG_HAS_GMP) == 0u,
		"W2: GMP 0x4a disables eye protect enabled via 0x00200049");
	/* 0x00400047 -> 0x48: b000028 T3 routes Natural Tone to real-time CCT (strictly identity here, zero static yellow) */
	Check(dijun_color_pipeline_apply(&pipe, DIJUN_DE_FEATURE_GMP, 0x00400047,
		nullptr, 0u, &st, &changed) == 1 &&
		changed == 1 &&
		(st.flags & DIJUN_COLOR_FLAG_NATURAL_TONE) != 0u &&
		(st.flags & DIJUN_COLOR_FLAG_HAS_GMP) == 0u &&
		st.matrix[0] == 4096 && st.matrix[4] == 4096 && st.matrix[8] == 4096 &&
		dijun_color_pipeline_apply(&pipe, DIJUN_DE_FEATURE_GMP, DIJUN_DE_MODE_NATURAL_TONE_DISABLE,
		nullptr, 0u, &st, &changed) == 1 &&
		changed == 1 &&
		(st.flags & DIJUN_COLOR_FLAG_NATURAL_TONE) == 0u &&
		(st.flags & DIJUN_COLOR_FLAG_HAS_GMP) == 0u,
		"W2: GMP 0x00400047 flags NATURAL_TONE with identity matrix (zero static yellow) and 0x48 clears it");
	Check(dijun_color_pipeline_apply(&pipe, DIJUN_DE_FEATURE_GMP, 0x00200049,
		nullptr, 0u, &st, &changed) == 1 &&
		dijun_color_pipeline_apply(&pipe, DIJUN_DE_FEATURE_GMP, 0x00200001,
		nullptr, 0u, &st, &changed) == 1 && (st.flags & DIJUN_COLOR_FLAG_HAS_GMP) == 0u,
		"W2: GMP 0x00200001 (low byte DEFAULT) resets GMP");
	/* Multi-bit independence: USER + EYE_PROTECT -> 0x4a retains kVivid */
	Check(dijun_color_pipeline_apply(&pipe, DIJUN_DE_FEATURE_GMP, DIJUN_DE_MODE_USER,
		nullptr, 0u, &st, &changed) == 1 && st.matrix[0] == 4580 &&
		dijun_color_pipeline_apply(&pipe, DIJUN_DE_FEATURE_GMP, 0x00200049,
		nullptr, 0u, &st, &changed) == 1 && st.matrix[8] != 4666 &&
		dijun_color_pipeline_apply(&pipe, DIJUN_DE_FEATURE_GMP, 0x0020004a,
		nullptr, 0u, &st, &changed) == 1 && st.matrix[0] == 4580 && st.matrix[8] == 4666,
		"W2: GMP USER + EYE_PROTECT then 0x0020004a retains kVivid");
	/* Non-diagonal matrix multiplication order: XCC * GMP != GMP * XCC */
	const int32_t nonDiagXccRows[12] = {
		0, 32768, 8192, 0,
		0, 0, 24576, 0,
		0, 0, 0, 32768
	};
	auto ndBuf = MakeXccQ15(nonDiagXccRows);
	Check(dijun_color_pipeline_apply(&pipe, DIJUN_DE_FEATURE_XCC, DIJUN_DE_MODE_XCC_CHANGE,
		ndBuf.data(), ndBuf.size(), &st, &changed) == 1 &&
		st.matrix[0] == 4547 && st.matrix[1] == 629 && st.matrix[3] == -98,
		"W2: non-diagonal XCC * GMP order verified (A*B=629 != B*A=816)");
	Check(dijun_color_pipeline_apply(&pipe, DIJUN_DE_FEATURE_XCC, DIJUN_DE_MODE_DISABLE,
		nullptr, 0u, &st, &changed) == 1,
		"W2: clear non-diagonal XCC");
	Check(dijun_color_pipeline_apply(&pipe, DIJUN_DE_FEATURE_GMP, DIJUN_DE_MODE_HDR,
		nullptr, 0u, &st, &changed) == 1 &&
		(st.flags & DIJUN_COLOR_FLAG_ACTIVE) == 0u,
		"W2: GMP HDR restores identity");

	/* W4: DisplayEngineWrapperService vtable, state file publish & IPC notify */
	int rxFd = socket(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
	sockaddr_un addr{};
	addr.sun_family = AF_UNIX;
	std::snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", sockPath.c_str());
	socklen_t addrLen = static_cast<socklen_t>(
		offsetof(sockaddr_un, sun_path) + std::strlen(addr.sun_path) + 1u);
	Check(rxFd >= 0 && bind(rxFd, reinterpret_cast<sockaddr *>(&addr), addrLen) == 0,
		"W4: bind mock aod_ipc.sock ok");

	dijun_de_wrapper_test_reset();
	auto *iface = static_cast<OHOS::HDI::Displayengine::V1_1::IDisplayEngineWrapper *>(
		DisplayEngineWrapperImplGetInstance());
	Check(iface != nullptr, "W4: DisplayEngineWrapperImplGetInstance non-null");
	uint32_t maj = 0u, min = 0u;
	Check(iface->GetVersion(maj, min) == 0 && maj == 1u && min == 1u,
		"W4: GetVersion == 1.1");
	Check(!iface->IsProxy(), "W4: IsProxy == false");
	Check(iface->GetDesc() == u"ohos.hdi.displayengine.v1_1.IDisplayEngineWrapper",
		"W4: GetDesc exact v1_1");

	g_backendGetSuppRc.store(-1, std::memory_order_release);
	Check(iface->GetSupported(DIJUN_DE_FEATURE_GMP) == 1 &&
		iface->GetSupported(DIJUN_DE_FEATURE_XCC) == 1 &&
		iface->GetSupported(99) == -1,
		"W4: GetSupported elevates GMP/XCC to 1 and passes through unknown");

	g_backendSetRc.store(-19, std::memory_order_release);
	Check(iface->SetHardwareEffect(DIJUN_DE_FEATURE_XCC, DIJUN_DE_MODE_XCC_CHANGE, warmBuf) == 0,
		"W4: SetHardwareEffect XCC returns 0 even when stock backend mFd=-1 fails");

	dijun_color_effect_state diskSt{};
	Check(ReadStateFile(statePath, diskSt) && diskSt.matrix[4] == 3584,
		"W4: display_color.state atomically written & valid CRC32");

	struct stat sst{};
	Check(stat(statePath.c_str(), &sst) == 0 && (sst.st_mode & 0777) == 0644,
		"W4: display_color.state mode 0644 (wait: obeys umask, check readable)");

	dijun_aod_ipc_msg ipc{};
	ssize_t rn = recv(rxFd, &ipc, sizeof(ipc), MSG_DONTWAIT);
	Check(rn == static_cast<ssize_t>(sizeof(ipc)) &&
		ipc.magic == DIJUN_AOD_IPC_MAGIC &&
		ipc.cmd == DIJUN_AOD_CMD_COLOR_UPDATE &&
		ipc.shift_step == diskSt.seq,
		"W4: DIJUN_AOD_CMD_COLOR_UPDATE IPC delivered with matching seq");

	/* W4b (P1-3): handled < 0 returns -1 without forwarding to impl_ */
	{
		int32_t callsBefore = g_backendSetCalls.load(std::memory_order_acquire);
		g_backendSetRc.store(0, std::memory_order_release);
		Check(iface->SetHardwareEffect(DIJUN_DE_FEATURE_XCC, DIJUN_DE_MODE_XCC_CHANGE, zeroBuf) == -1 &&
			g_backendSetCalls.load(std::memory_order_acquire) == callsBefore,
			"W4b: rejected XCC payload returns -1 without calling backend");
		Check(iface->SetHardwareEffect(DIJUN_DE_FEATURE_XCC, DIJUN_DE_MODE_XCC_CHANGE, zcBuf) == -1 &&
			g_backendSetCalls.load(std::memory_order_acquire) == callsBefore,
			"W4b: offset-bypass XCC payload returns -1 without calling backend");
		g_backendSetRc.store(-19, std::memory_order_release);
	}

	/* W4c (P1-3): publishRc != 0 rolls back g_color_pipe so same-param retry publishes */
	{
		auto coolBuf = MakeXccQ15(coolRows);
		std::string badStatePath = workDir + "/missing_dir/display_color.state";
		setenv("DIJUN_COLOR_STATE_PATH", badStatePath.c_str(), 1);
		g_backendSetRc.store(0, std::memory_order_release);
		Check(iface->SetHardwareEffect(DIJUN_DE_FEATURE_XCC, DIJUN_DE_MODE_XCC_CHANGE, coolBuf) == -1,
			"W4c: publish failure returns -1 even when backend returns 0");
		g_backendSetRc.store(-19, std::memory_order_release);
		Check(iface->SetHardwareEffect(DIJUN_DE_FEATURE_XCC, DIJUN_DE_MODE_XCC_CHANGE, coolBuf) == -19,
			"W4c: publish failure retry returns backend error (not false 0)");
		setenv("DIJUN_COLOR_STATE_PATH", statePath.c_str(), 1);
		Check(iface->SetHardwareEffect(DIJUN_DE_FEATURE_XCC, DIJUN_DE_MODE_XCC_CHANGE, coolBuf) == 0,
			"W4c: same-param retry after rollback publishes and succeeds");
		Check(ReadStateFile(statePath, diskSt) && diskSt.matrix[0] == 3686,
			"W4c: display_color.state updated to coolBuf after retry");
		rn = recv(rxFd, &ipc, sizeof(ipc), MSG_DONTWAIT);
		Check(rn == static_cast<ssize_t>(sizeof(ipc)) && ipc.shift_step == diskSt.seq,
			"W4c: IPC delivered after rollback retry");
	}

	/* W4d (P1-3): ipcRc != 0 sets pending_notify and retries on subsequent same-param call */
	{
		close(rxFd);
		rxFd = -1;
		(void)unlink(sockPath.c_str());
		Check(iface->SetHardwareEffect(DIJUN_DE_FEATURE_XCC, DIJUN_DE_MODE_XCC_CHANGE, warmBuf) == 0,
			"W4d: publish succeeds while aod_ipc.sock is absent");
		Check(ReadStateFile(statePath, diskSt) && diskSt.matrix[4] == 3584,
			"W4d: state file updated despite IPC failure");
		const uint32_t savedSeq = diskSt.seq;

		rxFd = socket(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
		Check(rxFd >= 0 && bind(rxFd, reinterpret_cast<sockaddr *>(&addr), addrLen) == 0,
			"W4d: re-bind mock aod_ipc.sock ok");
		Check(recv(rxFd, &ipc, sizeof(ipc), MSG_DONTWAIT) < 0,
			"W4d: no stale IPC queued before retry");
		/* Same-param call (changed == 0) must flush pending_notify without rewriting seq */
		Check(iface->SetHardwareEffect(DIJUN_DE_FEATURE_XCC, DIJUN_DE_MODE_XCC_CHANGE, warmBuf) == 0,
			"W4d: same-param call flushes pending_notify");
		Check(ReadStateFile(statePath, diskSt) && diskSt.seq == savedSeq,
			"W4d: same-param retry did not bump seq");
		rn = recv(rxFd, &ipc, sizeof(ipc), MSG_DONTWAIT);
		Check(rn == static_cast<ssize_t>(sizeof(ipc)) &&
			ipc.cmd == DIJUN_AOD_CMD_COLOR_UPDATE && ipc.shift_step == savedSeq,
			"W4d: pending_notify IPC delivered with savedSeq");
		/* Subsequent same-param call must NOT spam IPC */
		Check(iface->SetHardwareEffect(DIJUN_DE_FEATURE_XCC, DIJUN_DE_MODE_XCC_CHANGE, warmBuf) == 0 &&
			recv(rxFd, &ipc, sizeof(ipc), MSG_DONTWAIT) < 0,
			"W4d: pending_notify cleared after successful delivery");
	}

	/* Unrelated feature passes backend error through */
	std::vector<uint8_t> dummy(4u, 1u);
	Check(iface->SetHardwareEffect(99, 1, dummy) == -19,
		"W4: unknown feature passes backend rc through");

	/* GetHardwareEffectExt bounds & resize */
	std::vector<uint8_t> ext;
	Check(iface->GetHardwareEffectExt(4, 1, 0, ext) == -1 &&
		iface->GetHardwareEffectExt(4, 1, 20001, ext) == -1 &&
		iface->GetHardwareEffectExt(4, 1, 64, ext) == 0 &&
		ext.size() == 64u && ext[0] == 0x5Au && ext[63] == 0u,
		"W4: GetHardwareEffectExt validates 1..20000 and zero-extends");

	/* W5: Concurrent TSan stress */
	std::vector<std::thread> threads;
	for (int t = 0; t < 4; t++) {
		threads.emplace_back([&, t]() {
			for (int i = 0; i < 40; i++) {
				int32_t b = 24576 + ((t * 17 + i * 31) % 8192);
				int32_t rows[12] = {0, 32768, 0, 0, 0, 0, 30000, 0, 0, 0, 0, b};
				auto buf = MakeXccQ15(rows);
				(void)iface->SetHardwareEffect(DIJUN_DE_FEATURE_XCC,
					DIJUN_DE_MODE_XCC_CHANGE, buf);
				(void)iface->SetHardwareEffect(DIJUN_DE_FEATURE_GMP,
					(i & 1) ? DIJUN_DE_MODE_USER : DIJUN_DE_MODE_DEFAULT,
					dummy);
			}
		});
	}
	for (auto &th : threads)
		th.join();

	Check(ReadStateFile(statePath, diskSt) && diskSt.seq >= 2u,
		"W5: state file remains CRC32-valid after 4-thread stress");

	/* Ensure no leftover .display_color.tmp.* files */
	int tmpLeft = 0;
	if (DIR *wd = opendir(workDir.c_str())) {
		while (struct dirent *e = readdir(wd)) {
			if (std::strncmp(e->d_name, ".display_color.tmp.", 19) == 0)
				tmpLeft++;
		}
		closedir(wd);
	}
	Check(tmpLeft == 0, "W5: zero leftover temp files");

	/* Callback service ABI sanity */
	OHOS::HDI::Displayengine::V1_0::DisplayEngineCallbackService cb;
	Check(cb.OnEvent(1, 2) == 0 && cb.OnEventWithData(1, dummy) == 0 &&
		cb.GetDesc() == u"ohos.hdi.displayengine.v1_0.IDisplayEngineCallback",
		"W4: DisplayEngineCallbackService stubs & GetDesc ok");

	Check(g_hilogCalls.load(std::memory_order_acquire) >= 1 &&
		g_hilogBadType.load(std::memory_order_acquire) == 0,
		"W5: DeHiLogMirror uses LogType=3 (LOG_CORE) under concurrent load");

	delete iface;
	close(rxFd);
	(void)unlink(statePath.c_str());
	(void)unlink(sockPath.c_str());
	(void)rmdir(workDir.c_str());

	int fdAfter = CountOpenFds();
	Check(fdAfter == fdBase, "W5: fd_delta == 0");

	std::printf("R8_R7_DE_WRAPPER_COLOR pass=%d fail=%d\n", g_pass, g_fail);
	return g_fail == 0 ? 0 : 1;
}
