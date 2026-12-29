/* SPDX-License-Identifier: MIT */
/*
 * test_opt4_kmod_logic.c - Host 3-mode (Normal / ASan+UBSan+LSan / TSan)
 * equivalence & concurrency test suite for:
 *   1. dijun_hmos_vip_bridge.ko core (QoS/RTG UAPI decoding, ABI sizes, VIP
 *      priority mapping, HWC fence dispatch, graceful symbol-absent fallback,
 *      invalid input rejection, bounded eviction, 8-thread concurrency)
 *   2. dijun_rekernel_hmos.ko core (frozen binder 1ms wakeup radar, sync vs
 *      async filtering, cooldown storm dedup, non-blocking ring overflow,
 *      Netlink wire format, 8-thread producer/consumer concurrency)
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <assert.h>
#include <dirent.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "../kmod/dijun_hmos_vip_bridge.h"
#if defined(__has_include)
#if __has_include("../kmod/dijun_rekernel_hmos.h")
#include "../kmod/dijun_rekernel_hmos.h"
#else
#include "dijun_rekernel_hmos.h"
#endif
#else
#include "../kmod/dijun_rekernel_hmos.h"
#endif

static int count_open_fds(void)
{
	DIR *d = opendir("/proc/self/fd");
	int dfd, n = 0;
	struct dirent *de;

	if (!d)
		return -1;
	dfd = dirfd(d);
	while ((de = readdir(d)) != NULL) {
		if (de->d_name[0] == '.')
			continue;
		if (atoi(de->d_name) == dfd)
			continue;
		n++;
	}
	closedir(d);
	return n;
}

/* ---------- 1. VIP Bridge Tests ---------- */

struct mock_vip_env {
	_Atomic int sym_vip_present;
	_Atomic int sym_hwc_present;
	_Atomic int sym_walt_present;
	_Atomic int last_tid;
	_Atomic int last_prio;
	_Atomic int vip_calls;
	_Atomic int hwc_calls;
	_Atomic uint64_t last_ts;
	_Atomic int last_fence_type;
	_Atomic int last_walt_tid;
	_Atomic unsigned int last_walt_gid;
	_Atomic int walt_binds;
	_Atomic int walt_detaches;
	_Atomic int walt_inject_err;
	_Atomic int apply_inject_err;
	_Atomic int last_min_util_tid;
	_Atomic unsigned int last_min_util;
	_Atomic int min_util_calls;
	_Atomic int min_util_inject_err;
};

static int mock_set_task_min_util(int tid, unsigned int util, void *ctx)
{
	struct mock_vip_env *e = (struct mock_vip_env *)ctx;
	int inj = atomic_load(&e->min_util_inject_err);

	if (inj != 0)
		return inj;
	atomic_store(&e->last_min_util_tid, tid);
	atomic_store(&e->last_min_util, util);
	atomic_fetch_add(&e->min_util_calls, 1);
	return 0;
}

static int mock_set_walt_group(int tid, unsigned int gid, void *ctx)
{
	struct mock_vip_env *e = (struct mock_vip_env *)ctx;
	int inj = atomic_load(&e->walt_inject_err);

	assert(gid != 1U && gid <= 19U);
	if (inj != 0)
		return inj;
	if (!atomic_load(&e->sym_walt_present))
		return -ENOSYS;
	atomic_store(&e->last_walt_tid, tid);
	atomic_store(&e->last_walt_gid, gid);
	if (gid > 0U)
		atomic_fetch_add(&e->walt_binds, 1);
	else
		atomic_fetch_add(&e->walt_detaches, 1);
	return 0;
}

static int mock_apply_sched(int tid, const struct dijun_vip_sched_req *req, void *ctx)
{
	struct mock_vip_env *e = (struct mock_vip_env *)ctx;
	int inj = atomic_load(&e->apply_inject_err);

	if (inj != 0)
		return inj;
	if (!atomic_load(&e->sym_vip_present))
		return -ENOSYS;
	atomic_store(&e->last_tid, tid);
	atomic_store(&e->last_prio, (req && !req->reset_default) ? req->vip_prio : 0);
	atomic_fetch_add(&e->vip_calls, 1);
	return 0;
}

static bool mock_query_task(int tid, int *out_tgid, u32 *out_uid, u64 *out_start, void *ctx)
{
	(void)ctx;
	if (tid <= 0)
		return false;
	if (out_tgid)
		*out_tgid = tid;
	if (out_uid)
		*out_uid = 0U;
	if (out_start)
		*out_start = (u64)tid * 100ULL;
	return true;
}

static int mock_signal_hwc(u64 ts_ns, int fence_type, void *ctx)
{
	struct mock_vip_env *e = (struct mock_vip_env *)ctx;

	if (!atomic_load(&e->sym_hwc_present))
		return -ENOSYS;
	atomic_store(&e->last_ts, ts_ns);
	atomic_store(&e->last_fence_type, fence_type);
	atomic_fetch_add(&e->hwc_calls, 1);
	return 0;
}

static u64 mock_now_ns(void *ctx)
{
	(void)ctx;
	return 1234567890ULL;
}

static void test_vip_bridge_protocol_and_fallback(void)
{
	struct dijun_vip_bridge_state *st = calloc(1, sizeof(*st));
	struct mock_vip_env env;
	struct dijun_vip_bridge_ops ops;
	struct dijun_vip_caller_ctx caller = {
		.tid = 600, .tgid = 600, .uid = 0U,
		.cap_sys_nice = true, .owner_tag = 0x1111ULL,
	};
	struct dijun_qos_ctrl_data qd;
	struct dijun_qos_policy_datas pol;
	struct dijun_rtg_grp_data gd;
	int en_val = 1;

	assert(st != NULL);
	/* Verify exact HarmonyOS 207.0.0.115/.130 binary ioctl encodings */
	assert((unsigned int)DIJUN_QOS_CTRL_BASIC_OP == 0xc010cc01U);
	assert((unsigned int)DIJUN_QOS_CTRL_POLICY_OP == 0xc0b0cc02U);
	assert((unsigned int)DIJUN_RTG_CMD_SET_ENABLE == 0xc010ab01U);
	assert((unsigned int)DIJUN_RTG_CMD_SET_RTG == 0xc010ab02U);
	assert((unsigned int)DIJUN_HISI_PERF_CMD_MIN_UTIL == 0x4008781cU);

	memset(&env, 0, sizeof(env));
	atomic_store(&env.sym_vip_present, 1);
	atomic_store(&env.sym_hwc_present, 1);
	atomic_store(&env.sym_walt_present, 1);
	memset(&ops, 0, sizeof(ops));
	ops.apply_sched = mock_apply_sched;
	ops.set_task_min_util = mock_set_task_min_util;
	ops.set_walt_group = mock_set_walt_group;
	ops.signal_hwc_fence = mock_signal_hwc;
	ops.query_task = mock_query_task;
	ops.now_ns = mock_now_ns;
	ops.ctx = &env;

	dijun_vip_bridge_state_init(st);

	/* Apply QoS level 5 (USER_INTERACTIVE -> VIP 4) */
	memset(&qd, 0, sizeof(qd));
	qd.pid = 601;
	qd.type = DIJUN_QOS_OP_APPLY;
	qd.level = 5;
	assert(dijun_vip_bridge_handle_qos_basic(st, &qd, &caller, &ops) == 0);
	assert(qd.qos == 5);
	assert(atomic_load(&env.last_tid) == 601);
	assert(atomic_load(&env.last_prio) == 4);
	assert(st->vip_direct_calls == 1 && st->vip_fallback_calls == 0);

	/* Get QoS for tid 601 */
	memset(&qd, 0, sizeof(qd));
	qd.pid = 601;
	qd.type = DIJUN_QOS_OP_GET;
	assert(dijun_vip_bridge_handle_qos_basic(st, &qd, &caller, &ops) == 0);
	assert(qd.qos == 5);

	/* Leave QoS -> resets VIP to 0 */
	memset(&qd, 0, sizeof(qd));
	qd.pid = 601;
	qd.type = DIJUN_QOS_OP_LEAVE;
	assert(dijun_vip_bridge_handle_qos_basic(st, &qd, &caller, &ops) == 0);
	assert(atomic_load(&env.last_prio) == 0);
	assert(st->active_count == 0);

	/* Invalid level rejected cleanly */
	memset(&qd, 0, sizeof(qd));
	qd.pid = 601;
	qd.type = DIJUN_QOS_OP_APPLY;
	qd.level = 99;
	assert(dijun_vip_bridge_handle_qos_basic(st, &qd, &caller, &ops) == -EINVAL);

	/* Policy validation: valid vs invalid nice/uclamp */
	memset(&pol, 0, sizeof(pol));
	pol.policy_type = 1;
	for (unsigned int i = 0; i < DIJUN_QOS_POLICY_SLOTS; i++) {
		pol.policys[i].nice = 0;
		pol.policys[i].uclamp_min = 0;
		pol.policys[i].uclamp_max = 1024;
	}
	assert(dijun_vip_bridge_handle_qos_policy(st, &pol, &caller) == 0);
	assert(st->policy_configured[1]);
	pol.policys[0].uclamp_min = 900;
	pol.policys[0].uclamp_max = 100;
	assert(dijun_vip_bridge_handle_qos_policy(st, &pol, &caller) == -EINVAL);

	/* RTG enable / formal bind / formal REMOVE_RTG_THREAD detach / HWC fence */
	en_val = 1;
	assert(dijun_vip_bridge_handle_rtg_enable(st, &en_val, NULL, false, &caller, &ops) == 0);
	assert(dijun_vip_bridge_handle_rtg_bind_str(st, "grp:2;tid:702", &caller, &ops) == 0);
	assert(atomic_load(&env.last_tid) == 702);
	assert(atomic_load(&env.last_prio) >= 3);
	assert(atomic_load(&env.last_walt_tid) == 702 && atomic_load(&env.last_walt_gid) == 2U);
	assert(dijun_map_rtg_to_walt_gid(1) == 2U && dijun_map_rtg_to_walt_gid(19) == 19U &&
	       dijun_map_rtg_to_walt_gid(20) == 2U);
	/* Legacy grp:0 string is rejected; formal REMOVE_RTG_THREAD detaches cleanly */
	assert(dijun_vip_bridge_handle_rtg_bind_str(st, "grp:0;tid:702", &caller, &ops) == -ERANGE);
	/* Propagate real WALT detach failure & preserve slot until retry succeeds (P1-15) */
	atomic_store(&env.walt_inject_err, -EIO);
	memset(&gd, 0, sizeof(gd));
	gd.rtg_cmd = DIJUN_CMD_REMOVE_RTG_THREAD;
	gd.grp_id = 2;
	gd.tid_num = 1;
	gd.tids[0] = 702;
	assert(dijun_vip_bridge_handle_rtg_grp(st, &gd, &caller, &ops) == -EIO);
	assert(st->active_count == 1U);
	atomic_store(&env.walt_inject_err, 0);
	assert(dijun_vip_bridge_handle_rtg_grp(st, &gd, &caller, &ops) == 0);
	assert(atomic_load(&env.last_walt_gid) == 0U && atomic_load(&env.walt_detaches) == 1);
	assert(st->active_count == 0U);

	/* Transactional rollback: apply_sched failure rolls back WALT group binding */
	{
		unsigned int grps_before = st->active_rtg_groups;

		atomic_store(&env.apply_inject_err, -EINVAL);
		memset(&gd, 0, sizeof(gd));
		gd.rtg_cmd = DIJUN_CMD_CREATE_RTG_GRP;
		gd.tid_num = 1;
		gd.tids[0] = 703;
		assert(dijun_vip_bridge_handle_rtg_grp(st, &gd, &caller, &ops) == -EINVAL);
		assert(st->active_count == 0U && st->active_rtg_groups == grps_before);
		assert(atomic_load(&env.last_walt_gid) == 0U);
		atomic_store(&env.apply_inject_err, 0);
	}

	assert(dijun_vip_bridge_handle_rtg_state_cmd(
		st, DIJUN_RTG_NR_HWC_FENCE_SIGNAL, 2, 0, 0, 0ULL, &caller, &ops) == 0);
	assert(atomic_load(&env.hwc_calls) == 1);
	assert(atomic_load(&env.last_ts) == 1234567890ULL);

	/* hisi_perf_ctrl SetTaskMinUtil (0x4008781c) validation, perm gate, and dispatch */
	{
		struct dijun_hisi_perf_task_min_util mu = { .pid = 601, .util = 512U };
		struct dijun_vip_caller_ctx unpriv = {
			.tid = 900, .tgid = 900, .uid = 20020001U,
			.cap_sys_nice = false, .owner_tag = 0x2222ULL,
		};
		struct dijun_vip_bridge_ops no_mu_ops = ops;
		struct dijun_vip_bridge_ops no_query_ops = ops;
		struct dijun_vip_caller_ctx gfx = {
			.tid = 1003, .tgid = 1003, .uid = DIJUN_UID_GRAPHICS,
			.cap_sys_nice = false, .owner_tag = 0x3333ULL,
		};

		/* Disabled bridge permits util==0 reset only */
		assert(dijun_hisi_perf_allowed_when_disabled(0U));
		assert(!dijun_hisi_perf_allowed_when_disabled(512U));

		/* FMODE_WRITE check: read-only fd denied with -EPERM */
		assert(dijun_vip_bridge_handle_hisi_perf_min_util_ex(st, &mu, &caller, &ops, false) == -EPERM);
		assert(atomic_load(&env.min_util_calls) == 0);

		/* Privileged graphics/root boost (incl. exact 1024 ceiling) & release to 0 */
		assert(dijun_vip_bridge_handle_hisi_perf_min_util_ex(st, &mu, &gfx, &ops, true) == 0);
		assert(atomic_load(&env.last_min_util_tid) == 601);
		assert(atomic_load(&env.last_min_util) == 512U);
		assert(st->hisi_perf_min_util_ok == 1ULL);
		mu.util = 1024U;
		assert(dijun_vip_bridge_handle_hisi_perf_min_util_ex(st, &mu, &caller, &ops, true) == 0);
		assert(atomic_load(&env.last_min_util) == 1024U);
		assert(st->hisi_perf_min_util_ok == 2ULL);
		mu.util = 0U;
		assert(dijun_vip_bridge_handle_hisi_perf_min_util_ex(st, &mu, &caller, &ops, true) == 0);
		assert(atomic_load(&env.last_min_util) == 0U);
		assert(st->hisi_perf_min_util_ok == 3ULL);

		/* Bounds rejection */
		mu.pid = 0;
		mu.util = 128U;
		assert(dijun_vip_bridge_handle_hisi_perf_min_util_ex(st, &mu, &caller, &ops, true) == -EINVAL);
		mu.pid = 601;
		mu.util = 1025U;
		assert(dijun_vip_bridge_handle_hisi_perf_min_util_ex(st, &mu, &caller, &ops, true) == -EINVAL);

		/* Unprivileged cross-task denied (with and without query_task), self permitted */
		mu.pid = 601;
		mu.util = 256U;
		assert(dijun_vip_bridge_handle_hisi_perf_min_util_ex(st, &mu, &unpriv, &ops, true) == -EPERM);
		no_query_ops.query_task = NULL;
		assert(dijun_vip_bridge_handle_hisi_perf_min_util_ex(st, &mu, &unpriv, &no_query_ops, true) == -EPERM);
		mu.pid = 900;
		assert(dijun_vip_bridge_handle_hisi_perf_min_util_ex(st, &mu, &unpriv, &ops, true) == 0);
		assert(dijun_vip_bridge_handle_hisi_perf_min_util_ex(st, &mu, &unpriv, &no_query_ops, true) == 0);

		/* Error propagation & missing callback fail-closed */
		atomic_store(&env.min_util_inject_err, -ESRCH);
		assert(dijun_vip_bridge_handle_hisi_perf_min_util_ex(st, &mu, &caller, &ops, true) == -ESRCH);
		atomic_store(&env.min_util_inject_err, 0);
		no_mu_ops.set_task_min_util = NULL;
		assert(dijun_vip_bridge_handle_hisi_perf_min_util_ex(st, &mu, &caller, &no_mu_ops, true) == -ENOSYS);
		assert(st->hisi_perf_min_util_ok == 5ULL);
		assert(st->hisi_perf_unsupported == 1ULL);
		assert(st->vip_fallback_calls == 0ULL);
	}

	/* Graceful degradation when stock symbols are absent (no panic, no error!) */
	atomic_store(&env.sym_vip_present, 0);
	atomic_store(&env.sym_hwc_present, 0);
	memset(&qd, 0, sizeof(qd));
	qd.pid = 808;
	qd.type = DIJUN_QOS_OP_APPLY;
	qd.level = 6;
	assert(dijun_vip_bridge_handle_qos_basic(st, &qd, &caller, &ops) == 0);
	assert(st->vip_fallback_calls == 1);
	assert(dijun_vip_bridge_handle_rtg_state_cmd(
		st, DIJUN_RTG_NR_HWC_FENCE_SIGNAL, 2, 0, 0, 0ULL, &caller, &ops) == 0);
	assert(st->rtg_hwc_fallback_calls == 1);

	/* Full exit reset_all cleanup */
	dijun_vip_bridge_reset_all(st, &ops);
	assert(st->active_count == 0U && st->active_rtg_groups == 0U && st->active_auth_entries == 0U);
	free(st);
}

/* ---------- 2. Re-Kernel 1ms Wakeup Radar Tests ---------- */

static void test_rekernel_radar_logic(void)
{
	struct dijun_rekernel_core rk;
	struct dijun_rekernel_event ev;
	char msg[DIJUN_REKERNEL_MSG_MAX];

	dijun_rekernel_core_init(&rk);

	/* Non-frozen target -> ignored */
	assert(dijun_rekernel_record_txn(&rk, 100, 1000, 200, 10123, 1, false, false, false, 1000000ULL) == 0);
	assert(rk.events_emitted == 0);

	/* Async txn when report_async=false -> ignored */
	assert(dijun_rekernel_record_txn(&rk, 100, 1000, 200, 10123, 1, true, true, false, 1000000ULL) == 0);
	assert(rk.events_emitted == 0);

	/* Sync txn targeting frozen process -> immediate wakeup event */
	assert(dijun_rekernel_record_txn(&rk, 100, 1000, 200, 10123, 7, false, true, false, 100000000ULL) == 1);
	assert(rk.events_emitted == 1 && rk.sync_wakeups == 1 && rk.count == 1);

	/* Duplicate sync txn within 50ms cooldown -> deduplicated */
	assert(dijun_rekernel_record_txn(&rk, 101, 1000, 200, 10123, 7, false, true, false, 110000000ULL) == 0);
	assert(rk.dedup_suppressed == 1);

	/* After 50ms cooldown expires -> accepted */
	assert(dijun_rekernel_record_txn(&rk, 101, 1000, 200, 10123, 7, false, true, false, 160000000ULL) == 1);
	assert(rk.events_emitted == 2 && rk.count == 2);

	/* Pop & verify wire format */
	assert(dijun_rekernel_pop_event(&rk, &ev));
	assert(ev.caller_pid == 100 && ev.target_pid == 200 && ev.target_uid == 10123);
	assert((ev.flags & DIJUN_REKERNEL_FLAG_FROZEN) != 0);
	assert((ev.flags & DIJUN_REKERNEL_FLAG_ONEWAY) == 0);
	int n = dijun_rekernel_format_nl_msg(&ev, msg, sizeof(msg));
	assert(n > 0);
	assert(strcmp(msg, "type=Binder,bindertype=transaction,oneway=0,from_pid=100,from=1000,target_pid=200,target=10123;") == 0);

	/* Ring overflow keeps newest events without blocking */
	rk.cooldown_ns = 0ULL;
	for (int i = 0; i < 120; i++) {
		assert(dijun_rekernel_record_txn(&rk, 100, 1000, 300 + i, 10200 + (u32)i, i,
						 false, true, false, 200000000ULL + (u64)i * 1000ULL) == 1);
	}
	assert(rk.count == DIJUN_REKERNEL_RING_CAP);
	assert(rk.ring_overflows > 0);
}

/* ---------- 3. 8-Thread TSan Concurrency Stress ---------- */

struct conc_ctx {
	pthread_mutex_t vip_lock;
	struct dijun_vip_bridge_state vip;
	struct mock_vip_env vip_env;
	struct dijun_vip_bridge_ops vip_ops;

	pthread_mutex_t rk_lock;
	struct dijun_rekernel_core rk;
	_Atomic uint64_t popped;
};

struct worker_arg {
	struct conc_ctx *c;
	int id;
};

static void *conc_worker(void *arg)
{
	struct worker_arg *wa = (struct worker_arg *)arg;
	struct conc_ctx *c = wa->c;
	int base_tid = 2000 + wa->id * 32;

	struct dijun_vip_caller_ctx caller = {
		.tid = base_tid, .tgid = base_tid, .uid = 0U,
		.cap_sys_nice = true, .owner_tag = (u64)(wa->id + 1),
	};

	for (int i = 0; i < 400; i++) {
		struct dijun_qos_ctrl_data qd;
		struct dijun_rekernel_event ev;

		memset(&qd, 0, sizeof(qd));
		qd.pid = base_tid + (i & 15);
		qd.type = (i % 3 == 2) ? DIJUN_QOS_OP_LEAVE : DIJUN_QOS_OP_APPLY;
		qd.level = (unsigned int)(i % 7);

		pthread_mutex_lock(&c->vip_lock);
		assert(dijun_vip_bridge_handle_qos_basic(&c->vip, &qd, &caller, &c->vip_ops) == 0);
		if ((i & 7) == 0) {
			struct dijun_hisi_perf_task_min_util mu = {
				.pid = base_tid + (i & 15),
				.util = (unsigned int)((i * 32) & 1023),
			};
			assert(dijun_vip_bridge_handle_rtg_state_cmd(
				&c->vip, DIJUN_RTG_NR_HWC_FENCE_SIGNAL,
				wa->id + 2, 0, 0, (u64)(i + 1) * 8333333ULL,
				&caller, &c->vip_ops) == 0);
			assert(dijun_vip_bridge_handle_hisi_perf_min_util(
				&c->vip, &mu, &caller, &c->vip_ops) == 0);
		}
		pthread_mutex_unlock(&c->vip_lock);

		pthread_mutex_lock(&c->rk_lock);
		(void)dijun_rekernel_record_txn(&c->rk, 100 + wa->id, 1000,
						5000 + wa->id * 64 + (i & 31), 10500,
						i, false, true, false,
						(u64)(i + 1) * 60000000ULL);
		if (dijun_rekernel_pop_event(&c->rk, &ev)) {
			atomic_fetch_add(&c->popped, 1);
		}
		pthread_mutex_unlock(&c->rk_lock);
	}
	return NULL;
}

static void test_concurrency_8threads(void)
{
	struct conc_ctx *c = calloc(1, sizeof(*c));
	pthread_t th[8];
	struct worker_arg wa[8];

	assert(c != NULL);
	pthread_mutex_init(&c->vip_lock, NULL);
	pthread_mutex_init(&c->rk_lock, NULL);
	dijun_vip_bridge_state_init(&c->vip);
	dijun_rekernel_core_init(&c->rk);
	atomic_store(&c->vip_env.sym_vip_present, 1);
	atomic_store(&c->vip_env.sym_hwc_present, 1);
	atomic_store(&c->vip_env.sym_walt_present, 1);
	c->vip_ops.apply_sched = mock_apply_sched;
	c->vip_ops.set_task_min_util = mock_set_task_min_util;
	c->vip_ops.set_walt_group = mock_set_walt_group;
	c->vip_ops.signal_hwc_fence = mock_signal_hwc;
	c->vip_ops.query_task = mock_query_task;
	c->vip_ops.now_ns = mock_now_ns;
	c->vip_ops.ctx = &c->vip_env;

	for (int i = 0; i < 8; i++) {
		wa[i].c = c;
		wa[i].id = i;
		assert(pthread_create(&th[i], NULL, conc_worker, &wa[i]) == 0);
	}
	for (int i = 0; i < 8; i++) {
		assert(pthread_join(th[i], NULL) == 0);
	}
	assert(c->vip.qos_apply_ok + c->vip.qos_leave_ok == 8ULL * 400ULL);
	assert(c->vip.rtg_hwc_fence_calls == 8ULL * 50ULL);
	assert(c->vip.hisi_perf_min_util_ok == 8ULL * 50ULL);
	assert(c->rk.events_emitted > 0 && atomic_load(&c->popped) > 0);

	dijun_vip_bridge_reset_all(&c->vip, &c->vip_ops);
	pthread_mutex_destroy(&c->vip_lock);
	pthread_mutex_destroy(&c->rk_lock);
	free(c);
}

int main(void)
{
	int fd0 = count_open_fds();

	test_vip_bridge_protocol_and_fallback();
	test_rekernel_radar_logic();
	test_concurrency_8threads();

	int fd1 = count_open_fds();
	assert(fd0 == fd1);
	printf("OPT4_KMOD_LOGIC_TESTS_PASS fail=0 fd_delta=%d\n", fd1 - fd0);
	return 0;
}
