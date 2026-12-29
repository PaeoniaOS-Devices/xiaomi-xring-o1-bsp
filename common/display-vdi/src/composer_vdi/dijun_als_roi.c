/* SPDX-License-Identifier: Apache-2.0
 * dijun_als_roi.c - Build-tag & standalone compile anchor for (821, 230) ALS ROI sampler.
 * All hot-path seqlock/CRC32/sampling routines live inline in dijun_als_cwb_roi.h so
 * legacy display-vdi build harnesses remain 100% link-compatible.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "dijun_als_cwb_roi.h"

static const char g_als_roi_build_tag[] __attribute__((used)) =
	"dijun-als-cwb-roi-p1-10-4ch-anticrush-20261225";

const char *dijun_als_roi_module_tag(void)
{
	return g_als_roi_build_tag;
}
