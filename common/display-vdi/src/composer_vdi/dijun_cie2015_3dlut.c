/* SPDX-License-Identifier: Apache-2.0
 * dijun_cie2015_3dlut.c - Build-tag & standalone compile anchor for Xiaomi CIE 2015
 * factory calibration parser & DPU PostPQ 17x17x17 3DLUT module.
 * All hot-path parsing/packing routines live inline in dijun_cie2015_3dlut.h so
 * legacy display-vdi build harnesses remain 100% link-compatible.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "dijun_cie2015_3dlut.h"

static const char g_cie2015_3dlut_build_tag[] __attribute__((used)) =
	"dijun-cie2015-postpq-3dlut-r8-r10-1d-20261218";

const char *dijun_cie2015_3dlut_module_tag(void)
{
	return g_cie2015_3dlut_build_tag;
}
