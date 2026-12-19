/* SPDX-License-Identifier: Apache-2.0
 * dijun_mi_disp_ctrl.c - Build-tag & standalone compile anchor for Xiaomi mi_disp
 * GIR(19) / DC(8) / DC_BACKLIGHT(18) / DBI(20) controller.
 * All hot-path policy/validation routines live inline in dijun_mi_disp_ctrl.h so
 * legacy display-vdi build harnesses remain 100% link-compatible.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "dijun_mi_disp_ctrl.h"

static const char g_mi_disp_ctrl_build_tag[] __attribute__((used)) =
	"dijun-mi-disp-ctrl-r8-r10-1d-20261218";

const char *dijun_mi_disp_ctrl_module_tag(void)
{
	return g_mi_disp_ctrl_build_tag;
}
