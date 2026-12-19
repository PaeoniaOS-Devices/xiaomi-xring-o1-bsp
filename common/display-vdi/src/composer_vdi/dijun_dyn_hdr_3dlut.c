/* SPDX-License-Identifier: Apache-2.0
 * dijun_dyn_hdr_3dlut.c - File loader & build-tag anchor for cleartext SpatialDap Vision 3DLUT module.
 * All hot-path packing/hashing/tone-mapping routines are header-inline in dijun_dyn_hdr_3dlut.h
 * so legacy display-vdi build harnesses remain 100% link-compatible.
 */
#include "dijun_dyn_hdr_3dlut.h"
#include "dijun_sys.h"

#include <errno.h>
#include <fcntl.h>

static const char g_dyn_hdr_3dlut_build_tag[] __attribute__((used)) =
	"dijun-dyn_hdr-3dlut-r4p10-w2-20261214";

int dijun_dyn_hdr_load_cfg_file(const char *path, struct dijun_dyn_hdr_display_cfg *out)
{
	char buf[8192];
	long n;
	int fd;

	if (out == NULL)
		return -EINVAL;
	dijun_dyn_hdr_cfg_seed_defaults(out);
	if (path == NULL || path[0] == '\0')
		return -EINVAL;

	fd = dijun_sys_open_ro(path);
	if (fd < 0)
		return -ENOENT;

	n = dijun_sys_read(fd, buf, sizeof(buf) - 1u);
	(void)dijun_sys_close(fd);
	if (n <= 0)
		return -EIO;
	buf[(size_t)n] = '\0';
	return dijun_dyn_hdr_parse_cfg_text(buf, (size_t)n, out);
}
