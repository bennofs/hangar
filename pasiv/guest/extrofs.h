/* SPDX-License-Identifier: GPL-2.0 WITH Linux-syscall-note */
#ifndef EXTROFS_H
#define EXTROFS_H

#include <linux/ioctl.h>
#include <linux/types.h>

/*
 * ioctls on the root directory of an extrofs mount. Both need CAP_SYS_ADMIN.
 */

/*
 * Merge the EROFS directory with inode number nid into the root, replacing
 * the previous one. fd is any file on an EROFS mount. All calls for one mount
 * must use the same EROFS filesystem.
 *
 * New names appear at once. When the call returns, removed names no longer
 * resolve. Lookups can go on while it cleans up. Open files and mappings keep
 * working, but open directories fail with ENOENT as if removed by rmdir. Names
 * that keep their inode number are undisturbed, so everything the current
 * root reaches must stay unchanged on the device. Reuse other blocks only
 * after EXTROFS_IN_USE no longer reports them. Each directory inode can have
 * only one name.
 */
struct extrofs_reload {
	__s32 fd;
	__u32 reserved;
	__u64 nid;
};

struct extrofs_range {
	__u64 start, len;	/* bytes on the EROFS device, page aligned */
};

/*
 * Find out which parts of the given ranges are still in use through this
 * mount. The ranges must be sorted and must not overlap. Set used_count to
 * the capacity of used. It returns the number of results, or the call fails
 * with ENOSPC. For ranges that the current root doesn't reach, results can
 * only shrink over time. Files opened directly on the EROFS mount aren't
 * tracked, so keep that mount private.
 */
struct extrofs_in_use {
	__aligned_u64 ranges;	/* const struct extrofs_range * */
	__aligned_u64 used;	/* struct extrofs_range * */
	__u32 count;
	__u32 used_count;
};

#define EXTROFS_RELOAD _IOW(0xb8, 1, struct extrofs_reload)
#define EXTROFS_IN_USE _IOWR(0xb8, 2, struct extrofs_in_use)

#endif
