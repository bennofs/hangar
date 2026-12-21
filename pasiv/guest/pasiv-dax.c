// SPDX-License-Identifier: GPL-2.0-only
/* Residual references on immutable store extents after retiring their mounts. */
#include <linux/blkdev.h>
#include <linux/compat.h>
#include <linux/dax.h>
#include <linux/file.h>
#include <linux/memremap.h>
#include <linux/miscdevice.h>
#include <linux/module.h>
#include <linux/user_namespace.h>

struct pasiv_dax_query {
	__s32 fd;
	__u32 count;
	__u64 offset;
	__u64 busy[64];
};

#define PASIV_DAX_QUERY _IOWR(0xb7, 1, struct pasiv_dax_query)
static_assert(PASIV_DAX_QUERY == 0xc210b701);

static int pasiv_dax_scan(struct block_device *bdev, struct pasiv_dax_query *q)
{
	struct dax_device *dax;
	struct dev_pagemap *pgmap;
	unsigned long pfn;
	u64 start, size = bdev_nr_bytes(bdev);
	long nr;
	int id, err = -ENXIO;

	/* Only nd_pmem guarantees a contiguous, device-owned FS-DAX range. */
	if (bdev_is_partition(bdev) ||
	    strcmp(module_name(bdev->bd_disk->fops->owner), "nd_pmem"))
		return -ENODEV;
	if (q->offset >= size || q->count > (size - q->offset) / PAGE_SIZE)
		return -EINVAL;

	dax = fs_dax_get_by_bdev(bdev, &start, NULL, NULL);
	if (!dax)
		return -ENODEV;
	id = dax_read_lock();
	if (start)
		goto out;
	nr = dax_direct_access(dax, q->offset >> PAGE_SHIFT, q->count,
			       DAX_ACCESS, NULL, &pfn);
	if (nr != q->count) {
		err = nr < 0 ? nr : -EIO;
		goto out;
	}

	pgmap = get_dev_pagemap(pfn);
	if (!pgmap)
		goto out;
	if (pgmap->type != MEMORY_DEVICE_FS_DAX || !pgmap->owner ||
	    pgmap->owner != dax_get_private(dax) || pgmap->nr_range != 1 ||
	    pfn < PHYS_PFN(pgmap->range.start) ||
	    pfn + nr - 1 > PHYS_PFN(pgmap->range.end))
		goto put;

	/*
	 * Unfaulted pages share a read-only zero-refcount template. Never
	 * take a page reference or materialize metadata to sample it. The
	 * caller must prevent new mappings while reclaiming the extent.
	 */
	for (unsigned int i = 0; i < q->count; i++)
		if (folio_ref_count(pfn_folio(pfn + i)))
			q->busy[i / 64] |= BIT_ULL(i % 64);
	err = 0;
put:
	put_dev_pagemap(pgmap);
out:
	dax_read_unlock(id);
	fs_put_dax(dax, NULL);
	return err;
}

static int pasiv_dax_open(struct inode *inode, struct file *file)
{
	return ns_capable(&init_user_ns, CAP_SYS_ADMIN) ? 0 : -EPERM;
}

static long pasiv_dax_ioctl(struct file *file, unsigned int cmd, unsigned long arg)
{
	struct pasiv_dax_query q;
	void __user *user = (void __user *)arg;
	int err;

	if (!ns_capable(&init_user_ns, CAP_SYS_ADMIN))
		return -EPERM;
	if (cmd != PASIV_DAX_QUERY)
		return -ENOTTY;
	if (PAGE_SIZE != 4096)
		return -EOPNOTSUPP;
	if (copy_from_user(&q, user, offsetof(struct pasiv_dax_query, busy)))
		return -EFAULT;
	if (!q.count || q.count > ARRAY_SIZE(q.busy) * 64 ||
	    !IS_ALIGNED(q.offset, PAGE_SIZE))
		return -EINVAL;

	CLASS(fd, volume)(q.fd);
	if (fd_empty(volume) || !(fd_file(volume)->f_mode & FMODE_READ))
		return -EBADF;
	if (!S_ISBLK(file_inode(fd_file(volume))->i_mode))
		return -ENOTBLK;

	memset(q.busy, 0, sizeof(q.busy));
	err = pasiv_dax_scan(file_bdev(fd_file(volume)), &q);
	if (err)
		return err;
	return copy_to_user(user, &q, sizeof(q)) ? -EFAULT : 0;
}

static const struct file_operations pasiv_dax_fops = {
	.owner = THIS_MODULE,
	.open = pasiv_dax_open,
	.unlocked_ioctl = pasiv_dax_ioctl,
	.compat_ioctl = compat_ptr_ioctl,
};

struct miscdevice pasiv_dax_device = {
	.minor = MISC_DYNAMIC_MINOR,
	.name = "pasiv-dax",
	.fops = &pasiv_dax_fops,
	.mode = 0600,
};
