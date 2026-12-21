// SPDX-License-Identifier: GPL-2.0-only
/* StoreFS route coverage and residual references on immutable DAX extents. */
#include <linux/blkdev.h>
#include <linux/dax.h>
#include <linux/file.h>
#include <linux/memremap.h>
#include <linux/module.h>
#include <linux/slab.h>

#include "storefs.h"

/* Detach only ranges whose last route reference is already gone. Routes
 * released during the scan stay in the tree and are reported in full this
 * time. Neither publication nor eviction has to wait for the DAX walk.
 */
static struct route_pin *take_released(struct storefs *s)
{
	struct route_pin *head = NULL, **tail = &head;
	struct rb_node *node, *next;

	guard(mutex)(&s->pins_lock);
	for (node = rb_first(&s->pins); node; node = next) {
		struct route_pin *pin = rb_entry(node, struct route_pin, node);

		next = rb_next(node);
		if (!pin->released)
			continue;
		rb_erase(node, &s->pins);
		*tail = pin;
		tail = &pin->next;
	}
	*tail = NULL;
	return head;
}

static int scan_range(struct dax_device *dax, unsigned long first,
		      unsigned long end, struct route_pin **busy)
{
	struct dev_pagemap *pgmap;
	unsigned long pfn, i;
	struct route_pin *run = NULL;
	long nr;
	int err = -ENXIO;

	nr = dax_direct_access(dax, first, end - first, DAX_ACCESS, NULL, &pfn);
	if (nr != end - first)
		return nr < 0 ? nr : -EIO;
	pgmap = get_dev_pagemap(pfn);
	if (!pgmap)
		return -ENXIO;
	if (pgmap->type != MEMORY_DEVICE_FS_DAX || !pgmap->owner ||
	    pgmap->owner != dax_get_private(dax) || pgmap->nr_range != 1 ||
	    pfn < PHYS_PFN(pgmap->range.start) ||
	    pfn + nr - 1 > PHYS_PFN(pgmap->range.end))
		goto put;

	/* Unfaulted pages share a zero-refcount template. Never take a page
	 * reference or materialize metadata. Keep only the still-busy runs.
	 */
	for (i = 0; i < nr; i++) {
		if (!(i & 4095))
			cond_resched();
		if (!folio_ref_count(pfn_folio(pfn + i))) {
			run = NULL;
			continue;
		}
		if (!run) {
			run = kmalloc(sizeof(*run), GFP_KERNEL);
			if (!run) {
				err = -ENOMEM;
				goto put;
			}
			run->start = first + i;
			run->released = true;
			run->next = *busy;
			*busy = run;
		}
		run->end = first + i + 1;
	}
	err = 0;
put:
	put_dev_pagemap(pgmap);
	return err;
}

static int scan_released(struct block_device *bdev, struct route_pin *pin,
			 struct route_pin **busy)
{
	struct dax_device *dax;
	u64 start, pages = bdev_nr_bytes(bdev) >> PAGE_SHIFT;
	int id, err = 0;

	/* Only nd_pmem guarantees a contiguous, device-owned FS-DAX range. */
	if (bdev_is_partition(bdev) ||
	    strcmp(module_name(bdev->bd_disk->fops->owner), "nd_pmem"))
		return -ENODEV;
	dax = fs_dax_get_by_bdev(bdev, &start, NULL, NULL);
	if (!dax)
		return -ENODEV;
	id = dax_read_lock();
	if (start)
		err = -ENXIO;
	while (pin && !err) {
		unsigned long first = pin->start, end = pin->end;

		/* Shared file data and duplicate hardlinks need only one scan. */
		pin = pin->next;
		while (pin && pin->start <= end) {
			end = max(end, pin->end);
			pin = pin->next;
		}
		err = end > pages ? -EINVAL : scan_range(dax, first, end, busy);
	}
	dax_read_unlock(id);
	fs_put_dax(dax, NULL);
	return err;
}

static int snapshot_pins(struct storefs *s, struct block_device *bdev,
			 struct pasiv_dax_extent *out, u32 *count)
{
	struct route_pin *released, *busy = NULL, *pin;
	struct rb_node *node;
	u32 n = 0;
	int err;

	/* Serialize queries while candidates are detached. On a scan error
	 * restore all candidates, including those we haven't visited yet.
	 */
	guard(mutex)(&s->scan_lock);
	released = take_released(s);
	err = scan_released(bdev, released, &busy);
	if (err)
		swap(busy, released);
	storefs_free_pins(released);

	guard(mutex)(&s->pins_lock);
	for (pin = busy; pin; pin = pin->next)
		rb_add(&pin->node, &s->pins, pin_less);
	if (err)
		return err;

	for (node = rb_first(&s->pins); node; node = rb_next(node)) {
		u64 start, end;

		pin = rb_entry(node, struct route_pin, node);
		start = (u64)pin->start << PAGE_SHIFT;
		end = (u64)pin->end << PAGE_SHIFT;
		if (n && start <= out[n - 1].offset + out[n - 1].length) {
			struct pasiv_dax_extent *prev = &out[n - 1];

			prev->length = max(prev->length, end - prev->offset);
			continue;
		}
		if (n == *count)
			return -ENOSPC;
		out[n++] = (struct pasiv_dax_extent) { start, end - start };
	}
	*count = n;
	return 0;
}

long storefs_pins(struct storefs *s, void __user *user)
{
	struct pasiv_dax_extent *out __free(kvfree) = NULL;
	struct pasiv_dax_query q;
	int err;

	if (PAGE_SIZE != 4096)
		return -EOPNOTSUPP;
	if (copy_from_user(&q, user, sizeof(q)))
		return -EFAULT;

	CLASS(fd, volume)(q.fd);
	if (fd_empty(volume) || !(fd_file(volume)->f_mode & FMODE_READ))
		return -EBADF;
	if (!S_ISBLK(file_inode(fd_file(volume))->i_mode))
		return -ENOTBLK;

	out = kvmalloc_array(q.count, sizeof(*out), GFP_KERNEL);
	if (!out)
		return -ENOMEM;
	err = snapshot_pins(s, file_bdev(fd_file(volume)), out, &q.count);
	if (err)
		return err;
	if (copy_to_user(u64_to_user_ptr(q.extents), out, q.count * sizeof(*out)) ||
	    copy_to_user(user, &q, sizeof(q)))
		return -EFAULT;
	return 0;
}
