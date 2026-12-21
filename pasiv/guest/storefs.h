/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef PASIV_STOREFS_H
#define PASIV_STOREFS_H

/* Mirror KMEM_CACHE alignment while keeping names private to StoreFS. */
#define STOREFS_CACHE(type, flags) \
	kmem_cache_create("storefs_" #type, sizeof(struct type), \
			  __alignof__(struct type), flags, NULL)

struct route_pin {
	struct rb_node node;
	struct route_pin *next;
	unsigned long start, end; /* raw arena pages, end exclusive */
	bool released;
};

static inline bool pin_less(struct rb_node *a, const struct rb_node *b)
{
	return rb_entry(a, struct route_pin, node)->start <
	       rb_entry(b, struct route_pin, node)->start;
}

struct storefs {
	struct mutex scan_lock;
	struct mutex pins_lock;
	struct rb_root pins;
	struct rb_root routes;	/* root i_rwsem */
	struct mutex images_lock;
	struct rb_root images;
	u64 next_image;
};

struct pasiv_dax_query {
	__s32 fd;
	__u32 count;
	__u64 extents;
};

struct pasiv_dax_extent {
	__u64 offset;
	__u64 length;
};

#define STORE_PINS _IOWR(0xb7, 4, struct pasiv_dax_query)
static_assert(STORE_PINS == 0xc010b704);

void storefs_free_pins(struct route_pin *pin);
long storefs_pins(struct storefs *s, void __user *user);

extern const struct super_operations ext4_sops;
extern const struct dentry_operations storefs_root_dops;
extern char storefs_image_tag;

static inline bool storefs_is_image(const struct inode *inode)
{
	return inode && inode->i_private == &storefs_image_tag;
}

struct inode *ext4_lookup_inode(struct inode *, struct dentry *);
struct storefs *storefs_info(struct super_block *);
int storefs_init(void);
void storefs_exit(void);
int storefs_setup(struct super_block *);

#endif
