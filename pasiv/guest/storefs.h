/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef PASIV_STOREFS_H
#define PASIV_STOREFS_H

/* Mirror KMEM_CACHE alignment while keeping names private to StoreFS. */
#define STOREFS_CACHE(type, flags) \
	kmem_cache_create("storefs_" #type, sizeof(struct type), \
			  __alignof__(struct type), flags, NULL)

struct storefs {
	struct rb_root routes;	/* root i_rwsem */
	struct mutex images_lock;
	struct rb_root images;
	u64 next_image;
};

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
