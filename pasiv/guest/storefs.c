// SPDX-License-Identifier: GPL-2.0
/*
 * StoreFS adds immutable EROFS objects to the root of an ext4 filesystem.
 * Only the root merges names. Below it the VFS sees ordinary dentries and
 * the inode operations for the selected filesystem.
 *
 * The root inode lock protects the visible routes and their fallbacks.
 * A route pins its source mount and dentry. Image inodes hold their own
 * route references so open files and dirfds survive publication changes.
 */
#include <linux/capability.h>
#include <linux/dax.h>
#include <linux/fs_context.h>
#include <linux/interval_tree.h>
#include <linux/magic.h>
#include <linux/module.h>
#include <linux/mount.h>
#include <linux/namei.h>
#include <linux/posix_acl.h>
#include <linux/posix_acl_xattr.h>
#include <linux/quota.h>
#include <linux/rbtree.h>
#include <linux/slab.h>
#include <linux/statfs.h>
#include <linux/xattr.h>

#include "storefs.h"
#include "image/xattr.h"

extern const struct inode_operations ext4_dir_inode_operations;
extern const struct file_operations ext4_dir_operations;
extern const struct xattr_handler * const ext4_xattr_handlers[];

/* Root ioctl ABI shared with pasiv-nix. A nonnegative fd names the
 * source directory. Negative values operate on an existing publication.
 */
#define STORE_UPDATE _IOW(0xb7, 4, struct store_batch)
#define STORE_BOOTSTRAP 1U
#define STORE_REMOVE (-1)
#define STORE_ASSERT_EROFS (-2)
#define STORE_CLEAN (-3)
#define TRASH ".storefs-trash"

struct store_batch {
	__aligned_u64 entries;
	__u32 count, reserved;
};

struct store_entry {
	__s32 fd;
	__u32 flags;
	char name[NAME_MAX + 1];
	__aligned_u64 data_offset; /* EROFS metadata bytes, zero for unmanaged images */
};

static_assert(STORE_UPDATE == 0x4010b704);
static_assert(sizeof(struct store_entry) == 272);

/*
 * ext4 uses 32-bit inode numbers. Each EROFS superblock gets a nonzero
 * 24-bit prefix shared by all its routes, preserving cross-object hardlinks.
 */
#define IMAGE_BITS 40

struct image {
	struct rb_node node;
	struct storefs *store;
	struct super_block *sb;
	unsigned int users;
	u64 base;
	u64 data_offset;
};

struct route_pin {
	struct interval_tree_node range;
	struct route_pin *next;
};

struct route {
	struct rb_node node;
	struct path path;
	struct image *image;
	/* Only the visible route is in the tree. A covering publication
	 * owns the tree reference to its hidden bootstrap fallback.
	 */
	struct route *fallback;
	struct route_pin *pins;
	refcount_t refs;
	bool bootstrap;
	bool retired;
	char name[];
};

static int attach_image(struct storefs *s, struct route *r, u64 data_offset)
{
	struct super_block *sb = r->path.dentry->d_sb;
	struct rb_node **slot = &s->images.rb_node, *parent = NULL;
	struct image *image;

	if (data_offset && (PAGE_SIZE != 4096 || sb->s_blocksize != PAGE_SIZE ||
			    !IS_ALIGNED(data_offset, PAGE_SIZE) ||
			    EROFS_SB(sb)->devs->extra_devices ||
			    (data_offset >> PAGE_SHIFT) > EROFS_SB(sb)->total_blocks))
		return -EINVAL;

	guard(mutex)(&s->images_lock);
	while (*slot) {
		parent = *slot;
		image = rb_entry(parent, struct image, node);
		if (image->sb == sb)
			goto found;
		slot = sb < image->sb ? &parent->rb_left : &parent->rb_right;
	}
	if (s->next_image >= (U64_MAX >> IMAGE_BITS))
		return -EOVERFLOW;
	image = kzalloc(sizeof(*image), GFP_KERNEL);
	if (!image)
		return -ENOMEM;
	image->base = ++s->next_image << IMAGE_BITS;
	image->sb = sb;
	image->data_offset = data_offset;
	image->store = s;
	rb_link_node(&image->node, parent, slot);
	rb_insert_color(&image->node, &s->images);
found:
	if (image->data_offset != data_offset)
		return -EINVAL;
	image->users++;
	r->image = image;
	return 0;
}

static void put_image(struct image *image)
{
	struct storefs *s = image->store;

	guard(mutex)(&s->images_lock);
	if (--image->users)
		return;
	rb_erase(&image->node, &s->images);
	kfree(image);
}

/* Managed images have one flat, block-aligned extent per nonempty file.
 * The dm target keeps all metadata alive, including external directory
 * blocks and symlink targets. Only regular data needs arena coverage.
 */
static int stage_file(struct image *image, struct inode *inode,
		      struct route_pin **pins)
{
	struct erofs_inode *vi = EROFS_I(inode);
	u64 blocks = EROFS_SB(image->sb)->total_blocks;
	u64 base = image->data_offset >> PAGE_SHIFT;
	struct route_pin *pin;
	u64 pages;

	if (!S_ISREG(inode->i_mode) || !inode->i_size)
		return 0;
	if (vi->datalayout != EROFS_INODE_FLAT_PLAIN)
		return -EOPNOTSUPP;
	pages = DIV_ROUND_UP((u64)inode->i_size, PAGE_SIZE);
	if (vi->startblk < base || vi->startblk >= blocks ||
	    pages > blocks - vi->startblk)
		return -EINVAL;
	pin = kmalloc(sizeof(*pin), GFP_KERNEL);
	if (!pin)
		return -ENOMEM;
	pin->range.start = vi->startblk - base;
	pin->range.last = pin->range.start + pages - 1;
	pin->next = *pins;
	*pins = pin;
	return 0;
}

struct walk_dir {
	struct walk_dir *parent;
	struct file *file;
};

struct walk_entry {
	struct dir_context ctx;
	int len;
	char name[NAME_MAX + 1];
};

/* Stop before consuming the next child. Do the lookup after iterate_dir
 * releases the source directory lock and EROFS drops its metadata buffer.
 */
static bool walk_emit(struct dir_context *ctx, const char *name, int len,
		      loff_t pos, u64 ino, unsigned int type)
{
	struct walk_entry *entry = container_of(ctx, struct walk_entry, ctx);

	if (is_dot_dotdot(name, len))
		return true;
	if (entry->len)
		return false;
	memcpy(entry->name, name, len);
	entry->name[len] = '\0';
	entry->len = len;
	return true;
}

struct route_walk {
	struct walk_dir *top;
	unsigned int depth;
};

static int stage_child(struct route_walk *walk, struct route *r,
		       struct dentry *child, struct route_pin **pins)
{
	struct path path = { .mnt = r->path.mnt, .dentry = child };
	struct walk_dir *dir;

	if (!d_is_dir(child))
		return stage_file(r->image, d_inode(child), pins);
	if (walk->depth >= PATH_MAX)
		return -ELOOP;
	dir = kmalloc(sizeof(*dir), GFP_KERNEL);
	if (!dir)
		return -ENOMEM;
	dir->file = dentry_open(&path, O_RDONLY | O_DIRECTORY, current_cred());
	if (IS_ERR(dir->file)) {
		int err = PTR_ERR(dir->file);

		kfree(dir);
		return err;
	}
	dir->parent = walk->top;
	walk->top = dir;
	walk->depth++;
	return 0;
}

/* Walk the immutable source, including descendants never looked up through
 * StoreFS. Keep one open file per ancestor and no recursive kernel frames.
 */
static int stage_route(struct route *r, struct route_pin **pins)
{
	struct walk_entry entry = { .ctx.actor = walk_emit };
	struct route_walk walk = {};
	int err = stage_child(&walk, r, r->path.dentry, pins);

	while (walk.top) {
		struct walk_dir *dir = walk.top;

		entry.len = 0;
		if (!err)
			err = iterate_dir(dir->file, &entry.ctx);
		if (err || !entry.len) {
			/* Unwind the entire stack on error. */
			walk.top = dir->parent;
			walk.depth--;
			__fput_sync(dir->file);
			kfree(dir);
		} else {
			struct qstr name = QSTR_INIT(entry.name, entry.len);
			struct dentry *child;

			child = lookup_one_positive_unlocked(&nop_mnt_idmap, &name,
							     dir->file->f_path.dentry);
			if (IS_ERR(child)) {
				err = PTR_ERR(child);
				continue;
			}
			err = stage_child(&walk, r, child, pins);
			dput(child);
		}
	}
	return err;
}

static void free_pins(struct route_pin *pin)
{
	while (pin) {
		struct route_pin *next = pin->next;

		kfree(pin);
		pin = next;
	}
}

static void put_route(struct route *r)
{
	if (!r || !refcount_dec_and_test(&r->refs))
		return;
	if (r->pins) {
		struct route_pin *pin;
		struct storefs *s = r->image->store;

		guard(mutex)(&s->pins_lock);
		for (pin = r->pins; pin; pin = pin->next)
			interval_tree_remove(&pin->range, &s->pins);
	}
	free_pins(r->pins);
	if (r->image)
		put_image(r->image);
	path_put(&r->path);
	kfree(r);
}

static struct route *find_route(struct rb_root *tree, const char *name, int len)
{
	struct rb_node *node = tree->rb_node;

	while (node) {
		struct route *r = rb_entry(node, struct route, node);
		int cmp = strncmp(name, r->name, len);

		if (!cmp && !r->name[len])
			return r;
		node = cmp > 0 ? node->rb_right : node->rb_left;
	}
	return NULL;
}

static bool published(const struct route *r)
{
	return r && !r->bootstrap;
}

static bool route_less(struct rb_node *a, const struct rb_node *b)
{
	return strcmp(rb_entry(a, struct route, node)->name,
		      rb_entry(b, struct route, node)->name) < 0;
}

/*
 * Resolve all sources before taking the root lock. Each change owns
 * its request until it is transferred to the tree or to a fallback slot.
 * Release displaced routes and prune dentries only after unlocking.
 */
struct change {
	struct route *request;
	struct route *removed;
	struct route_pin *pins;
	struct dentry *dropped;
	int op;
};

static int resolve_source(struct storefs *s, struct route *r, int fd, u64 data_offset)
{
	struct file *src __free(fput) = fget_raw(fd);
	struct qstr name = QSTR_INIT(r->name, strlen(r->name));
	struct super_block *sb;
	struct dentry *child;

	if (!src)
		return -EBADF;
	if (!d_is_dir(src->f_path.dentry))
		return -ENOTDIR;
	sb = file_inode(src)->i_sb;
	if (sb->s_magic != EROFS_SUPER_MAGIC_V1 || strcmp(sb->s_type->name, "erofs") ||
	    sb->s_stack_depth || is_idmapped_mnt(src->f_path.mnt))
		return -EINVAL;

	/* Look up the literal child, without following links or submounts. */
	child = lookup_one_positive_unlocked(&nop_mnt_idmap, &name, src->f_path.dentry);
	if (IS_ERR(child))
		return PTR_ERR(child);
	r->path.dentry = child;
	r->path.mnt = mntget(src->f_path.mnt);
	if (EROFS_I(d_inode(child))->nid >> IMAGE_BITS)
		return -EOVERFLOW;
	return attach_image(s, r, data_offset);
}

static int prepare_change(struct storefs *s, struct change *change,
			  struct rb_root *seen, const struct store_entry *entry)
{
	size_t len = strnlen(entry->name, sizeof(entry->name));
	struct route *r;

	if (entry->fd < STORE_CLEAN || entry->flags & ~STORE_BOOTSTRAP ||
	    (entry->fd < 0 && entry->flags) ||
	    (entry->data_offset && (entry->fd < 0 || entry->flags)))
		return -EINVAL;
	if (!len || len > NAME_MAX || is_dot_dotdot(entry->name, len) ||
	    strchr(entry->name, '/') || !strcmp(entry->name, TRASH))
		return -EINVAL;
	if (find_route(seen, entry->name, len))
		return -EINVAL;

	r = kzalloc(struct_size(r, name, len + 1), GFP_KERNEL);
	if (!r)
		return -ENOMEM;
	memcpy(r->name, entry->name, len);
	r->bootstrap = entry->flags & STORE_BOOTSTRAP;
	refcount_set(&r->refs, 1);
	rb_add(&r->node, seen, route_less);
	change->request = r;
	change->op = entry->fd;
	if (entry->fd < 0)
		return 0;
	return resolve_source(s, r, entry->fd, entry->data_offset);
}

/*
 * Keep a covered local directory connected for cwd and /proc. Hide it
 * from pathname lookup until cleanup moves it or removal uncovers it.
 */
static struct route hidden;

static int root_compare(const struct dentry *d, unsigned int len,
			const char *name, const struct qstr *key)
{
	return READ_ONCE(d->d_fsdata) == &hidden ||
	       len != key->len || memcmp(name, key->name, len);
}

const struct dentry_operations storefs_root_dops = {
	.d_compare = root_compare,
};

static struct dentry *invalidate_name(struct dentry *root, const char *name,
				      bool was_local)
{
	struct qstr key = QSTR_INIT(name, strlen(name));
	struct dentry *d;

	key.hash = full_name_hash(root, key.name, key.len);
	d = d_lookup(root, &key);
	if (!d)
		return NULL;
	if (was_local && d_is_dir(d)) {
		spin_lock(&d->d_lock);
		WRITE_ONCE(d->d_fsdata, &hidden);
		d->d_flags |= DCACHE_DONTCACHE;
		spin_unlock(&d->d_lock);
	} else {
		d_drop(d);
	}
	return d;
}

/* Each name has at most one publication and one bootstrap fallback.
 * Replaying either leaves the original image and its inode identity intact.
 */
static void apply_change(struct dentry *root, struct rb_root *routes, struct change *c)
{
	struct route *next = c->request;
	const char *name = next->name;
	struct route *old = find_route(routes, name, strlen(name));

	if (c->op == STORE_REMOVE) {
		if (!published(old))
			return;
		next = old->fallback;
		old->fallback = NULL;
		c->removed = old;
		old->pins = c->pins;
		c->pins = NULL;
		for (struct route_pin *p = old->pins; p; p = p->next)
			interval_tree_insert(&p->range, &old->image->store->pins);
	} else if (next->bootstrap && old) {
		if (published(old) && !old->fallback) {
			old->fallback = next;
			c->request = NULL;
		}
		return;
	} else {
		if (published(old))
			return;
		next->fallback = old;
		c->request = NULL;
	}

	if (old) {
		rb_erase(&old->node, routes);
		WRITE_ONCE(old->retired, true);
	}
	c->dropped = invalidate_name(root, name, !old);
	if (next) {
		WRITE_ONCE(next->retired, false);
		rb_add(&next->node, routes, route_less);
	}
}

static int publish(struct dentry *root, struct change *changes, u32 count)
{
	struct storefs *s = storefs_info(root->d_sb);
	struct rb_root *routes = &s->routes;
	u32 i;
	int err = 0;

	/* The tree owns one reference. Without another, no inode can
	 * acquire a new reference while root lookup is excluded. Stage
	 * coverage privately so a failed walk leaves the batch untouched.
	 */
	inode_lock(d_inode(root));
	for (i = 0; i < count; i++) {
		const char *name = changes[i].request->name;
		struct route *old;

		if (changes[i].op >= 0)
			continue;
		old = find_route(routes, name, strlen(name));
		if (changes[i].op == STORE_ASSERT_EROFS && !published(old)) {
			err = -ENOENT;
			goto out;
		}
		if (changes[i].op == STORE_REMOVE && published(old) &&
		    old->image->data_offset && refcount_read(&old->refs) > 1) {
			err = stage_route(old, &changes[i].pins);
			if (err)
				goto out;
		}
	}
	/* Pin queries observe either side of the entire handoff. */
	mutex_lock(&s->pins_lock);
	for (i = 0; i < count; i++)
		if (changes[i].op != STORE_ASSERT_EROFS)
			apply_change(root, routes, &changes[i]);
	mutex_unlock(&s->pins_lock);
out:
	inode_unlock(d_inode(root));
	return err;
}

/* Bypass the published name under the rename locks. Never hash a temporary
 * source dentry, even briefly. Reuse an existing local directory alias.
 */
static struct dentry *lookup_shadow(struct dentry *root, struct qstr *name)
{
	struct dentry *source, *alias;
	struct inode *inode;

	name->hash = full_name_hash(root, name->name, name->len);
	source = d_alloc(root, name);
	if (!source)
		return ERR_PTR(-ENOMEM);
	inode = ext4_lookup_inode(d_inode(root), source);
	if (IS_ERR_OR_NULL(inode)) {
		dput(source);
		return ERR_CAST(inode);
	}
	alias = S_ISDIR(inode->i_mode) ? d_find_alias(inode) : NULL;
	if (!alias) {
		d_instantiate(source, inode);
		return source;
	}

	iput(inode);
	dput(source);
	if (alias->d_parent != root || alias->d_fsdata != &hidden ||
	    strcmp(alias->d_name.name, name->name)) {
		dput(alias);
		return ERR_PTR(-ESTALE);
	}
	return alias;
}

static int move_shadow(struct dentry *root, struct dentry *trash,
		       struct dentry *source, struct qstr *name)
{
	struct dentry *target = lookup_one(&nop_mnt_idmap, name, trash);
	struct renamedata rd = {
		.mnt_idmap = &nop_mnt_idmap,
		.old_parent = root,
		.old_dentry = source,
		.new_parent = trash,
		.new_dentry = target,
		.flags = RENAME_NOREPLACE,
	};
	int err;

	if (IS_ERR(target))
		return PTR_ERR(target);
	err = d_is_negative(target) ? vfs_rename(&rd) : -EEXIST;
	if (!err)
		WRITE_ONCE(source->d_fsdata, NULL);
	dput(target);
	return err;
}

/* Cleanup is a separate, retryable rename. Userspace deletes the moved
 * tree recursively before dropping the publication.
 */
static int clean_shadow(struct file *file, const struct route *request)
{
	struct dentry *root = file->f_path.dentry;
	struct storefs *s = storefs_info(root->d_sb);
	struct qstr trash_name = QSTR_INIT(TRASH, sizeof(TRASH) - 1);
	struct qstr name = QSTR_INIT(request->name, strlen(request->name));
	struct dentry *trash, *source = NULL, *trap;
	int err;

	err = mnt_want_write_file(file);
	if (err)
		return err;
	trash = lookup_one_positive_unlocked(&nop_mnt_idmap, &trash_name, root);
	if (IS_ERR(trash)) {
		err = PTR_ERR(trash);
		goto out;
	}
	err = -ENOTDIR;
	if (!d_is_dir(trash))
		goto put_trash;
	trap = lock_rename(root, trash);
	if (IS_ERR(trap)) {
		err = PTR_ERR(trap);
		goto put_trash;
	}

	err = -ENOENT;
	if (trash->d_parent != root || d_unhashed(trash) ||
	    !d_same_name(trash, root, &trash_name) ||
	    !published(find_route(&s->routes, name.name, name.len)))
		goto unlock;

	source = lookup_shadow(root, &name);
	if (IS_ERR_OR_NULL(source)) {
		err = PTR_ERR_OR_ZERO(source); /* A missing shadow is already clean. */
		source = NULL;
	} else {
		err = move_shadow(root, trash, source, &name);
	}
unlock:
	unlock_rename(root, trash);
	dput(source);
put_trash:
	dput(trash);
out:
	mnt_drop_write_file(file);
	return err;
}

static long store_ioctl(struct file *file, unsigned int cmd, unsigned long arg)
{
	struct storefs *s = storefs_info(file_inode(file)->i_sb);
	struct store_batch batch;
	struct store_entry __user *entries;
	struct change *changes;
	struct rb_root seen = RB_ROOT;
	u32 i;
	int err = 0;

	if (cmd != STORE_UPDATE && cmd != STORE_PINS)
		return ext4_dir_operations.unlocked_ioctl(file, cmd, arg);
	if (!capable(CAP_SYS_ADMIN))
		return -EPERM;
	if (cmd == STORE_PINS)
		return storefs_pins(s, (void __user *)arg);
	if (copy_from_user(&batch, (void __user *)arg, sizeof(batch)))
		return -EFAULT;
	if (batch.reserved)
		return -EINVAL;
	entries = u64_to_user_ptr(batch.entries);
	changes = kvcalloc(batch.count, sizeof(*changes), GFP_KERNEL);
	if (!changes)
		return -ENOMEM;
	for (i = 0; i < batch.count; i++) {
		struct store_entry entry;

		if (copy_from_user(&entry, &entries[i], sizeof(entry))) {
			err = -EFAULT;
			break;
		}
		if (entry.fd == STORE_CLEAN && batch.count != 1) {
			err = -EINVAL;
			break;
		}
		err = prepare_change(s, &changes[i], &seen, &entry);
		if (err)
			break;
	}
	if (!err && batch.count == 1 && changes[0].op == STORE_CLEAN)
		err = clean_shadow(file, changes[0].request);
	else if (!err)
		err = publish(file->f_path.dentry, changes, batch.count);
	for (i = 0; i < batch.count; i++) {
		if (changes[i].dropped) {
			shrink_dcache_parent(changes[i].dropped);
			dput(changes[i].dropped);
		}
		free_pins(changes[i].pins);
		put_route(changes[i].request);
		put_route(changes[i].removed);
	}
	kvfree(changes);
	return err;
}

/*
 * Image inodes live on the StoreFS superblock. The adapted EROFS code
 * reads metadata from the source superblock and data into this mapping.
 * Mark the private layout before insertion into the shared inode hash.
 */
struct store_inode {
	struct route *route;
	struct route *dir_key;
#ifdef CONFIG_QUOTA
	struct dquot __rcu *dquots[MAXQUOTAS];
#endif
	struct erofs_inode ei;
};

static struct kmem_cache *image_cache;
char storefs_image_tag;

static struct store_inode *image_inode(struct inode *inode)
{
	return container_of(EROFS_I(inode), struct store_inode, ei);
}

struct super_block *storefs_image_sb(struct inode *inode)
{
	return image_inode(inode)->route->image->sb;
}

static int image_permission(struct mnt_idmap *idmap, struct inode *inode, int mask)
{
	if (mask & MAY_WRITE)
		return -EROFS;
	return generic_permission(idmap, inode, mask);
}

static int image_setattr(struct mnt_idmap *idmap, struct dentry *d, struct iattr *attr)
{
	return -EROFS;
}

static struct file_operations image_dir_fops;
static struct inode_operations image_file_iops, image_link_iops, image_fast_link_iops;

struct inode_key {
	u64 ino;
	struct route *dir_key;
};

static int match_image(struct inode *inode, void *data)
{
	struct inode_key *key = data;

	return storefs_is_image(inode) && inode->i_ino == key->ino &&
	       image_inode(inode)->dir_key == key->dir_key;
}

static struct inode *alloc_image_inode(struct super_block *sb, struct route *r,
				       const struct inode_key *key, u64 nid)
{
	struct store_inode *si;
	struct inode *inode;

	si = alloc_inode_sb(sb, image_cache, GFP_KERNEL);
	if (!si)
		return ERR_PTR(-ENOMEM);
	inode = &si->ei.vfs_inode;
	memset(si, 0, offsetof(struct store_inode, ei.vfs_inode));
	if (inode_init_always(sb, inode)) {
		kmem_cache_free(image_cache, si);
		return ERR_PTR(-ENOMEM);
	}
	inode->i_private = &storefs_image_tag;
	inode->i_ino = key->ino;
	inode->i_blkbits = r->image->sb->s_blocksize_bits;
	inode->i_flags = S_NOQUOTA | S_NOATIME;
	si->dir_key = key->dir_key;
	si->ei.nid = nid;
	si->route = r;
	return inode;
}

static int fill_image_inode(struct inode *inode)
{
	int err = erofs_fill_inode(inode);

	if (err)
		return err;
	switch (inode->i_mode & S_IFMT) {
	case S_IFDIR:
		inode->i_fop = &image_dir_fops;
		break;
	case S_IFREG:
		inode->i_op = &image_file_iops;
		break;
	case S_IFLNK:
		inode->i_op = inode->i_link ? &image_fast_link_iops : &image_link_iops;
		break;
	default:
		return -EOPNOTSUPP;
	}
	return 0;
}

static struct inode *image_iget(struct super_block *sb, struct route *r,
				u64 nid, unsigned int type)
{
	struct inode *inode, *found;
	struct inode_key key;
	int err;

	if (nid >> IMAGE_BITS)
		return ERR_PTR(-EOVERFLOW);
	key.ino = r->image->base | nid;
	/* Files share hardlink identity. A directory alias must stay attached
	 * to its own route even if a retired dirfd outlives republication.
	 */
	key.dir_key = type == DT_DIR || type == DT_UNKNOWN ? r : NULL;
	found = ilookup5(sb, key.ino, match_image, &key);
	if (found)
		return found;

	inode = alloc_image_inode(sb, r, &key, nid);
	if (IS_ERR(inode))
		return inode;
	found = inode_insert5(inode, key.ino, match_image, NULL, &key);
	if (found != inode) {
		__destroy_inode(inode);
		kmem_cache_free(image_cache, image_inode(inode));
		return found ?: ERR_PTR(-ENOMEM);
	}

	/* Only the insertion winner owns a reference. Eviction releases it
	 * on both normal teardown and iget_failed().
	 */
	refcount_inc(&r->refs);
	err = fill_image_inode(inode);
	if (err) {
		iget_failed(inode);
		return ERR_PTR(err);
	}
	unlock_new_inode(inode);
	return inode;
}

static struct dentry *image_lookup(struct inode *dir, struct dentry *d,
				   unsigned int flags)
{
	struct route *r = image_inode(dir)->route;
	struct inode *inode;
	unsigned int type;
	u64 nid;
	int err;

	if (d->d_name.len > NAME_MAX)
		return ERR_PTR(-ENAMETOOLONG);
	/* This reference is borrowed from the parent directory inode. */
	d->d_fsdata = r;
	err = erofs_namei(dir, &d->d_name, &nid, &type);
	if (err)
		return d_splice_alias(err == -ENOENT ? NULL : ERR_PTR(err), d);
	inode = image_iget(dir->i_sb, r, nid, fs_ftype_to_dtype(type));
	return d_splice_alias(inode, d);
}

const struct inode_operations erofs_dir_iops = {
	.permission = image_permission,
	.setattr = image_setattr,
	.lookup = image_lookup,
	.getattr = erofs_getattr,
	.listxattr = erofs_listxattr,
	.get_inode_acl = erofs_get_acl,
	.fiemap = erofs_fiemap,
};

static struct dentry *root_lookup(struct inode *dir, struct dentry *d,
				  unsigned int flags)
{
	struct storefs *s = storefs_info(dir->i_sb);
	struct route *r = find_route(&s->routes, d->d_name.name, d->d_name.len);
	struct inode *source, *inode;

	if (!r) {
		struct dentry *alias = ext4_dir_inode_operations.lookup(dir, d, flags);

		/* Dropping a route without cleanup uncovers its local tree. */
		if (!IS_ERR_OR_NULL(alias) && alias->d_fsdata == &hidden)
			WRITE_ONCE(alias->d_fsdata, NULL);
		return alias;
	}
	source = d_inode(r->path.dentry);
	inode = image_iget(dir->i_sb, r, EROFS_I(source)->nid,
			   fs_umode_to_dtype(source->i_mode));
	return d_splice_alias(inode, d);
}

/* Retired directories can still acquire new children through open dirfds.
 * Let the last dput reclaim those too, including negative dentries.
 */
static int store_delete(const struct dentry *d)
{
	struct route *r = d->d_fsdata;

	return r && READ_ONCE(r->retired);
}

static const struct dentry_operations store_dops = {
	.d_delete = store_delete,
};

struct store_iter {
	struct dir_context ctx;
	struct dir_context *caller;
	struct file *file;
	struct storefs *root;
	int err;
};

/* The physical EROFS directory has different inode numbers and a
 * different parent. Emit the VFS identities for both dot entries.
 */
static bool emit_image(struct dir_context *ctx, const char *name, int len,
		       loff_t pos, u64 ino, unsigned int type)
{
	struct store_iter *it = container_of(ctx, struct store_iter, ctx);
	struct inode *dir = file_inode(it->file);

	it->caller->pos = pos;
	if (is_dot_dotdot(name, len))
		return len == 1 ? dir_emit_dot(it->file, it->caller) :
				  dir_emit_dotdot(it->file, it->caller);
	if (ino >> IMAGE_BITS) {
		it->err = -EOVERFLOW;
		return false;
	}
	ino |= image_inode(dir)->route->image->base;
	return dir_emit(it->caller, name, len, ino, type);
}

static int image_iterate(struct file *file, struct dir_context *ctx)
{
	struct store_iter it = {
		.ctx = { .actor = emit_image, .pos = ctx->pos },
		.caller = ctx, .file = file,
	};
	int err;

	err = erofs_dir_fops.iterate_shared(file, &it.ctx);
	ctx->pos = it.ctx.pos;
	return it.err ?: err;
}

/* Root cookies enumerate dots, then published names, then the ext4
 * directory. Preserve the special end cookie of the 64-bit ext4 htree.
 */
#define EXT4_START (1ULL << 31)

static loff_t backing_cookie(loff_t pos)
{
	return pos == S64_MAX ? pos : pos + EXT4_START;
}

static bool emit_local(struct dir_context *ctx, const char *name, int len,
		       loff_t pos, u64 ino, unsigned int type)
{
	struct store_iter *it = container_of(ctx, struct store_iter, ctx);

	if (is_dot_dotdot(name, len) || find_route(&it->root->routes, name, len))
		return true;
	it->caller->pos = backing_cookie(pos);
	return dir_emit(it->caller, name, len, ino, type);
}

static int root_iterate(struct file *file, struct dir_context *ctx)
{
	struct store_iter it = {
		.ctx.actor = emit_local, .caller = ctx,
		.root = storefs_info(file_inode(file)->i_sb),
	};
	struct rb_node *node;
	loff_t index = 2;
	int err;

	if (!dir_emit_dots(file, ctx) || ctx->pos == S64_MAX)
		return 0;
	if (ctx->pos < EXT4_START) {
		for (node = rb_first(&it.root->routes); node; node = rb_next(node)) {
			struct route *r = rb_entry(node, struct route, node);
			struct inode *inode = d_inode(r->path.dentry);

			if (index++ < ctx->pos)
				continue;
			if (!dir_emit(ctx, r->name, strlen(r->name),
				      r->image->base | EROFS_I(inode)->nid,
				      fs_umode_to_dtype(inode->i_mode)))
				return 0;
			ctx->pos++;
		}
		ctx->pos = EXT4_START;
	}
	it.ctx.pos = ctx->pos - EXT4_START;
	err = ext4_dir_operations.iterate_shared(file, &it.ctx);
	ctx->pos = backing_cookie(it.ctx.pos);
	return err;
}

static loff_t root_seek(struct file *file, loff_t offset, int whence)
{
	if (whence == SEEK_CUR) {
		if (check_add_overflow(file->f_pos, offset, &offset))
			return -EINVAL;
	} else if (whence != SEEK_SET) {
		return -EINVAL;
	}
	return vfs_setpos(file, offset, S64_MAX);
}

/* VFS xattr resolution is superblock-wide. Never dispatch an image inode
 * to an ext4 handler, including when security hooks pass a NULL dentry.
 */
static const struct xattr_handler *resolve_handler(const struct xattr_handler *const *p,
						   const char **name)
{
	for (; *p; p++) {
		size_t len = str_has_prefix(*name, xattr_prefix(*p));

		if (len && (*name)[len]) {
			*name += len;
			return *p;
		}
	}
	return NULL;
}

static int store_getxattr(const struct xattr_handler *h, struct dentry *d,
			  struct inode *inode, const char *name, void *value, size_t size)
{
	h = resolve_handler(storefs_is_image(inode) ? erofs_xattr_handlers :
			    ext4_xattr_handlers, &name);
	return h && h->get ? h->get(h, d, inode, name, value, size) : -EOPNOTSUPP;
}

static int store_setxattr(const struct xattr_handler *h, struct mnt_idmap *idmap,
			  struct dentry *d, struct inode *inode, const char *name,
			  const void *value, size_t size, int flags)
{
	if (storefs_is_image(inode))
		return -EROFS;
	h = resolve_handler(ext4_xattr_handlers, &name);
	return h && h->set ? h->set(h, idmap, d, inode, name, value, size, flags) :
			    -EOPNOTSUPP;
}

static const struct xattr_handler store_xattr = {
	.prefix = "",
	.get = store_getxattr,
	.set = store_setxattr,
};
static const struct xattr_handler * const store_xattrs[] = { &store_xattr, NULL };

/* Superblock callbacks may receive either inode layout. Keep the type
 * check ahead of every call that can recover an ext4 private inode.
 */
static void store_free(struct inode *inode)
{
	if (!storefs_is_image(inode))
		return ext4_sops.free_inode(inode);
	if (S_ISLNK(inode->i_mode))
		kfree(inode->i_link);
	kfree(EROFS_I(inode)->xattr_shared_xattrs);
	kmem_cache_free(image_cache, image_inode(inode));
}

static void store_destroy(struct inode *inode)
{
	if (!storefs_is_image(inode))
		ext4_sops.destroy_inode(inode);
}

static int store_drop(struct inode *inode)
{
	return storefs_is_image(inode) ? 1 : ext4_sops.drop_inode(inode);
}

static void store_evict(struct inode *inode)
{
	struct store_inode *si;

	if (!storefs_is_image(inode))
		return ext4_sops.evict_inode(inode);
	si = image_inode(inode);
#ifdef CONFIG_FS_DAX
	if (IS_DAX(inode))
		dax_delete_mapping_range(inode->i_mapping, 0, LLONG_MAX);
#endif
	truncate_inode_pages_final(&inode->i_data);
	clear_inode(inode);
	put_route(si->route);
}

static int store_write_inode(struct inode *inode, struct writeback_control *wbc)
{
	return storefs_is_image(inode) ? 0 : ext4_sops.write_inode(inode, wbc);
}

static void store_dirty_inode(struct inode *inode, int flags)
{
	if (!storefs_is_image(inode))
		ext4_sops.dirty_inode(inode, flags);
}

static int store_statfs(struct dentry *d, struct kstatfs *stat)
{
	return ext4_sops.statfs(storefs_is_image(d_inode(d)) ? d->d_sb->s_root : d, stat);
}

#ifdef CONFIG_QUOTA
static struct dquot __rcu **store_get_dquots(struct inode *inode)
{
	if (storefs_is_image(inode))
		return image_inode(inode)->dquots;
	return ext4_sops.get_dquots(inode);
}
#endif

static void store_put_super(struct super_block *sb)
{
	struct storefs *s = storefs_info(sb);
	struct route *r, *tmp;

	rbtree_postorder_for_each_entry_safe(r, tmp, &s->routes, node) {
		put_route(r->fallback);
		put_route(r);
	}
	ext4_sops.put_super(sb);
}

static struct super_operations store_sops;
static struct inode_operations root_iops;
static struct file_operations root_fops;

static void image_ctor(void *ptr)
{
	struct store_inode *si = ptr;

	inode_init_once(&si->ei.vfs_inode);
}

int storefs_init(void)
{
	image_cache = kmem_cache_create("storefs_inode_cache", sizeof(struct store_inode),
					0, SLAB_RECLAIM_ACCOUNT | SLAB_ACCOUNT, image_ctor);
	if (!image_cache)
		return -ENOMEM;

	store_sops = ext4_sops;
	store_sops.free_inode = store_free;
	store_sops.destroy_inode = store_destroy;
	store_sops.drop_inode = store_drop;
	store_sops.evict_inode = store_evict;
	store_sops.write_inode = store_write_inode;
	store_sops.dirty_inode = store_dirty_inode;
	store_sops.statfs = store_statfs;
	store_sops.put_super = store_put_super;
#ifdef CONFIG_QUOTA
	store_sops.get_dquots = store_get_dquots;
#endif

	root_iops = ext4_dir_inode_operations;
	root_iops.lookup = root_lookup;
	root_fops = ext4_dir_operations;
	root_fops.iterate_shared = root_iterate;
	root_fops.llseek = root_seek;
	root_fops.unlocked_ioctl = store_ioctl;

	image_file_iops = erofs_generic_iops;
	image_link_iops = erofs_symlink_iops;
	image_fast_link_iops = erofs_fast_symlink_iops;
	image_file_iops.permission = image_permission;
	image_file_iops.setattr = image_setattr;
	image_link_iops.permission = image_permission;
	image_link_iops.setattr = image_setattr;
	image_fast_link_iops.permission = image_permission;
	image_fast_link_iops.setattr = image_setattr;
	image_dir_fops = erofs_dir_fops;
	image_dir_fops.iterate_shared = image_iterate;
	return 0;
}

void storefs_exit(void)
{
	rcu_barrier();
	kmem_cache_destroy(image_cache);
}

int storefs_setup(struct super_block *sb)
{
	struct storefs *s = storefs_info(sb);
	struct inode *root = d_inode(sb->s_root);

	if (IS_ENCRYPTED(root) || IS_CASEFOLDED(root))
		return -EOPNOTSUPP;
	mutex_init(&s->images_lock);
	mutex_init(&s->pins_lock);
	sb->s_op = &store_sops;
	sb->s_export_op = NULL;
	sb->s_xattr = store_xattrs;
	/* The ext4 mount path created the root with storefs_root_dops.
	 * Only descendants need the retired-route deletion policy.
	 */
	set_default_d_op(sb, &store_dops);
	root->i_op = &root_iops;
	root->i_fop = &root_fops;
	return 0;
}
