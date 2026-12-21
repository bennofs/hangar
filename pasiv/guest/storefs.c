// SPDX-License-Identifier: GPL-2.0
/* A writable store with replaceable, immutable top-level subtrees. */
#include <linux/backing-file.h>
#include <linux/capability.h>
#include <linux/fs_context.h>
#include <linux/fs_stack.h>
#include <linux/magic.h>
#include <linux/module.h>
#include <linux/mount.h>
#include <linux/namei.h>
#include <linux/posix_acl.h>
#include <linux/posix_acl_xattr.h>
#include <linux/rbtree.h>
#include <linux/xattr.h>
#include <linux/slab.h>
#include <linux/statfs.h>

struct store_batch {
	__aligned_u64 entries;
	__u32 count, reserved;
};

struct store_entry {
	__s32 fd;
	__u32 reserved;
	char name[NAME_MAX + 1];
};

#define STORE_UPDATE _IOW(0xb7, 2, struct store_batch)
#define STORE_REMOVE (-1)
#define STORE_ASSERT_EROFS (-2)

struct inode_set {
	spinlock_t lock;
	struct list_head inodes;
};

static void init_inode_set(struct inode_set *set)
{
	spin_lock_init(&set->lock);
	INIT_LIST_HEAD(&set->inodes);
}

struct store {
	struct inode_set local;
	struct mutex prune_lock;
	struct rw_semaphore instantiate;
	struct workqueue_struct *release_wq;
	struct path backing;
	const struct cred *cred;
	struct timespec64 published;
	unsigned int routed_dirs;
	struct mutex ids_lock;
	struct rb_root ids;
	u64 next_id;
	struct rb_root routes; /* serialized by the root inode's i_rwsem */
	struct rcu_head rcu;
	u64 epoch;
};

/* Equivalent replacements share a lifetime. A name reused after removal
 * gets a new one, even if it is published from the very same mount.
 */
struct lifetime {
	refcount_t refs;
	struct inode_set set;
	struct rb_root names;
	bool promoted;
	u64 born, removed;
};

/* Names survive equivalent refreshes, physical keys only survive as
 * long as their route. Neither index holds a lower inode or mount ref.
 */
struct logical_name {
	struct rb_node node;
	u64 parent, id;
	unsigned int len;
	char name[];
};

static void put_lifetime(struct lifetime *life)
{
	struct logical_name *name, *tmp;

	if (!life || !refcount_dec_and_test(&life->refs))
		return;
	rbtree_postorder_for_each_entry_safe(name, tmp, &life->names, node)
		kfree(name);
	kfree(life);
}

static void unlink_aliases(struct inode_set *set, bool local);

/* An inode retains its original immutable backing generation. */
struct route {
	struct rb_node node;
	struct path path;
	refcount_t refs;
	struct lifetime *life;
	struct store *store;
	struct list_head ids;
	bool retired;
	char name[];
};

struct physical_id {
	struct rb_node node;
	struct list_head member;
	struct route *route;
	u64 ino, id;
};

static int compare_id(const void *key, const struct rb_node *node)
{
	const struct physical_id *a = key, *b = rb_entry(node, struct physical_id, node);
	struct super_block *x = a->route->path.dentry->d_sb, *y = b->route->path.dentry->d_sb;

	if (x != y)
		return x < y ? -1 : 1;
	return a->ino < b->ino ? -1 : a->ino > b->ino;
}

static bool id_less(struct rb_node *a, const struct rb_node *b)
{
	return compare_id(rb_entry(a, struct physical_id, node), b) < 0;
}

/* Readdir and lookup use exactly the same identity, including when a
 * hardlink is first seen through another top-level name. Removed routes
 * cannot donate an identity to a subsequent publication.
 */
static u64 route_ino(struct route *r, u64 parent, const char *name, int len, u64 ino)
{
	struct store *s = r->store;
	struct physical_id key = { .route = r, .ino = ino }, *entry = NULL;
	struct rb_node **slot = &r->life->names.rb_node, *prev = NULL, *node;
	struct logical_name *logical = NULL;
	u64 id = 0;

	guard(mutex)(&s->ids_lock);
	rb_for_each(node, &key, &s->ids, compare_id) {
		struct physical_id *other = rb_entry(node, struct physical_id, node);

		if (other->route == r)
			entry = other;
		if (other->route->life == r->life ||
		    (!READ_ONCE(other->route->life->removed) && !READ_ONCE(r->life->removed)))
			id = other->id;
	}
	while (*slot) {
		struct logical_name *item = rb_entry(*slot, struct logical_name, node);
		int cmp = parent != item->parent ? (parent < item->parent ? -1 : 1) :
			len != item->len ? len - (int)item->len : memcmp(name, item->name, len);

		if (!cmp) {
			logical = item;
			/* A physical hardlink already exposed by this generation
			 * takes precedence if a refresh changed the link topology.
			 */
			if (!id)
				id = item->id;
			break;
		}
		prev = *slot;
		slot = cmp < 0 ? &prev->rb_left : &prev->rb_right;
	}
	if (!id)
		id = ++s->next_id;
	if (!logical) {
		logical = kmalloc(struct_size(logical, name, len), GFP_NOFS);
		if (!logical)
			return 0;
		logical->parent = parent;
		logical->id = id;
		logical->len = len;
		memcpy(logical->name, name, len);
		rb_link_node(&logical->node, prev, slot);
		rb_insert_color(&logical->node, &r->life->names);
	}
	if (!entry) {
		entry = kmemdup(&key, sizeof(key), GFP_NOFS);
		if (!entry)
			return 0;
		entry->id = id;
		list_add(&entry->member, &r->ids);
		rb_add(&entry->node, &s->ids, id_less);
	}
	return id;
}

static void put_route(struct route *r)
{
	if (r && refcount_dec_and_test(&r->refs)) {
		struct physical_id *entry, *tmp;

		if (r->store) {
			mutex_lock(&r->store->ids_lock);
			list_for_each_entry_safe(entry, tmp, &r->ids, member) {
				rb_erase(&entry->node, &r->store->ids);
				kfree(entry);
			}
			mutex_unlock(&r->store->ids_lock);
		}
		path_put(&r->path);
		put_lifetime(r->life);
		kfree(r);
	}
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

static bool route_less(struct rb_node *a, const struct rb_node *b)
{
	return strcmp(rb_entry(a, struct route, node)->name,
		      rb_entry(b, struct route, node)->name) < 0;
}

struct change {
	struct route *next, *old;
	struct dentry *dropped;
	int op;
};

static int prepare_change(struct change *change, struct rb_root *seen,
			  const struct store_entry *entry)
{
	size_t len = strnlen(entry->name, sizeof(entry->name));
	struct route *r;
	struct qstr name = QSTR_INIT(entry->name, len);
	struct dentry *child;

	if (entry->reserved || !len || len > NAME_MAX || is_dot_dotdot(entry->name, len) ||
	    strchr(entry->name, '/') || entry->fd < STORE_ASSERT_EROFS ||
	    find_route(seen, entry->name, len))
		return -EINVAL;
	r = kzalloc(struct_size(r, name, len + 1), GFP_KERNEL);
	if (!r)
		return -ENOMEM;
	memcpy(r->name, entry->name, len);
	refcount_set(&r->refs, 1);
	change->next = r;
	change->op = entry->fd;
	rb_add(&r->node, seen, route_less);
	if (entry->fd < 0)
		return 0;

	r->life = kzalloc(sizeof(*r->life), GFP_KERNEL);
	if (!r->life)
		return -ENOMEM;
	refcount_set(&r->life->refs, 1);
	init_inode_set(&r->life->set);

	struct file *src __free(fput) = fget_raw(entry->fd);
	if (!src)
		return -EBADF;
	const struct path *path = &src->f_path;

	if (!d_is_dir(path->dentry))
		return -ENOTDIR;
	if (path->mnt->mnt_sb->s_stack_depth || is_idmapped_mnt(path->mnt))
		return -EINVAL;
	child = lookup_one_positive_unlocked(&nop_mnt_idmap, &name, path->dentry);
	if (IS_ERR(child))
		return PTR_ERR(child);
	r->path.dentry = child;
	r->path.mnt = mntget(path->mnt);
	return 0;
}

static void retire_aliases(struct route *r);

static int publish(struct dentry *root, struct change *changes, u32 count)
{
	struct store *s = root->d_sb->s_fs_info;
	bool changed = false;
	u32 i;

	/* No user faults, lower lookups or allocation under the publication lock. */
	inode_lock(d_inode(root));
	for (i = 0; i < count; i++) {
		struct change *c = &changes[i];
		const char *name = c->next->name;
		struct route *old = find_route(&s->routes, name, strlen(name));

		if (c->op == STORE_ASSERT_EROFS &&
		    (!old || old->path.mnt->mnt_sb->s_magic != EROFS_SUPER_MAGIC_V1)) {
			inode_unlock(d_inode(root));
			return -ENOENT;
		}
	}
	for (i = 0; i < count; i++) {
		struct change *c = &changes[i];
		struct route *r = c->next;
		struct qstr name = QSTR_INIT(r->name, strlen(r->name));
		struct route *old = find_route(&s->routes, r->name, name.len);
		struct dentry *cached;

		if (c->op == STORE_ASSERT_EROFS ||
		    (c->op == STORE_REMOVE && !old) ||
		    (old && path_equal(&old->path, &r->path)))
			continue;

		changed = true;
		/* Hide the previous generation from name lookup. Keep a replaced
		 * directory hashed for getcwd and /proc until logical removal.
		 */
		name.hash = full_name_hash(root, name.name, name.len);
		cached = d_lookup(root, &name);
		if (cached) {
			if (c->op >= 0 && d_really_is_positive(cached)) {
				spin_lock(&cached->d_lock);
				WRITE_ONCE(cached->d_time, 1);
				cached->d_flags |= DCACHE_DONTCACHE;
				spin_unlock(&cached->d_lock);
				if (!old)
					r->life->promoted = true;
			} else {
				d_drop(cached);
			}
			c->dropped = cached;
		}
		if (old) {
			s->routed_dirs -= d_is_dir(old->path.dentry);
			rb_erase(&old->node, &s->routes);
			c->old = old;
		}
		if (c->op >= 0) {
			if (old) {
				put_lifetime(r->life);
				r->life = old->life;
				refcount_inc(&r->life->refs);
			} else {
				r->life->born = s->epoch + 1;
			}
			s->routed_dirs += d_is_dir(r->path.dentry);
			r->store = s;
			INIT_LIST_HEAD(&r->ids);
			rb_add(&r->node, &s->routes, route_less);
			c->next = NULL;
		}
	}
	if (!changed) {
		inode_unlock(d_inode(root));
		return 0;
	}

	/* Drain cold lookups before unhashing descendants. Cached hits can
	 * finish on the old tree. Misses cannot repopulate it or observe a
	 * partial batch, and root misses already wait on the root i_rwsem.
	 */
	down_write(&s->instantiate);
	for (i = 0; i < count; i++) {
		struct route *old = changes[i].old;

		if (!old)
			continue;
		WRITE_ONCE(old->retired, true);
		retire_aliases(old);
		if (changes[i].op == STORE_REMOVE) {
			unlink_aliases(&old->life->set, false);
			WRITE_ONCE(old->life->removed, s->epoch + 1);
		}
	}
	s->published = inode_set_ctime_current(d_inode(root));
	inode_set_mtime_to_ts(d_inode(root), s->published);
	smp_store_release(&s->epoch, s->epoch + 1);
	up_write(&s->instantiate);
	inode_unlock(d_inode(root));
	return 0;
}

static long store_ioctl(struct file *file, unsigned int cmd, unsigned long arg)
{
	struct store *s = file_inode(file)->i_sb->s_fs_info;
	bool prune_local = false;
	struct store_batch batch;
	struct store_entry __user *entries;
	struct change *changes;
	struct rb_root seen = RB_ROOT;
	u32 i;
	int err = 0;

	if (cmd != STORE_UPDATE || !IS_ROOT(file->f_path.dentry))
		return -ENOTTY;
	if (!capable(CAP_SYS_ADMIN))
		return -EPERM;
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
		err = prepare_change(&changes[i], &seen, &entry);
		if (err)
			break;
	}
	if (!err)
		err = publish(file->f_path.dentry, changes, batch.count);
	for (i = 0; i < batch.count; i++) {
		/* Prune outside the root lock. Active descendants are discarded
		 * on their final dput, even if a lookup raced retirement.
		 */
		if (changes[i].dropped) {
			shrink_dcache_parent(changes[i].dropped);
			dput(changes[i].dropped);
		}
		if (changes[i].old)
			prune_local |= changes[i].old->life->promoted;
		put_route(changes[i].next);
		put_route(changes[i].old);
	}
	/* The publisher removes hidden writable copies directly on ext4
	 * before retiring the corresponding routes. Mirror those unlinks
	 * once per batch, including aliases beneath old working directories.
	 */
	if (prune_local) {
		mutex_lock(&s->prune_lock);
		unlink_aliases(&s->local, true);
		mutex_unlock(&s->prune_lock);
	}
	kvfree(changes);
	return err;
}

struct store_inode {
	struct inode *lower;
	/* ->get_link(NULL, ...) needs the exact lower alias for LSM audit. */
	struct dentry *symlink;
	struct route *route;
	struct inode *upper;
	struct list_head member;
	struct rcu_work release;
	u64 link_epoch;
	unsigned int links;
	bool all_local;
};

/* The publisher excludes insertion with instantiate. Mark existing
 * aliases, including negative children pinned across shrink_dcache_parent.
 * Lookups that finish later see retired before splicing their dentry.
 */
static void retire_aliases(struct route *r)
{
	struct inode_set *set = &r->life->set;
	struct store_inode *si;
	struct dentry *d, *child;

	spin_lock(&set->lock);
	list_for_each_entry(si, &set->inodes, member) {
		if (si->route != r)
			continue;
		spin_lock(&si->upper->i_lock);
		hlist_for_each_entry(d, &si->upper->i_dentry, d_u.d_alias) {
			spin_lock(&d->d_lock);
			d->d_flags |= DCACHE_DONTCACHE;
			hlist_for_each_entry(child, &d->d_children, d_sib) {
				if (d_inode_rcu(child))
					continue;
				spin_lock_nested(&child->d_lock, DENTRY_D_LOCK_NESTED);
				child->d_flags |= DCACHE_DONTCACHE;
				spin_unlock(&child->d_lock);
			}
			spin_unlock(&d->d_lock);
		}
		spin_unlock(&si->upper->i_lock);
	}
	spin_unlock(&set->lock);
}

/* shrink_dcache_parent only prunes idle dentries. Unhash every positive
 * alias, including those held by cwd, O_PATH and older generations. The
 * set lock keeps the inode alive through store_destroy_inode.
 */
static void unlink_aliases(struct inode_set *set, bool local)
{
	struct store_inode *si;
	struct dentry *d;
	LIST_HEAD(pending);

	spin_lock(&set->lock);
	list_splice_init(&set->inodes, &pending);
	while (!list_empty(&pending)) {
		si = list_first_entry(&pending, struct store_inode, member);
		if (local)
			list_move(&si->member, &set->inodes);
		else
			list_del_init(&si->member);
		spin_lock(&si->upper->i_lock);
		hlist_for_each_entry(d, &si->upper->i_dentry, d_u.d_alias) {
			if (!local || (!IS_ROOT(d) && d_unlinked(d->d_fsdata)))
				d_drop(d);
		}
		spin_unlock(&si->upper->i_lock);
		spin_unlock(&set->lock);
		cond_resched();
		spin_lock(&set->lock);
	}
	spin_unlock(&set->lock);
}

static bool removed(struct store *s, struct route *r)
{
	u64 epoch, death;

	if (!r)
		return false;
	epoch = smp_load_acquire(&s->epoch);
	death = READ_ONCE(r->life->removed);
	return death && death <= epoch;
}

static struct store_inode *info(const struct inode *inode)
{
	return inode->i_private;
}

static struct path real_path(struct dentry *d)
{
	struct store *s = d->d_sb->s_fs_info;
	struct route *r = info(d_inode(d))->route;

	return (struct path) {
		.mnt = r ? r->path.mnt : s->backing.mnt,
		.dentry = d->d_fsdata,
	};
}

static int store_permission(struct mnt_idmap *idmap, struct inode *inode, int mask)
{
	/* Forward MAY_NOT_BLOCK too. The lower filesystem decides whether
	 * checking permissions (including ACLs) requires a blocking retry.
	 * Search permission still applies to fchdir, "." and "..".
	 */
	struct store_inode *si = info(inode);
	umode_t mode = inode->i_mode;

	if (unlikely(mask & (MAY_WRITE | MAY_APPEND)) && si->route)
		return S_ISDIR(mode) && removed(si->route->store, si->route) ?
			-ENOENT : -EROFS;
	if (!S_ISDIR(mode) &&
	    (((S_ISBLK(mode) || S_ISCHR(mode)) && (mask & MAY_OPEN)) ||
	     (S_ISREG(mode) && (mask & MAY_EXEC)))) {
		struct store *s = inode->i_sb->s_fs_info;
		struct vfsmount *mnt = si->route ? si->route->path.mnt : s->backing.mnt;

		if (S_ISREG(mode)) {
			if ((mnt->mnt_flags & MNT_NOEXEC) || (mnt->mnt_sb->s_iflags & SB_I_NOEXEC))
				return -EACCES;
		} else if ((mnt->mnt_flags & MNT_NODEV) || (mnt->mnt_sb->s_iflags & SB_I_NODEV)) {
			return -EACCES;
		}
	}
	return inode_permission(&nop_mnt_idmap, si->lower, mask);
}

/* A lower inode can have names in several routes, including ones never
 * looked up through storefs. Dcache aliases cannot tell us their count.
 * Walk only for multiply linked files, without following symlinks or
 * recursing on the kernel stack. Stop once all lower links are found.
 */
struct link_scan {
	struct dir_context ctx;
	struct route *route;
	u64 ino, parent;
	unsigned int remaining;
	int len;
	char name[NAME_MAX];
};

static bool count_link(struct dir_context *ctx, const char *name, int len,
		       loff_t pos, u64 ino, unsigned int type)
{
	struct link_scan *scan = container_of(ctx, struct link_scan, ctx);

	if (scan->len || !scan->remaining)
		return false;
	if (is_dot_dotdot(name, len))
		return true;
	if (ino == scan->ino) {
		/* Record even the aliases that have not yet been looked up.
		 * They can be the first name observed after a refresh.
		 */
		if (!route_ino(scan->route, scan->parent, name, len, ino)) {
			scan->len = -ENOMEM;
			return false;
		}
		scan->remaining--;
	} else if (type == DT_DIR || type == DT_UNKNOWN) {
		if (len > NAME_MAX) {
			scan->len = -EIO;
			return false;
		}
		memcpy(scan->name, name, len);
		scan->len = len;
	}
	return true;
}

struct scan_dir {
	struct scan_dir *parent;
	struct file *file;
	u64 id;
};

static struct scan_dir *open_scan_dir(const struct path *path, struct scan_dir *parent)
{
	struct scan_dir *dir = kmalloc(sizeof(*dir), GFP_KERNEL);

	if (!dir)
		return ERR_PTR(-ENOMEM);
	dir->file = dentry_open_nonotify(path, O_RDONLY | O_DIRECTORY, current_cred());
	if (IS_ERR(dir->file)) {
		int err = PTR_ERR(dir->file);

		kfree(dir);
		return ERR_PTR(err);
	}
	dir->parent = parent;
	return dir;
}

static struct scan_dir *close_scan_dir(struct scan_dir *dir)
{
	struct scan_dir *parent = dir->parent;

	__fput_sync(dir->file);
	kfree(dir);
	return parent;
}

static int scan_links(struct link_scan *scan, struct route *r)
{
	const struct path *root = &r->path;
	u64 parent = d_inode(r->store->backing.dentry)->i_ino;
	u64 ino = d_inode(root->dentry)->i_ino, id;
	struct scan_dir *dir, *next;
	int err = 0;

	if (!d_is_dir(root->dentry) && ino != scan->ino)
		return 0;
	id = route_ino(r, parent, r->name, strlen(r->name), ino);
	if (!id)
		return -ENOMEM;
	if (!d_is_dir(root->dentry)) {
		scan->remaining--;
		return 0;
	}
	dir = open_scan_dir(root, NULL);
	if (IS_ERR(dir))
		return PTR_ERR(dir);
	dir->id = id;
	scan->route = r;
	while (dir && scan->remaining) {
		struct path path = { .mnt = root->mnt };
		struct qstr name;

		scan->len = 0;
		scan->parent = dir->id;
		err = iterate_dir(dir->file, &scan->ctx);
		if (err < 0 || !scan->remaining)
			break;
		if (scan->len < 0) {
			err = scan->len;
			break;
		}
		if (!scan->len) {
			dir = close_scan_dir(dir);
			continue;
		}
		name = (struct qstr)QSTR_INIT(scan->name, scan->len);
		path.dentry = lookup_noperm_positive_unlocked(&name, dir->file->f_path.dentry);
		if (IS_ERR(path.dentry)) {
			err = PTR_ERR(path.dentry);
			break;
		}
		next = d_is_dir(path.dentry) ? open_scan_dir(&path, dir) : dir;
		if (next != dir && !IS_ERR(next)) {
			next->id = route_ino(r, dir->id, scan->name, scan->len,
					     d_inode(path.dentry)->i_ino);
			if (!next->id) {
				close_scan_dir(next);
				next = ERR_PTR(-ENOMEM);
			}
		}
		dput(path.dentry);
		if (IS_ERR(next)) {
			err = PTR_ERR(next);
			break;
		}
		dir = next;
	}
	while (dir)
		dir = close_scan_dir(dir);
	return err;
}

static int visible_links(struct inode *inode, struct kstat *stat)
{
	struct store *s = inode->i_sb->s_fs_info;
	struct store_inode *si = info(inode);
	struct lifetime *life = si->route->life;
	struct inode *root = d_inode(inode->i_sb->s_root);
	struct link_scan scan = {
		.ctx.actor = count_link, .ino = si->lower->i_ino, .remaining = stat->nlink,
	};
	struct rb_node *node;
	int err;

	/* Readers in the same publication epoch compute identical counts.
	 * Publish the count before its epoch to keep warm stats lockless.
	 */
	if (READ_ONCE(si->all_local)) {
		if (removed(s, si->route))
			stat->nlink = 0;
		return 0;
	}
	if (smp_load_acquire(&si->link_epoch) == smp_load_acquire(&s->epoch)) {
		stat->nlink = READ_ONCE(si->links);
		return 0;
	}
	/* The original subtree is immutable and usually contains all links.
	 * Do this walk before taking the route tree lock.
	 * Only this internal metadata walk uses the store mount credentials.
	 * The caller already passed vfs_getattr on the actual lower path.
	 */
	guard(override_creds)(s->cred);
	err = scan_links(&scan, si->route);
	if (err)
		return err;
	if (!scan.remaining) {
		WRITE_ONCE(si->all_local, true);
		if (removed(s, si->route))
			stat->nlink = 0;
		return 0;
	}
	inode_lock_shared(root);
	stat->nlink = life->removed ? 0 : stat->nlink - scan.remaining;
	for (node = rb_first(&s->routes); !err && scan.remaining && node; node = rb_next(node)) {
		struct route *r = rb_entry(node, struct route, node);
		unsigned int before = scan.remaining;

		if (r->life == life || r->path.mnt->mnt_sb != si->lower->i_sb ||
		    (life->removed && r->life->born > life->removed))
			continue;
		err = scan_links(&scan, r);
		stat->nlink += before - scan.remaining;
	}
	if (!err) {
		WRITE_ONCE(si->links, stat->nlink);
		smp_store_release(&si->link_epoch, s->epoch);
	}
	inode_unlock_shared(root);
	return err;
}

struct root_count {
	struct dir_context ctx;
	struct store *s;
	unsigned int dirs;
	int err;
};

static bool count_dirs(struct dir_context *ctx, const char *name, int len,
		       loff_t pos, u64 ino, unsigned int type)
{
	struct root_count *count = container_of(ctx, struct root_count, ctx);

	if (is_dot_dotdot(name, len) || find_route(&count->s->routes, name, len))
		return true;
	if (type == DT_UNKNOWN) {
		struct qstr key = QSTR_INIT(name, len);
		struct dentry *d = lookup_noperm(&key, count->s->backing.dentry);

		if (IS_ERR(d)) {
			count->err = PTR_ERR(d);
			return false;
		}
		type = d_is_dir(d) ? DT_DIR : DT_REG;
		dput(d);
	}
	count->dirs += type == DT_DIR;
	return true;
}

/* ext4 reports one for large directories. If there can be shadowed
 * directories, count only the visible backing entries. The common empty
 * backing case is constant time regardless of the number of routes.
 */
static int root_attrs(struct store *s, struct kstat *stat)
{
	struct root_count count = { .ctx.actor = count_dirs, .s = s };

	if (!RB_EMPTY_ROOT(&s->routes) && stat->nlink > 0) {
		if (stat->nlink != 2) {
			struct scan_dir *dir;
			int err;

			guard(override_creds)(s->cred);
			dir = open_scan_dir(&s->backing, NULL);
			if (IS_ERR(dir))
				return PTR_ERR(dir);
			err = iterate_dir(dir->file, &count.ctx);
			close_scan_dir(dir);
			if (err || count.err)
				return err ?: count.err;
		}
		stat->nlink = 2 + count.dirs + s->routed_dirs;
		if (stat->nlink > 65000)
			stat->nlink = 1;
	}
	if (timespec64_compare(&stat->ctime, &s->published) < 0)
		stat->ctime = s->published;
	if (timespec64_compare(&stat->mtime, &s->published) < 0)
		stat->mtime = s->published;
	return 0;
}

static int store_getattr(struct mnt_idmap *idmap, const struct path *path,
			 struct kstat *stat, u32 mask, unsigned int flags)
{
	struct path lower = real_path(path->dentry);
	struct inode *inode = d_inode(path->dentry);
	bool root = IS_ROOT(path->dentry);
	int err;

	if (root)
		inode_lock_shared(inode);
	err = vfs_getattr(&lower, stat, mask, flags);
	if (root) {
		if (!err)
			err = root_attrs(inode->i_sb->s_fs_info, stat);
		inode_unlock_shared(inode);
	}

	if (!err) {
		if (info(inode)->route && !S_ISDIR(inode->i_mode) && stat->nlink > 1)
			err = visible_links(inode, stat);
		else if (removed(inode->i_sb->s_fs_info, info(inode)->route))
			stat->nlink = 0;
		stat->ino = inode->i_ino;
		stat->dev = inode->i_sb->s_dev;
	}
	return err;
}

extern const char *pasiv_get_link_rcu(struct dentry *, struct delayed_call *) __weak;

static const char *store_get_link(struct dentry *d, struct inode *inode,
				  struct delayed_call *done)
{
	struct inode *lower = info(inode)->lower;

	if (d)
		return vfs_get_link(d->d_fsdata, done);
	/* vfs_get_link's lower security_inode_readlink may sleep. */
	if (IS_ENABLED(CONFIG_SECURITY)) {
		if (!pasiv_get_link_rcu)
			return ERR_PTR(-ECHILD);
		return pasiv_get_link_rcu(info(inode)->symlink, done);
	}
	return lower->i_op->get_link(NULL, lower, done);
}

static void refresh(struct inode *inode)
{
	struct inode *lower = info(inode)->lower;
	struct store *s = inode->i_sb->s_fs_info;
	struct route *r = info(inode)->route;
	struct vfsmount *mnt = r ? r->path.mnt : s->backing.mnt;

	fsstack_copy_attr_all(inode, lower);
	if (S_ISREG(lower->i_mode) && (mnt->mnt_flags & MNT_NOSUID))
		inode->i_mode &= ~(S_ISUID | S_ISGID);
	fsstack_copy_inode_size(inode, lower);
}

static int store_setattr(struct mnt_idmap *idmap, struct dentry *d, struct iattr *attr)
{
	struct path path = real_path(d);
	struct inode *lower = d_inode(path.dentry);
	struct iattr copy = *attr;
	int err;

	if (info(d_inode(d))->route)
		return -EROFS;
	err = setattr_prepare(idmap, d, attr);
	if (err)
		return err;
	err = mnt_want_write(path.mnt);
	if (err)
		return err;
	if (copy.ia_valid & ATTR_FILE) {
		if (special_file(lower->i_mode))
			copy.ia_valid &= ~ATTR_FILE;
		else
			copy.ia_file = attr->ia_file->private_data;
	}
	inode_lock(lower);
	err = notify_change(&nop_mnt_idmap, path.dentry, &copy, NULL);
	refresh(d_inode(d));
	inode_unlock(lower);
	mnt_drop_write(path.mnt);
	return err;
}

static ssize_t store_listxattr(struct dentry *d, char *list, size_t size)
{
	return vfs_listxattr(d->d_fsdata, list, size);
}

static int store_getxattr(const struct xattr_handler *handler, struct dentry *d,
			  struct inode *inode, const char *name, void *value, size_t size)
{
	struct path path = real_path(d);

	if ((path.mnt->mnt_flags & MNT_NOSUID) && !strcmp(name, XATTR_NAME_CAPS))
		return -ENODATA;
	return vfs_getxattr(&nop_mnt_idmap, path.dentry, name, value, size);
}

static int store_setxattr(const struct xattr_handler *handler, struct mnt_idmap *idmap,
			  struct dentry *d, struct inode *inode, const char *name,
			  const void *value, size_t size, int flags)
{
	struct path path = real_path(d);
	int err;

	if (info(inode)->route)
		return -EROFS;
	err = mnt_want_write(path.mnt);
	if (err)
		return err;
	if (value)
		err = vfs_setxattr(&nop_mnt_idmap, path.dentry, name, value, size, flags);
	else
		err = vfs_removexattr(&nop_mnt_idmap, path.dentry, name);
	refresh(inode);
	mnt_drop_write(path.mnt);
	return err;
}

static const struct xattr_handler store_xattr = {
	.prefix = "",
	.get = store_getxattr,
	.set = store_setxattr,
};

static const struct xattr_handler * const store_xattrs[] = { &store_xattr, NULL };

static struct posix_acl *store_get_inode_acl(struct inode *inode, int type, bool rcu)
{
	struct inode *lower = info(inode)->lower;

	return rcu ? get_cached_acl_rcu(lower, type) : get_inode_acl(lower, type);
}

static struct posix_acl *store_get_acl(struct mnt_idmap *idmap, struct dentry *d, int type)
{
	return vfs_get_acl(&nop_mnt_idmap, d->d_fsdata, posix_acl_xattr_name(type));
}

static int store_set_acl(struct mnt_idmap *idmap, struct dentry *d,
			 struct posix_acl *acl, int type)
{
	struct path path = real_path(d);
	const char *name = posix_acl_xattr_name(type);
	int err;

	if (info(d_inode(d))->route)
		return -EROFS;
	err = mnt_want_write(path.mnt);
	if (err)
		return err;
	err = acl ? vfs_set_acl(&nop_mnt_idmap, path.dentry, name, acl) :
		    vfs_remove_acl(&nop_mnt_idmap, path.dentry, name);
	refresh(d_inode(d));
	mnt_drop_write(path.mnt);
	return err;
}

static const struct inode_operations store_dir_iops;
static const struct file_operations store_dir_fops, store_file_fops;
static const struct inode_operations store_file_iops = {
	.permission = store_permission,
	.get_inode_acl = store_get_inode_acl,
	.get_acl = store_get_acl,
	.set_acl = store_set_acl,
	.getattr = store_getattr,
	.listxattr = store_listxattr,
	.setattr = store_setattr,
};
static const struct inode_operations store_link_iops = {
	.get_link = store_get_link,
	.getattr = store_getattr,
	.listxattr = store_listxattr,
	.setattr = store_setattr,
};

static int same_inode(struct inode *inode, void *data)
{
	struct store_inode *key = data;

	return info(inode)->lower == key->lower && info(inode)->route == key->route &&
		info(inode)->symlink == key->symlink;
}

static int init_inode_key(struct inode *inode, void *data)
{
	struct store_inode *key = data;

	inode->i_private = kmemdup(key, sizeof(*key), GFP_ATOMIC);
	if (!inode->i_private)
		return -ENOMEM;
	ihold(key->lower);
	dget(key->symlink);
	if (key->route)
		refcount_inc(&key->route->refs);
	return 0;
}

/* RCU pathwalk may still be inside lower ->permission after the last
 * dput. Keep the inode, its private data and the mount together through
 * a grace period. iput and mntput may sleep.
 */
static void release_inode(struct work_struct *work)
{
	struct store_inode *si = container_of(to_rcu_work(work), struct store_inode, release);

	dput(si->symlink);
	iput(si->lower);
	put_route(si->route);
	kfree(si);
}

static void store_destroy_inode(struct inode *inode)
{
	struct store_inode *si = info(inode);
	struct store *s = inode->i_sb->s_fs_info;
	struct inode_set *set;

	if (!si)
		return;
	set = si->route ? &si->route->life->set : &s->local;
	spin_lock(&set->lock);
	list_del_init(&si->member);
	spin_unlock(&set->lock);
	INIT_RCU_WORK(&si->release, release_inode);
	queue_rcu_work(s->release_wq, &si->release);
}

static struct inode *store_iget(struct super_block *sb, struct dentry *d,
				struct route *r, u64 ino)
{
	struct store_inode key = { .lower = d_inode(d), .route = r };
	struct inode *inode;

	if (d_is_symlink(d))
		key.symlink = d;
	inode = iget5_locked(sb, ino, same_inode, init_inode_key, &key);
	if (!inode)
		return ERR_PTR(-ENOMEM);
	if (inode_state_read_once(inode) & I_NEW) {
		struct store *s = sb->s_fs_info;
		struct inode_set *set = r ? &r->life->set : &s->local;

		info(inode)->upper = inode;
		spin_lock(&set->lock);
		list_add(&info(inode)->member, &set->inodes);
		spin_unlock(&set->lock);
		inode->i_ino = ino;
#ifdef CONFIG_FS_POSIX_ACL
		inode->i_acl = inode->i_default_acl = ACL_DONT_CACHE;
#endif
		refresh(inode);
		if (S_ISDIR(inode->i_mode)) {
			inode->i_op = &store_dir_iops;
			inode->i_fop = &store_dir_fops;
		} else if (S_ISLNK(inode->i_mode)) {
			inode->i_op = &store_link_iops;
		} else {
			inode->i_op = &store_file_iops;
			if (S_ISREG(inode->i_mode))
				inode->i_fop = &store_file_fops;
			else
				init_special_inode(inode, inode->i_mode, inode->i_rdev);
		}
		unlock_new_inode(inode);
	}
	return inode;
}

static struct dentry *store_lookup(struct inode *dir, struct dentry *d, unsigned int flags)
{
	struct store *s = dir->i_sb->s_fs_info;
	struct route *r = info(dir)->route;
	struct qstr name = d->d_name;
	struct dentry *lower, *alias;
	struct inode *inode = NULL;

	if (removed(s, r))
		return ERR_PTR(-ENOENT);

	if (IS_ROOT(d->d_parent))
		r = find_route(&s->routes, name.name, name.len);
	if (r && IS_ROOT(d->d_parent))
		lower = dget(r->path.dentry);
	else
		lower = lookup_noperm_unlocked(&name, d->d_parent->d_fsdata);
	if (IS_ERR(lower))
		return lower;
	d->d_fsdata = lower;
	if (d_really_is_positive(lower)) {
		u64 ino = d_inode(lower)->i_ino;

		if (r)
			ino = route_ino(r, dir->i_ino, name.name, name.len, ino);
		if (!ino)
			return ERR_PTR(-ENOMEM);
		inode = store_iget(dir->i_sb, lower, r, ino);
		if (IS_ERR(inode))
			return ERR_CAST(inode);
	}
	if (r) {
		/* Immutable children need no revalidation. Serialize only the
		 * actual insertion with the publisher, never lower I/O.
		 */
		down_read(&s->instantiate);
		if (removed(s, r)) {
			up_read(&s->instantiate);
			iput(inode);
			return ERR_PTR(-ENOENT);
		}
		spin_lock(&d->d_lock);
		d->d_flags &= ~DCACHE_OP_REVALIDATE;
		if (r->retired)
			d->d_flags |= DCACHE_DONTCACHE;
		spin_unlock(&d->d_lock);
		alias = d_splice_alias(inode, d);
		up_read(&s->instantiate);
		return alias;
	}
	alias = d_splice_alias(inode, d);
	if (!IS_ERR(alias) && d_unlinked(lower)) {
		d_drop(alias ?: d);
		dput(alias);
		return ERR_PTR(-ENOENT);
	}
	return alias;
}

static int store_revalidate(struct inode *dir, const struct qstr *name,
			    struct dentry *d, unsigned int flags)
{
	struct dentry *lower;
	bool valid;

	lower = READ_ONCE(d->d_fsdata);
	if (flags & LOOKUP_RCU) {
		unsigned int seq;
		struct inode *upper = d_inode_rcu(d);
		struct dentry *parent;

		if (!lower)
			return -ECHILD;
		seq = raw_seqcount_begin(&lower->d_seq);
		parent = READ_ONCE(lower->d_parent);
		if ((READ_ONCE(parent->d_flags) & DCACHE_OP_COMPARE) ||
		    d_unhashed(lower) ||
		    d_inode_rcu(lower) != (upper ? info(upper)->lower : NULL) ||
		    d_inode_rcu(parent) != info(dir)->lower ||
		    !d_same_name(lower, parent, name) ||
		    read_seqcount_retry(&lower->d_seq, seq))
			return -ECHILD;
		return 1;
	}
	spin_lock(&lower->d_lock);
	valid = !d_unhashed(lower) && d_inode(lower->d_parent) == info(dir)->lower &&
		d_same_name(lower, lower->d_parent, name) &&
		d_really_is_positive(d) == d_really_is_positive(lower);
	spin_unlock(&lower->d_lock);
	return valid;
}

static void store_d_iput(struct dentry *d, struct inode *inode)
{
	/* A retired route's final inode can release its detached mount. */
	if (info(inode)->route)
		dput(xchg(&d->d_fsdata, NULL));
	iput(inode);
}

static void store_release_dentry(struct dentry *d)
{
	dput(xchg(&d->d_fsdata, NULL));
}

static int store_d_init(struct dentry *d)
{
	d->d_time = 0;
	return 0;
}

static int store_compare(const struct dentry *d, unsigned int len,
			 const char *name, const struct qstr *key)
{
	return READ_ONCE(d->d_time) || len != key->len || memcmp(name, key->name, len);
}

static const struct dentry_operations root_dops = {
	.d_compare = store_compare,
	.d_release = store_release_dentry,
};

static const struct dentry_operations store_dops = {
	.d_init = store_d_init,
	.d_revalidate = store_revalidate,
	.d_release = store_release_dentry,
	.d_iput = store_d_iput,
};

/* The upper parent is already locked. Take the corresponding lower lock
 * before acting on a cached lower dentry (including a negative one).
 */
static int store_create_node(struct inode *dir, struct dentry *d, umode_t mode,
			     const char *target, struct dentry *source, bool excl, dev_t dev)
{
	struct path parent = real_path(d->d_parent);
	struct inode *base = d_inode(parent.dentry);
	struct dentry *lower = d->d_fsdata;
	struct inode *inode;
	int err;

	if (removed(dir->i_sb->s_fs_info, info(dir)->route) || IS_DEADDIR(base))
		return -ENOENT;
	if (info(dir)->route || (source && info(d_inode(source))->route))
		return -EROFS;
	err = mnt_want_write(parent.mnt);
	if (err)
		return err;
	inode_lock_nested(base, I_MUTEX_PARENT);
	if (d_unhashed(lower) || lower->d_parent != parent.dentry ||
	    !d_same_name(lower, parent.dentry, &d->d_name))
		err = -ESTALE;
	else if (source)
		err = vfs_link(source->d_fsdata, &nop_mnt_idmap, base, lower, NULL);
	else if (target)
		err = vfs_symlink(&nop_mnt_idmap, base, lower, target);
	else if (S_ISDIR(mode)) {
		struct dentry *made = vfs_mkdir(&nop_mnt_idmap, base, dget(lower), mode);

		err = PTR_ERR_OR_ZERO(made);
		if (!err) {
			dput(lower);
			d->d_fsdata = lower = made;
		}
	} else if (special_file(mode))
		err = vfs_mknod(&nop_mnt_idmap, base, lower, mode, dev);
	else
		err = vfs_create(&nop_mnt_idmap, base, lower, mode, excl);
	if (!err) {
		inode = store_iget(dir->i_sb, lower, NULL, d_inode(lower)->i_ino);
		if (IS_ERR(inode)) {
			d_drop(d);
			err = PTR_ERR(inode);
		} else {
			refresh(inode);
			d_instantiate(d, inode);
		}
		refresh(dir);
	}
	inode_unlock(base);
	mnt_drop_write(parent.mnt);
	return err;
}

static int store_create(struct mnt_idmap *idmap, struct inode *dir,
			struct dentry *d, umode_t mode, bool excl)
{
	return store_create_node(dir, d, mode, NULL, NULL, excl, 0);
}

static struct dentry *store_mkdir(struct mnt_idmap *idmap, struct inode *dir,
				  struct dentry *d, umode_t mode)
{
	return ERR_PTR(store_create_node(dir, d, mode | S_IFDIR, NULL, NULL, false, 0));
}

static int store_symlink(struct mnt_idmap *idmap, struct inode *dir,
			 struct dentry *d, const char *target)
{
	return store_create_node(dir, d, 0, target, NULL, false, 0);
}

static int store_link(struct dentry *source, struct inode *dir, struct dentry *d)
{
	return store_create_node(dir, d, 0, NULL, source, false, 0);
}

static int store_remove(struct inode *dir, struct dentry *d)
{
	struct path parent = real_path(d->d_parent);
	struct inode *base = d_inode(parent.dentry);
	struct dentry *lower = d->d_fsdata;
	int err;

	if (info(dir)->route || info(d_inode(d))->route)
		return -EROFS;
	err = mnt_want_write(parent.mnt);
	if (err)
		return err;
	inode_lock_nested(base, I_MUTEX_PARENT);
	if (d_unhashed(lower) || lower->d_parent != parent.dentry ||
	    !d_same_name(lower, parent.dentry, &d->d_name))
		err = -ESTALE;
	else if (d_is_dir(d))
		err = vfs_rmdir(&nop_mnt_idmap, base, lower);
	else
		err = vfs_unlink(&nop_mnt_idmap, base, lower, NULL);
	if (!err) {
		refresh(dir);
		refresh(d_inode(d));
	}
	inode_unlock(base);
	mnt_drop_write(parent.mnt);
	return err;
}

static int store_rename(struct mnt_idmap *idmap, struct inode *dir, struct dentry *d,
			struct inode *dest, struct dentry *to, unsigned int flags)
{
	struct path parent = real_path(d->d_parent);
	struct renamedata rd = {
		.mnt_idmap = &nop_mnt_idmap,
		.old_parent = parent.dentry, .old_dentry = d->d_fsdata,
		.new_parent = to->d_parent->d_fsdata, .new_dentry = to->d_fsdata,
		.flags = flags,
	};
	struct dentry *trap;
	int err;

	if (info(dir)->route || info(dest)->route || info(d_inode(d))->route ||
	    (d_inode(to) && info(d_inode(to))->route))
		return -EROFS;
	if (flags & ~(RENAME_NOREPLACE | RENAME_EXCHANGE))
		return -EINVAL;
	err = mnt_want_write(parent.mnt);
	if (err)
		return err;
	trap = lock_rename(rd.new_parent, rd.old_parent);
	if (IS_ERR(trap)) {
		err = PTR_ERR(trap);
		goto out;
	}
	if (trap == rd.old_dentry || trap == rd.new_dentry)
		err = -EINVAL;
	else if (rd.old_dentry->d_parent != rd.old_parent ||
		 rd.new_dentry->d_parent != rd.new_parent ||
		 d_unhashed(rd.old_dentry) || d_unhashed(rd.new_dentry) ||
		 !d_same_name(rd.old_dentry, rd.old_parent, &d->d_name) ||
		 !d_same_name(rd.new_dentry, rd.new_parent, &to->d_name) ||
		 d_is_negative(rd.new_dentry) != d_is_negative(to))
		err = -ESTALE;
	else
		err = vfs_rename(&rd);
	if (!err) {
		refresh(dir);
		refresh(dest);
		refresh(d_inode(d));
		if (d_inode(to))
			refresh(d_inode(to));
	}
	unlock_rename(rd.new_parent, rd.old_parent);
out:
	mnt_drop_write(parent.mnt);
	return err;
}

static int store_mknod(struct mnt_idmap *idmap, struct inode *dir, struct dentry *d,
			umode_t mode, dev_t dev)
{
	return store_create_node(dir, d, mode, NULL, NULL, false, dev);
}

/* Called before finish_open checks O_DIRECT, including for O_TMPFILE.
 * F_SETFL uses this same capability for later mode changes.
 */
static int store_finish_open(struct inode *inode, struct file *file)
{
	struct file *lower = file->private_data;

	file->f_mode |= lower->f_mode & FMODE_CAN_ODIRECT;
	return 0;
}

static int store_tmpfile(struct mnt_idmap *idmap, struct inode *dir,
			  struct file *file, umode_t mode)
{
	struct dentry *d = file->f_path.dentry;
	struct path parent = real_path(d->d_parent);
	struct file *lower;
	struct inode *inode;
	int err;

	if (info(dir)->route)
		return -EROFS;
	err = mnt_want_write(parent.mnt);
	if (err)
		return err;
	lower = backing_tmpfile_open(file, file->f_flags, &parent, mode, current_cred());
	mnt_drop_write(parent.mnt);
	if (IS_ERR(lower))
		return PTR_ERR(lower);
	d->d_fsdata = dget(lower->f_path.dentry);
	inode = store_iget(dir->i_sb, d->d_fsdata, NULL, file_inode(lower)->i_ino);
	if (IS_ERR(inode)) {
		fput(lower);
		return PTR_ERR(inode);
	}
	/* The lower tmpfile already has zero links. */
	d_mark_tmpfile(file, inode);
	d_instantiate(d, inode);
	file->private_data = lower;
	err = finish_open(file, d, store_finish_open);
	if (!(file->f_mode & FMODE_OPENED))
		fput(lower);
	return err;
}

static const struct inode_operations store_dir_iops = {
	.mknod = store_mknod,
	.tmpfile = store_tmpfile,
	.permission = store_permission,
	.get_inode_acl = store_get_inode_acl,
	.get_acl = store_get_acl,
	.set_acl = store_set_acl,
	.lookup = store_lookup,
	.getattr = store_getattr,
	.listxattr = store_listxattr,
	.setattr = store_setattr,
	.create = store_create,
	.mkdir = store_mkdir,
	.symlink = store_symlink,
	.link = store_link,
	.unlink = store_remove,
	.rmdir = store_remove,
	.rename = store_rename,
};

static int store_open(struct inode *inode, struct file *file)
{
	struct path path = real_path(file->f_path.dentry);
	struct file *lower;
	int flags = file->f_flags & ~(O_CREAT | O_EXCL | O_NOCTTY | O_TRUNC);

	if (!S_ISREG(inode->i_mode) && !S_ISDIR(inode->i_mode))
		return -EOPNOTSUPP;
	if (info(inode)->route && (file->f_mode & FMODE_WRITE))
		return -EROFS;
	lower = backing_file_open(file, flags, &path, current_cred());
	if (IS_ERR(lower))
		return PTR_ERR(lower);
	file->private_data = lower;
	return store_finish_open(inode, file);
}

static int store_release(struct inode *inode, struct file *file)
{
	fput(file->private_data);
	return 0;
}

static int store_fsync(struct file *file, loff_t start, loff_t end, int datasync)
{
	return vfs_fsync_range(file->private_data, start, end, datasync);
}

static loff_t store_llseek(struct file *file, loff_t offset, int whence)
{
	struct file *lower = file->private_data;
	loff_t pos;

	/* Shared descriptors use the VFS f_pos_lock. Immutable files need
	 * neither a lower seek nor an inode lock for ordinary offsets.
	 */
	if (info(file_inode(file))->route && S_ISREG(file_inode(file)->i_mode) &&
	    whence <= SEEK_END)
		return generic_file_llseek(file, offset, whence);
	lower->f_pos = file->f_pos;
	pos = vfs_llseek(lower, offset, whence);
	if (pos >= 0)
		file->f_pos = pos;
	return pos;
}

static void end_write(struct kiocb *io, ssize_t ret)
{
	refresh(file_inode(io->ki_filp));
}

/* The synchronous backing helpers rebuild IOCB_DIRECT from the lower
 * open flags. After F_SETFL, carry the caller's snapshot through the VFS
 * instead of changing shared flags underneath concurrent I/O. Async
 * backing helpers already clone the caller's kiocb.
 */
static ssize_t store_iter(struct kiocb *io, struct iov_iter *iter, bool write)
{
	struct file *lower = io->ki_filp->private_data;
	struct backing_file_ctx ctx = { .cred = current_cred(), .end_write = end_write };
	struct kiocb real;
	ssize_t ret;

	if (!is_sync_kiocb(io) || !((io->ki_flags ^ lower->f_iocb_flags) & IOCB_DIRECT)) {
		if (write)
			return backing_file_write_iter(lower, iter, io, io->ki_flags, &ctx);
		return backing_file_read_iter(lower, iter, io, io->ki_flags, &ctx);
	}

	if (!iov_iter_count(iter))
		return 0;
	if ((io->ki_flags & IOCB_DIRECT) && !(lower->f_mode & FMODE_CAN_ODIRECT))
		return -EINVAL;
	kiocb_clone(&real, io, lower);
	real.ki_flags &= ~IOCB_DIO_CALLER_COMP;
	if (write) {
		if ((lower->f_flags & O_APPEND) && !(real.ki_flags & IOCB_APPEND) &&
		    IS_APPEND(file_inode(lower)))
			return -EPERM;
		ret = file_remove_privs(io->ki_filp);
		if (ret)
			return ret;
		ret = vfs_iocb_iter_write(lower, &real, iter);
		end_write(io, ret);
	} else {
		ret = vfs_iocb_iter_read(lower, &real, iter);
	}
	io->ki_pos = real.ki_pos;
	return ret;
}

static ssize_t store_read(struct kiocb *io, struct iov_iter *iter)
{
	return store_iter(io, iter, false);
}

static ssize_t store_write(struct kiocb *io, struct iov_iter *iter)
{
	struct inode *inode = file_inode(io->ki_filp);
	ssize_t ret;

	inode_lock(inode);
	ret = store_iter(io, iter, true);
	inode_unlock(inode);
	return ret;
}

static ssize_t store_splice_read(struct file *file, loff_t *pos,
				 struct pipe_inode_info *pipe, size_t len, unsigned int flags)
{
	struct backing_file_ctx ctx = { .cred = current_cred() };
	struct kiocb io;
	ssize_t ret;

	init_sync_kiocb(&io, file);
	io.ki_pos = *pos;
	ret = backing_file_splice_read(file->private_data, &io, pipe, len, flags, &ctx);
	*pos = io.ki_pos;
	return ret;
}

static ssize_t store_splice_write(struct pipe_inode_info *pipe, struct file *file,
				  loff_t *pos, size_t len, unsigned int flags)
{
	struct backing_file_ctx ctx = { .cred = current_cred(), .end_write = end_write };
	struct kiocb io;
	ssize_t ret;

	inode_lock(file_inode(file));
	init_sync_kiocb(&io, file);
	io.ki_pos = *pos;
	ret = backing_file_splice_write(pipe, file->private_data, &io, len, flags, &ctx);
	*pos = io.ki_pos;
	inode_unlock(file_inode(file));
	return ret;
}

static int store_mmap(struct file *file, struct vm_area_struct *vma)
{
	struct backing_file_ctx ctx = { .cred = current_cred() };

	return backing_file_mmap(file->private_data, vma, &ctx);
}

static long store_fallocate(struct file *file, int mode, loff_t offset, loff_t len)
{
	struct inode *inode = file_inode(file);
	int err;

	if (info(inode)->route)
		return -EROFS;
	inode_lock(inode);
	err = vfs_fallocate(file->private_data, mode, offset, len);
	refresh(inode);
	inode_unlock(inode);
	return err;
}

static int store_fadvise(struct file *file, loff_t offset, loff_t len, int advice)
{
	return vfs_fadvise(file->private_data, offset, len, advice);
}

static const struct file_operations store_file_fops = {
	.fallocate = store_fallocate,
	.fadvise = store_fadvise,
	.open = store_open,
	.release = store_release,
	.llseek = store_llseek,
	.read_iter = store_read,
	.write_iter = store_write,
	.splice_read = store_splice_read,
	.splice_write = store_splice_write,
	.mmap = store_mmap,
	.fsync = store_fsync,
};

/* ext4 reserves the entire final major hash (0x7fffffff) for EOF,
 * leaving 2^32 cookies free below S64_MAX. Keep EOF itself unchanged.
 */
#define BACKING_START (1LL << 31)

struct store_iter {
	struct dir_context ctx;
	struct dir_context *caller;
	struct file *file;
	struct store *root;
	int err;
};

static loff_t backing_cookie(loff_t pos)
{
	return pos == S64_MAX ? pos : pos + BACKING_START;
}

static loff_t store_dir_llseek(struct file *file, loff_t offset, int whence)
{
	struct file *lower = file->private_data;
	loff_t pos;

	if (!IS_ROOT(file->f_path.dentry))
		return store_llseek(file, offset, whence);
	if (whence == SEEK_CUR) {
		if (!offset)
			return file->f_pos;
		if (check_add_overflow(file->f_pos, offset, &offset))
			return -EINVAL;
	} else if (whence != SEEK_SET) {
		return -EINVAL;
	}
	if (offset < 0)
		return -EINVAL;
	pos = offset == S64_MAX ? offset : max_t(loff_t, 0, offset - BACKING_START);
	pos = vfs_llseek(lower, pos, SEEK_SET);
	if (pos < 0)
		return pos;
	return vfs_setpos(file, offset, S64_MAX);
}

static bool emit_backing(struct dir_context *ctx, const char *name, int len,
			 loff_t pos, u64 ino, unsigned int type)
{
	struct store_iter *it = container_of(ctx, struct store_iter, ctx);
	struct inode *dir = file_inode(it->file);
	struct route *r = info(dir)->route;

	if (it->root && (is_dot_dotdot(name, len) || find_route(&it->root->routes, name, len)))
		return true;
	it->caller->pos = it->root ? backing_cookie(pos) : pos;
	if (is_dot_dotdot(name, len))
		return len == 1 ? dir_emit_dot(it->file, it->caller) :
				  dir_emit_dotdot(it->file, it->caller);
	if (r)
		ino = route_ino(r, dir->i_ino, name, len, ino);
	if (!ino) {
		it->err = -ENOMEM;
		return false;
	}
	return dir_emit(it->caller, name, len, ino, type);
}

static int store_iterate(struct file *file, struct dir_context *ctx)
{
	struct file *lower = file->private_data;
	struct inode *dir = file_inode(file);
	struct store_iter it = {
		.ctx.actor = emit_backing, .caller = ctx, .file = file,
	};
	int err;

	if (!file_inode(lower)->i_nlink || removed(dir->i_sb->s_fs_info, info(dir)->route))
		return 0;
	if (IS_ROOT(file->f_path.dentry)) {
		struct rb_node *node;
		loff_t index = 2;

		if (!dir_emit_dots(file, ctx) || ctx->pos == S64_MAX)
			return 0;
		it.root = dir->i_sb->s_fs_info;
		if (ctx->pos < BACKING_START) {
			for (node = rb_first(&it.root->routes); node; node = rb_next(node)) {
				struct route *r = rb_entry(node, struct route, node);
				struct inode *inode = d_inode(r->path.dentry);
				int len = strlen(r->name);
				u64 ino;

				if (index++ < ctx->pos)
					continue;
				ino = route_ino(r, dir->i_ino, r->name, len, inode->i_ino);
				if (!ino)
					return -ENOMEM;
				if (!dir_emit(ctx, r->name, len, ino, fs_umode_to_dtype(inode->i_mode)))
					return 0;
				ctx->pos++;
			}
			ctx->pos = BACKING_START;
		}
	}
	err = iterate_dir(lower, &it.ctx);
	ctx->pos = it.root ? backing_cookie(lower->f_pos) : lower->f_pos;
	return it.err ?: err;
}

static const struct file_operations store_dir_fops = {
	.open = store_open,
	.release = store_release,
	.llseek = store_dir_llseek,
	.fadvise = store_fadvise,
	.iterate_shared = store_iterate,
	.unlocked_ioctl = store_ioctl,
	.fsync = store_fsync,
};

static int store_statfs(struct dentry *d, struct kstatfs *stat)
{
	struct store *s = d->d_sb->s_fs_info;
	int err = vfs_statfs(&s->backing, stat);

	stat->f_type = d->d_sb->s_magic;
	return err;
}

static const struct super_operations store_ops = {
	.destroy_inode = store_destroy_inode,
	.free_inode = free_inode_nonrcu,
	.drop_inode = inode_just_drop,
	.statfs = store_statfs,
};

static int store_fill_super(struct super_block *sb, struct fs_context *fc)
{
	struct store *s = sb->s_fs_info;
	struct inode *inode;

	if (!s->backing.dentry)
		return -EINVAL;
	s->release_wq = alloc_workqueue("storefs", WQ_UNBOUND | WQ_MEM_RECLAIM, 0);
	if (!s->release_wq)
		return -ENOMEM;
	sb->s_magic = 0x53544653;
	sb->s_op = &store_ops;
	sb->s_stack_depth = 1;
	sb->s_maxbytes = MAX_LFS_FILESIZE;
	sb->s_time_gran = 1;
	sb->s_flags |= SB_NOATIME | SB_POSIXACL;
	sb->s_xattr = store_xattrs;
	set_default_d_op(sb, &root_dops);
	inode = store_iget(sb, s->backing.dentry, NULL, d_inode(s->backing.dentry)->i_ino);
	if (IS_ERR(inode))
		return PTR_ERR(inode);
	sb->s_root = d_make_root(inode);
	if (!sb->s_root)
		return -ENOMEM;
	sb->s_root->d_fsdata = dget(s->backing.dentry);
	/* Only the root needs generation-aware name comparison. */
	set_default_d_op(sb, &store_dops);
	return 0;
}

static int store_get_tree(struct fs_context *fc)
{
	return get_tree_nodev(fc, store_fill_super);
}

static int store_parse_param(struct fs_context *fc, struct fs_parameter *param)
{
	struct store *s = fc->s_fs_info;
	const struct path *path;

	if (strcmp(param->key, "backing"))
		return -ENOPARAM;
	if (param->type != fs_value_is_file || s->backing.dentry)
		return -EINVAL;
	path = &param->file->f_path;
	if (!d_is_dir(path->dentry))
		return -ENOTDIR;
	if (path->mnt->mnt_sb->s_magic != EXT4_SUPER_MAGIC || is_idmapped_mnt(path->mnt))
		return -EINVAL;
	s->backing = *path;
	path_get(&s->backing);
	return 0;
}

static void free_store(struct store *s)
{
	struct rb_node *node;

	if (!s)
		return;
	while ((node = rb_first(&s->routes))) {
		rb_erase(node, &s->routes);
		put_route(rb_entry(node, struct route, node));
	}
	if (s->release_wq) {
		rcu_barrier();
		destroy_workqueue(s->release_wq);
	}
	put_cred(s->cred);
	path_put(&s->backing);
	kfree_rcu(s, rcu);
}

static void store_free_context(struct fs_context *fc)
{
	free_store(fc->s_fs_info);
}

static void store_kill_sb(struct super_block *sb)
{
	struct store *s = sb->s_fs_info;

	kill_anon_super(sb);
	free_store(s);
}

static const struct fs_context_operations store_context_ops = {
	.parse_param = store_parse_param,
	.get_tree = store_get_tree,
	.free = store_free_context,
};

static int store_init_context(struct fs_context *fc)
{
	struct store *s = kzalloc(sizeof(*s), GFP_KERNEL);

	if (!s)
		return -ENOMEM;
	init_inode_set(&s->local);
	mutex_init(&s->prune_lock);
	mutex_init(&s->ids_lock);
	s->cred = get_cred(fc->cred);
	s->next_id = BIT_ULL(32);
	init_rwsem(&s->instantiate);
	fc->s_fs_info = s;
	fc->ops = &store_context_ops;
	return 0;
}

static struct file_system_type store_type = {
	.owner = THIS_MODULE,
	.name = "storefs",
	.init_fs_context = store_init_context,
	.kill_sb = store_kill_sb,
};

static int __init store_init(void)
{
	return register_filesystem(&store_type);
}

static void __exit store_exit(void)
{
	unregister_filesystem(&store_type);
}

module_init(store_init);
module_exit(store_exit);
MODULE_ALIAS_FS("storefs");
MODULE_DESCRIPTION("Pasiv store filesystem with immutable routed subtrees");
MODULE_LICENSE("GPL");
