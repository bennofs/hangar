// SPDX-License-Identifier: GPL-2.0
/*
 * extrofs grafts an EROFS filesystem into the root of an ext4 filesystem.
 *
 * It mounts the unmodified ext4 driver and replaces a few operation tables
 * before the mount becomes visible. The root directory is the union of the
 * ext4 root and an EROFS directory. ext4 wins if both have a name. Each
 * directory below is entirely native to one of the two filesystems.
 *
 * An EROFS object appears as a graft: an in-memory ext4 inode that shares the
 * mapping of the EROFS inode below it. Nothing is written to disk for it.
 *
 * The i_rwsem of the root directory protects the choice of the EROFS root.
 * Lookups hold it shared. Unlink, rename and EXTROFS_RELOAD hold it exclusive.
 * A reload cleans up removed paths after it has released the lock.
 */
#include <linux/bitmap.h>
#include <linux/capability.h>
#include <linux/file.h>
#include <linux/fs_context.h>
#include <linux/kref.h>
#include <linux/mount.h>
#include <linux/namei.h>

#include "../erofs/internal.h"
#include "extrofs.h"

/* ext4 has 32-bit inode numbers, so the two ranges can't collide. */
#define GRAFT_INO BIT_ULL(48)

struct extrofs {
	struct vfsmount *mnt;	/* EROFS, set by the first reload */
	struct inode *root;	/* EROFS directory merged into the root */
	struct dentry *probes;	/* parent of temporary dentries */
	struct mutex reload;	/* one reload at a time, taken before the root lock */
	spinlock_t lock;
	struct list_head grafts;
};

/* All grafts below one dentry in the root. Each lookup in the root starts a
 * new tree, so a removed tree never mixes with a later one of the same nid.
 */
struct tree {
	struct kref ref;
	bool removed;
};

struct graft {
	struct extrofs *fs;
	struct inode *inode;
	struct inode *lower;
	struct tree *tree;
	struct list_head link;
};

/* ext4's own tables, and copies with our changes. Filled by the first mount. */
static DEFINE_MUTEX(tables_lock);
static struct file_system_type *ext4_type;
static const struct fs_context_operations *ext4_context_ops;
static const struct super_operations *ext4_sops;
static const struct inode_operations *ext4_iops;
static const struct file_operations *ext4_fops;
static struct fs_context_operations context_ops;
static struct super_operations extrofs_sops;
static struct inode_operations root_iops;
static struct file_operations root_fops;

static struct extrofs *root_info(const struct inode *root)
{
	return root->i_private;
}

static bool is_graft(const struct inode *inode)
{
	return inode->i_ino & GRAFT_INO;
}

static struct graft *graft_of(const struct inode *inode)
{
	return inode->i_private;
}

/* Graft inodes */

/* EROFS never needs unbuffered reads, and iomap would look for its private
 * inode behind the file. DAX ignores the flag.
 */
static ssize_t graft_read_iter(struct kiocb *iocb, struct iov_iter *to)
{
	iocb->ki_flags &= ~IOCB_DIRECT;
	return erofs_file_fops.read_iter(iocb, to);
}

static struct file_operations graft_file_fops;
static const struct inode_operations graft_file_iops;
static const struct inode_operations graft_dir_iops;
static const struct file_operations graft_dir_fops;

static int graft_test(struct inode *inode, void *data)
{
	struct graft *key = data;

	return inode->i_ino == (GRAFT_INO | EROFS_I(key->lower)->nid) &&
	       graft_of(inode)->tree == key->tree;
}

static int graft_set(struct inode *inode, void *data)
{
	struct graft *g = data;

	inode->i_ino = GRAFT_INO | EROFS_I(g->lower)->nid;
	inode->i_private = g;
	g->inode = inode;
	return 0;
}

static int graft_fill(struct inode *inode, struct inode *lower)
{
	inode->i_mode = lower->i_mode;
	inode->i_uid = lower->i_uid;
	inode->i_gid = lower->i_gid;
	inode->i_size = lower->i_size;
	inode->i_blocks = lower->i_blocks;
	inode->i_blkbits = lower->i_blkbits;
	set_nlink(inode, lower->i_nlink);
	inode_set_atime_to_ts(inode, inode_get_atime(lower));
	inode_set_mtime_to_ts(inode, inode_get_mtime(lower));
	inode_set_ctime_to_ts(inode, inode_get_ctime(lower));

	/* The VFS rejects every change to an immutable inode. */
	inode->i_flags = S_IMMUTABLE | S_NOATIME | S_NOQUOTA | (lower->i_flags & S_DAX);
	/* The handlers of this superblock only understand ext4 inodes. */
	inode->i_opflags &= ~IOP_XATTR;
	inode->i_mapping = lower->i_mapping;

	switch (inode->i_mode & S_IFMT) {
	case S_IFREG:
		if (erofs_inode_is_data_compressed(EROFS_I(lower)->datalayout))
			return -EOPNOTSUPP;
		inode->i_op = &graft_file_iops;
		inode->i_fop = &graft_file_fops;
		return 0;
	case S_IFDIR:
		inode->i_op = &graft_dir_iops;
		inode->i_fop = &graft_dir_fops;
		return 0;
	case S_IFLNK:
		inode->i_link = lower->i_link;
		inode->i_op = inode->i_link ? &simple_symlink_inode_operations :
					      &page_symlink_inode_operations;
		return 0;
	default:
		return -EOPNOTSUPP;
	}
}

static void tree_free(struct kref *ref)
{
	kfree(container_of(ref, struct tree, ref));
}

static void graft_free(struct graft *g)
{
	if (g->tree)
		kref_put(&g->tree->ref, tree_free);
	kfree(g);
}

/* Start a new tree if tree is NULL. */
static struct inode *graft_iget(struct super_block *sb, struct extrofs *fs, u64 nid, struct tree *tree)
{
	struct graft *g;
	struct inode *inode, *lower;
	u64 ino = GRAFT_INO | nid;
	int err;

	if (nid >= GRAFT_INO)
		return ERR_PTR(-EOVERFLOW);
	lower = erofs_iget(fs->mnt->mnt_sb, nid);
	if (IS_ERR(lower))
		return lower;
	g = kzalloc(sizeof(*g), GFP_KERNEL);
	if (!g) {
		iput(lower);
		return ERR_PTR(-ENOMEM);
	}
	g->fs = fs;
	g->lower = lower;
	INIT_LIST_HEAD(&g->link);
	if (tree) {
		kref_get(&tree->ref);
		g->tree = tree;
	} else {
		g->tree = kzalloc(sizeof(*g->tree), GFP_KERNEL);
		if (!g->tree) {
			iput(lower);
			graft_free(g);
			return ERR_PTR(-ENOMEM);
		}
		kref_init(&g->tree->ref);
	}

	inode = iget5_locked(sb, ino, graft_test, graft_set, g);
	if (!inode || !(inode->i_state & I_NEW)) {
		iput(lower);
		graft_free(g);
		return inode ?: ERR_PTR(-ENOMEM);
	}
	err = graft_fill(inode, lower);
	if (err) {
		iget_failed(inode);
		return ERR_PTR(err);
	}
	/* A reload walks this list in order. New children of a directory it
	 * hasn't reached yet must come later.
	 */
	spin_lock(&fs->lock);
	list_add_tail(&g->link, &fs->grafts);
	spin_unlock(&fs->lock);
	unlock_new_inode(inode);
	return inode;
}

/* A graft lives only as long as its dentry or a user. A reload can then find
 * all grafts of a path through the dentry, and an unused inode doesn't count
 * as in use.
 */
static int extrofs_drop_inode(struct inode *inode)
{
	return is_graft(inode) || ext4_sops->drop_inode(inode);
}

static void extrofs_evict_inode(struct inode *inode)
{
	struct graft *g = graft_of(inode);

	if (!is_graft(inode))
		return ext4_sops->evict_inode(inode);
	inode->i_mapping = &inode->i_data;
	truncate_inode_pages_final(&inode->i_data);
	clear_inode(inode);
	iput(g->lower);
	spin_lock(&g->fs->lock);
	list_del(&g->link);
	spin_unlock(&g->fs->lock);
}

/* Runs after a grace period. Hash lookups can compare the graft until then. */
static void extrofs_free_inode(struct inode *inode)
{
	if (is_graft(inode))
		graft_free(graft_of(inode));
	ext4_sops->free_inode(inode);
}

/* Return the graft after prev with a reference on its inode, and drop prev.
 * To look for removed ones, skip most others. Stop at some of them, so that
 * the lock isn't held for long.
 */
static struct graft *next_graft(struct extrofs *fs, struct graft *prev, bool removed)
{
	struct graft *g = list_prepare_entry(prev, &fs->grafts, link);
	unsigned int skipped = 0;

	spin_lock(&fs->lock);
	list_for_each_entry_continue(g, &fs->grafts, link) {
		if (removed && !g->tree->removed && ++skipped < 1024)
			continue;
		if (igrab(g->inode))
			goto found;
	}
	g = NULL;
found:
	spin_unlock(&fs->lock);
	if (prev)
		iput(prev->inode);
	return g;
}

static struct dentry *graft_lookup(struct inode *dir, struct dentry *dentry, unsigned int flags)
{
	struct graft *g = graft_of(dir);
	struct inode *inode;
	unsigned int type;
	u64 nid;
	int err;

	if (dentry->d_name.len > NAME_MAX)
		return ERR_PTR(-ENAMETOOLONG);
	err = erofs_namei(g->lower, &dentry->d_name, &nid, &type);
	if (err)
		inode = err == -ENOENT ? NULL : ERR_PTR(err);
	else
		inode = graft_iget(dir->i_sb, g->fs, nid, g->tree);
	return d_splice_alias(inode, dentry);
}

struct iter {
	struct dir_context ctx;
	struct dir_context *caller;
	struct file *file;
	int err;
};

/* Images contain the numbers of the physical parent. */
static bool emit_graft(struct dir_context *ctx, const char *name, int len,
		       loff_t pos, u64 ino, unsigned int type)
{
	struct iter *it = container_of(ctx, struct iter, ctx);

	it->caller->pos = pos;
	if (is_dot_dotdot(name, len))
		return len == 1 ? dir_emit_dot(it->file, it->caller) :
				  dir_emit_dotdot(it->file, it->caller);
	return dir_emit(it->caller, name, len, GRAFT_INO | ino, type);
}

static int graft_iterate(struct file *file, struct dir_context *ctx)
{
	struct iter it = {
		.ctx = { .actor = emit_graft, .pos = ctx->pos },
		.caller = ctx, .file = file,
	};
	int err = erofs_iterate(graft_of(file_inode(file))->lower, file, &it.ctx);

	ctx->pos = it.ctx.pos;
	return err;
}

static const struct inode_operations graft_dir_iops = {
	.lookup = graft_lookup,
};

static const struct file_operations graft_dir_fops = {
	.llseek = generic_file_llseek,
	.read = generic_read_dir,
	.iterate_shared = graft_iterate,
};

/* Root directory */

/* Names with a leading dot are private to the EROFS volume. */
static int erofs_root_nid(struct inode *root, const struct qstr *name, u64 *nid)
{
	unsigned int type;

	if (!root || name->name[0] == '.' || name->len > NAME_MAX)
		return -ENOENT;
	return erofs_namei(root, name, nid, &type);
}

/*
 * Ask ext4 for a name without caching the answer under the root, where a
 * negative dentry would hide the EROFS object. Nobody else can see the
 * children of fs->probes. The caller holds the root lock, and either that is
 * exclusive or the name is in lookup. So a directory has no other alias which
 * this could move.
 */
static int ext4_has(struct extrofs *fs, struct inode *root, const struct qstr *name)
{
	struct dentry *probe = d_alloc(fs->probes, name), *alias;
	int found;

	if (!probe)
		return -ENOMEM;
	alias = ext4_iops->lookup(root, probe, 0);
	if (IS_ERR(alias)) {
		found = PTR_ERR(alias);
	} else {
		found = alias || d_is_positive(probe);
		if (WARN_ON_ONCE(alias)) {
			d_drop(alias);
			dput(alias);
		}
	}
	d_drop(probe);
	dput(probe);
	return found;
}

static struct dentry *root_lookup(struct inode *root, struct dentry *dentry, unsigned int flags)
{
	struct extrofs *fs = root_info(root);
	u64 nid;
	int err = erofs_root_nid(fs->root, &dentry->d_name, &nid);

	if (!err) {
		err = ext4_has(fs, root, &dentry->d_name);
		if (!err)
			return d_splice_alias(graft_iget(root->i_sb, fs, nid, NULL), dentry);
	} else if (err == -ENOENT) {
		err = 1;
	}
	/* The answer can't change while we hold the root lock. */
	return err < 0 ? ERR_PTR(err) : ext4_iops->lookup(root, dentry, flags);
}

/* The VFS would turn the dentry of a removed name into a negative one, which
 * hides an EROFS object of the same name.
 */
static int root_unlink(struct inode *root, struct dentry *dentry)
{
	int err = ext4_iops->unlink(root, dentry);

	if (!err)
		d_drop(dentry);
	return err;
}

static int root_rmdir(struct inode *root, struct dentry *dentry)
{
	int err = ext4_iops->rmdir(root, dentry);

	if (!err)
		d_drop(dentry);
	return err;
}

/* Does the root show the EROFS object of this name? Join a concurrent lookup
 * instead of probing for a dentry that it is about to add.
 */
static int root_shows_graft(struct dentry *root, const char *name, int len)
{
	DECLARE_WAIT_QUEUE_HEAD_ONSTACK(wq);
	struct qstr q = QSTR_INIT(name, len);
	struct dentry *dentry;
	int ret;

	q.hash = full_name_hash(root, name, len);
	dentry = d_alloc_parallel(root, &q, &wq);
	if (IS_ERR(dentry))
		return PTR_ERR(dentry);
	if (d_in_lookup(dentry)) {
		ret = ext4_has(root_info(d_inode(root)), d_inode(root), &q);
		if (ret >= 0)
			ret = !ret;
		d_lookup_done(dentry);
	} else {
		ret = d_is_positive(dentry) && is_graft(d_inode(dentry));
	}
	dput(dentry);
	return ret;
}

/*
 * Offsets in the root count the two dots, then bytes of the EROFS directory,
 * then ext4 offsets. The 64-bit ext4 hash order ends at S64_MAX and keeps
 * enough distance from it.
 */
#define EROFS_START 2
#define EXT4_START BIT_ULL(31)

static loff_t from_ext4(loff_t pos)
{
	return pos == S64_MAX ? pos : pos + EXT4_START;
}

static loff_t to_ext4(loff_t pos)
{
	return pos == S64_MAX ? pos : max_t(loff_t, pos - EXT4_START, 0);
}

static bool emit_root_graft(struct dir_context *ctx, const char *name, int len,
			    loff_t pos, u64 ino, unsigned int type)
{
	struct iter *it = container_of(ctx, struct iter, ctx);
	int shown;

	if (name[0] == '.')
		return true;
	shown = root_shows_graft(file_dentry(it->file), name, len);
	if (shown < 0) {
		it->err = shown;
		return false;
	}
	it->caller->pos = pos + EROFS_START;
	return !shown || dir_emit(it->caller, name, len, GRAFT_INO | ino, type);
}

static bool emit_root_ext4(struct dir_context *ctx, const char *name, int len,
			   loff_t pos, u64 ino, unsigned int type)
{
	struct iter *it = container_of(ctx, struct iter, ctx);

	if (is_dot_dotdot(name, len))
		return true;
	it->caller->pos = from_ext4(pos);
	return dir_emit(it->caller, name, len, ino, type);
}

static int root_iterate(struct file *file, struct dir_context *ctx)
{
	struct inode *lower = root_info(file_inode(file))->root;
	struct iter it = { .caller = ctx, .file = file };
	int err;

	if (!dir_emit_dots(file, ctx))
		return 0;
	if (ctx->pos < EXT4_START) {
		struct iter grafts = it;

		grafts.ctx = (struct dir_context) {
			.actor = emit_root_graft, .pos = ctx->pos - EROFS_START,
		};
		if (lower && grafts.ctx.pos < lower->i_size) {
			err = erofs_iterate(lower, file, &grafts.ctx);
			ctx->pos = grafts.ctx.pos + EROFS_START;
			if (err || grafts.err)
				return err ?: grafts.err;
			if (grafts.ctx.pos < lower->i_size)
				return 0;
		}
		ctx->pos = EXT4_START;
	}
	it.ctx = (struct dir_context) { .actor = emit_root_ext4, .pos = to_ext4(ctx->pos) };
	err = ext4_fops->iterate_shared(file, &it.ctx);
	ctx->pos = from_ext4(it.ctx.pos);
	return err;
}

static loff_t root_llseek(struct file *file, loff_t offset, int whence)
{
	loff_t ret;

	if (whence == SEEK_CUR)
		offset += file->f_pos;
	else if (whence != SEEK_SET)
		return -EINVAL;
	if (offset < 0)
		return -EINVAL;
	/* Make ext4 check a foreign offset before it uses it. */
	ret = ext4_fops->llseek(file, to_ext4(offset), SEEK_SET);
	if (ret < 0)
		return ret;
	file->f_pos = offset;
	return offset;
}

/* Reload */

struct reload {
	struct dentry **children;
	unsigned int count;
};

/* Reference all cached children. Lookups can't add any while we hold the
 * root lock, but the shrinker can remove them.
 */
static int collect_children(struct dentry *root, struct reload *r)
{
	struct dentry *child;
	unsigned int max = 0;

	spin_lock(&root->d_lock);
	hlist_for_each_entry(child, &root->d_children, d_sib)
		max++;
	spin_unlock(&root->d_lock);
	r->children = kvmalloc_array(max, sizeof(*r->children), GFP_KERNEL);
	if (max && !r->children)
		return -ENOMEM;
	spin_lock(&root->d_lock);
	hlist_for_each_entry(child, &root->d_children, d_sib) {
		if (r->count == max)
			break;
		spin_lock_nested(&child->d_lock, DENTRY_D_LOCK_NESTED);
		if (!d_unhashed(child))
			r->children[r->count++] = dget_dlock(child);
		spin_unlock(&child->d_lock);
	}
	spin_unlock(&root->d_lock);
	return 0;
}

/* Keep only the children that the new root invalidates. */
static int find_stale(struct inode *next, struct reload *r)
{
	unsigned int i, kept = 0;
	int err = 0;

	for (i = 0; i < r->count; i++) {
		struct dentry *child = r->children[i];
		struct inode *inode = d_inode(child);
		bool stale = false;
		u64 nid;
		int ret;

		if (!err && (!inode || is_graft(inode))) {
			ret = erofs_root_nid(next, &child->d_name, &nid);
			if (ret && ret != -ENOENT)
				err = ret;
			else if (!inode)
				stale = !ret;
			else
				stale = ret || nid != EROFS_I(graft_of(inode)->lower)->nid;
		}
		if (stale && !err)
			r->children[kept++] = child;
		else
			dput(child);
		cond_resched();
	}
	r->count = kept;
	return err;
}

/*
 * Nothing new can be reached through a removed directory once it is dead, so
 * the grafts in use can only become fewer. Marking a directory waits for its
 * running lookups. Their results are further down the list.
 */
static void kill_removed(struct extrofs *fs)
{
	struct graft *g = NULL;

	while ((g = next_graft(fs, g, true))) {
		struct inode *inode = g->inode;

		if (!g->tree->removed)
			continue;
		if (S_ISDIR(inode->i_mode)) {
			inode_lock(inode);
			inode->i_flags |= S_DEAD;
			inode_unlock(inode);
		}
		d_mark_dontcache(inode);
		cond_resched();
	}
}

/*
 * Another machine may have replaced any block that wasn't in use here. Drop
 * all clean metadata and unused inodes of the volume. Blocks still in use
 * haven't changed.
 */
static int drop_caches(struct super_block *sb)
{
	/* This inode lives as long as the mount, longer than its blocks. */
	remove_inode_hash(d_inode(sb->s_root));
	shrink_dcache_sb(sb);
	evict_inodes(sb);
	/* Also drops pages that a reader still holds. Only dirty ones fail. */
	return invalidate_inode_pages2(sb->s_bdev->bd_mapping);
}

static int check_source(struct extrofs *fs, struct file *src)
{
	struct super_block *sb = file_inode(src)->i_sb;

	if (strcmp(sb->s_type->name, "erofs") || !sb->s_bdev ||
	    sb->s_blocksize != PAGE_SIZE || EROFS_SB(sb)->devs->extra_devices)
		return -EINVAL;
	return fs->mnt && fs->mnt->mnt_sb != sb ? -EXDEV : 0;
}

static long extrofs_reload(struct dentry *root, struct extrofs_reload __user *arg)
{
	struct inode *dir = d_inode(root), *next;
	struct extrofs *fs = root_info(dir);
	struct extrofs_reload req;
	struct reload r = {};
	bool removed = false;
	unsigned int i;
	int err;

	if (copy_from_user(&req, arg, sizeof(req)))
		return -EFAULT;
	if (req.reserved)
		return -EINVAL;
	struct file *src __free(fput) = fget_raw(req.fd);

	if (!src)
		return -EBADF;
	if (mutex_lock_killable(&fs->reload))
		return -EINTR;
	err = check_source(fs, src);
	if (err)
		goto unlock;
	/* Lookups can go on. They only read blocks of the current root. */
	err = drop_caches(file_inode(src)->i_sb);
	if (err)
		goto unlock;
	next = erofs_iget(file_inode(src)->i_sb, req.nid);
	if (IS_ERR(next)) {
		err = PTR_ERR(next);
		goto unlock;
	}
	err = -ENOTDIR;
	if (!S_ISDIR(next->i_mode))
		goto put;
	err = -EFBIG;
	if (next->i_size >= EXT4_START - EROFS_START)
		goto put;

	inode_lock(dir);
	err = collect_children(root, &r);
	if (!err)
		err = find_stale(next, &r);
	if (!err) {
		if (!fs->mnt)
			fs->mnt = mntget(src->f_path.mnt);
		swap(fs->root, next);
		for (i = 0; i < r.count; i++) {
			struct inode *inode = d_inode(r.children[i]);

			if (inode) {
				graft_of(inode)->tree->removed = true;
				removed = true;
			} else {
				d_drop(r.children[i]);
			}
		}
	}
	inode_unlock(dir);

	/* This can take long. Until it is done, removed names that are still
	 * cached keep resolving. Lookups of all other names see the new root.
	 */
	if (!err && removed) {
		kill_removed(fs);
		for (i = 0; i < r.count; i++)
			d_invalidate(r.children[i]);
	}
	for (i = 0; i < r.count; i++)
		dput(r.children[i]);
	kvfree(r.children);
put:
	iput(next);
unlock:
	mutex_unlock(&fs->reload);
	return err;
}

/* Extents in use */

struct query {
	struct extrofs_range *ranges;	/* sorted candidates */
	u64 *first;			/* index of their first page in busy */
	unsigned long *busy;
	u32 count;
};

static void mark_busy(struct query *q, u64 start, u64 len)
{
	u64 end = round_up(start + len, PAGE_SIZE);
	u32 lo = 0, hi = q->count;

	start = round_down(start, PAGE_SIZE);
	while (lo < hi) {
		u32 mid = lo + (hi - lo) / 2;

		if (q->ranges[mid].start + q->ranges[mid].len <= start)
			lo = mid + 1;
		else
			hi = mid;
	}
	for (; lo < q->count && q->ranges[lo].start < end; lo++) {
		struct extrofs_range *r = &q->ranges[lo];
		u64 from = max(start, r->start), to = min(end, r->start + r->len);

		bitmap_set(q->busy, q->first[lo] + ((from - r->start) >> PAGE_SHIFT),
			   (to - from) >> PAGE_SHIFT);
	}
}

static int mark_inode(struct query *q, struct inode *lower)
{
	struct erofs_inode *vi = EROFS_I(lower);
	struct erofs_map_blocks map = {};
	u64 len = vi->inode_isize + vi->xattr_isize;

	/* Include the largest possible map of a chunked file. */
	if (vi->datalayout == EROFS_INODE_CHUNK_BASED)
		len = ALIGN(len, sizeof(struct erofs_inode_chunk_index)) +
		      DIV_ROUND_UP_ULL(lower->i_size, 1ULL << vi->chunkbits) *
		      ((vi->chunkformat & EROFS_CHUNK_FORMAT_INDEXES) ?
		       sizeof(struct erofs_inode_chunk_index) : EROFS_BLOCK_MAP_ENTRY_SIZE);
	mark_busy(q, erofs_iloc(lower), len);
	while (map.m_la < lower->i_size) {
		int err = erofs_map_blocks(lower, &map);

		if (err)
			return err;
		if (map.m_flags & EROFS_MAP_MAPPED)
			mark_busy(q, map.m_pa, map.m_llen);
		if (!map.m_llen)
			break;
		map.m_la += map.m_llen;
		cond_resched();
	}
	return 0;
}

/*
 * A pipe or pinned I/O can hold DAX pages after the last inode is gone.
 * Pages which were never mapped share a template with no references.
 */
static int mark_dax(struct query *q, struct super_block *sb)
{
	struct erofs_device_info *dev = &EROFS_SB(sb)->dif0;
	int id, err = 0;
	u32 i;

	if (!dev->dax_dev)
		return 0;
	id = dax_read_lock();
	for (i = 0; i < q->count && !err; i++) {
		pgoff_t first = PHYS_PFN(dev->fsoff + dev->dax_part_off + q->ranges[i].start);
		u64 page = 0, pages = q->ranges[i].len >> PAGE_SHIFT;

		while (page < pages && !err) {
			unsigned long pfn;
			long n, nr = dax_direct_access(dev->dax_dev, first + page, pages - page,
						       DAX_ACCESS, NULL, &pfn);

			if (nr <= 0) {
				err = nr ?: -EIO;
				break;
			}
			nr = min_t(u64, nr, pages - page);
			for (n = 0; n < nr; n++) {
				if (folio_ref_count(pfn_folio(pfn + n)))
					__set_bit(q->first[i] + page + n, q->busy);
				if (!(n & 4095)) {
					cond_resched();
					if (fatal_signal_pending(current)) {
						err = -EINTR;
						break;
					}
				}
			}
			page += nr;
		}
	}
	dax_read_unlock(id);
	return err;
}

static int report_busy(struct query *q, struct extrofs_in_use *req)
{
	struct extrofs_range __user *out = u64_to_user_ptr(req->used);
	u32 i, n = 0;

	for (i = 0; i < q->count; i++) {
		u64 base = q->first[i], end = base + (q->ranges[i].len >> PAGE_SHIFT);
		u64 from = find_next_bit(q->busy, end, base);

		while (from < end) {
			u64 to = find_next_zero_bit(q->busy, end, from);
			struct extrofs_range run = {
				.start = q->ranges[i].start + ((from - base) << PAGE_SHIFT),
				.len = (to - from) << PAGE_SHIFT,
			};

			if (n == req->used_count)
				return -ENOSPC;
			if (copy_to_user(&out[n++], &run, sizeof(run)))
				return -EFAULT;
			from = find_next_bit(q->busy, end, to);
			cond_resched();
		}
	}
	req->used_count = n;
	return 0;
}

static long extrofs_in_use(struct inode *dir, struct extrofs_in_use __user *arg)
{
	struct extrofs *fs = root_info(dir);
	struct extrofs_in_use req;
	struct query q = {};
	struct super_block *sb;
	struct inode *root;
	struct graft *g = NULL;
	u64 pages = 0, end = 0;
	int err = 0;
	u32 i;

	if (copy_from_user(&req, arg, sizeof(req)))
		return -EFAULT;
	/* Wait for a cleanup, which could still load inodes of removed paths. */
	if (mutex_lock_killable(&fs->reload))
		return -EINTR;
	root = fs->root;
	if (root)
		ihold(root);
	mutex_unlock(&fs->reload);
	if (!root)
		return -ENODEV;
	sb = root->i_sb;

	q.count = req.count;
	q.ranges = vmemdup_array_user(u64_to_user_ptr(req.ranges), q.count, sizeof(*q.ranges));
	if (IS_ERR(q.ranges)) {
		err = PTR_ERR(q.ranges);
		q.ranges = NULL;
		goto out;
	}
	q.first = kvmalloc_array(q.count, sizeof(*q.first), GFP_KERNEL);
	err = -ENOMEM;
	if (q.count && !q.first)
		goto out;
	err = -EINVAL;
	for (i = 0; i < q.count; i++) {
		struct extrofs_range *r = &q.ranges[i];

		if (!r->len || !PAGE_ALIGNED(r->start | r->len) || r->start < end ||
		    check_add_overflow(r->start, r->len, &end) ||
		    end > erofs_pos(sb, EROFS_SB(sb)->total_blocks))
			goto out;
		q.first[i] = pages;
		pages += r->len >> PAGE_SHIFT;
	}
	/* The bitmap functions take 32-bit positions. */
	if (pages > U32_MAX)
		goto out;
	err = -ENOMEM;
	q.busy = kvcalloc(BITS_TO_LONGS(pages), sizeof(long), GFP_KERNEL);
	if (pages && !q.busy)
		goto out;

	/* Inodes first. Pages outlive the last inode only if something else
	 * holds them, and the scan below finds that.
	 */
	err = mark_inode(&q, root);
	while (!err && (g = next_graft(fs, g, false)))
		err = mark_inode(&q, g->lower);
	if (g)
		iput(g->inode);
	if (!err)
		err = mark_dax(&q, sb);
	if (!err)
		err = report_busy(&q, &req);
	if (!err && put_user(req.used_count, &arg->used_count))
		err = -EFAULT;
out:
	iput(root);
	kvfree(q.ranges);
	kvfree(q.first);
	kvfree(q.busy);
	return err;
}

static long root_ioctl(struct file *file, unsigned int cmd, unsigned long arg)
{
	if (cmd != EXTROFS_RELOAD && cmd != EXTROFS_IN_USE)
		return ext4_fops->unlocked_ioctl(file, cmd, arg);
	if (!capable(CAP_SYS_ADMIN))
		return -EPERM;
	if (cmd == EXTROFS_RELOAD)
		return extrofs_reload(file_dentry(file), (void __user *)arg);
	return extrofs_in_use(file_inode(file), (void __user *)arg);
}

/* Mount */

static void copy_tables(struct super_block *sb)
{
	struct inode *root = d_inode(sb->s_root);

	guard(mutex)(&tables_lock);
	if (ext4_sops)
		return;
	ext4_iops = root->i_op;
	root_iops = *ext4_iops;
	root_iops.lookup = root_lookup;
	root_iops.unlink = root_unlink;
	root_iops.rmdir = root_rmdir;

	ext4_fops = root->i_fop;
	root_fops = *ext4_fops;
	root_fops.owner = THIS_MODULE;
	root_fops.iterate_shared = root_iterate;
	root_fops.llseek = root_llseek;
	root_fops.unlocked_ioctl = root_ioctl;

	extrofs_sops = *sb->s_op;
	extrofs_sops.drop_inode = extrofs_drop_inode;
	extrofs_sops.evict_inode = extrofs_evict_inode;
	extrofs_sops.free_inode = extrofs_free_inode;
	ext4_sops = sb->s_op;
}

/* The VFS reads the parent's inode whenever it adds a dentry. */
static struct dentry *make_probe_parent(struct super_block *sb)
{
	struct dentry *dentry = d_alloc_anon(sb);
	struct inode *inode;

	if (!dentry)
		return NULL;
	inode = new_inode(sb);
	if (!inode) {
		dput(dentry);
		return NULL;
	}
	inode->i_mode = S_IFDIR;
	inode->i_flags |= S_NOQUOTA;
	d_instantiate(dentry, inode);
	return dentry;
}

/* ext4 is mounted, but the VFS hasn't published the superblock yet. */
static int setup(struct super_block *sb)
{
	struct inode *root = d_inode(sb->s_root);
	struct extrofs *fs;

	/* Both change how ext4 hashes and compares names. */
	if (sb_has_encoding(sb) || IS_ENCRYPTED(root))
		return -EOPNOTSUPP;
	fs = kzalloc(sizeof(*fs), GFP_KERNEL);
	if (!fs)
		return -ENOMEM;
	mutex_init(&fs->reload);
	spin_lock_init(&fs->lock);
	INIT_LIST_HEAD(&fs->grafts);
	fs->probes = make_probe_parent(sb);
	if (!fs->probes) {
		kfree(fs);
		return -ENOMEM;
	}
	copy_tables(sb);
	root->i_private = fs;
	root->i_op = &root_iops;
	root->i_fop = &root_fops;
	/* Handles would truncate the inode numbers of grafts to 32 bits. */
	sb->s_export_op = NULL;
	sb->s_op = &extrofs_sops;
	return 0;
}

static int extrofs_get_tree(struct fs_context *fc)
{
	struct super_block *sb;
	int err = ext4_context_ops->get_tree(fc);

	if (err)
		return err;
	sb = fc->root->d_sb;
	if (sb->s_op == &extrofs_sops)
		return 0;
	err = setup(sb);
	if (err) {
		dput(fc->root);
		fc->root = NULL;
		deactivate_locked_super(sb);
	}
	return err;
}

static int extrofs_init_fs_context(struct fs_context *fc)
{
	int err = ext4_type->init_fs_context(fc);

	if (err)
		return err;
	guard(mutex)(&tables_lock);
	if (!ext4_context_ops) {
		context_ops = *fc->ops;
		context_ops.get_tree = extrofs_get_tree;
		ext4_context_ops = fc->ops;
	}
	fc->ops = &context_ops;
	return 0;
}

static void extrofs_kill_sb(struct super_block *sb)
{
	struct extrofs *fs = NULL;

	if (sb->s_op == &extrofs_sops) {
		fs = root_info(d_inode(sb->s_root));
		dput(fs->probes);
	}
	ext4_type->kill_sb(sb);
	if (!fs)
		return;
	iput(fs->root);
	mntput(fs->mnt);
	kfree(fs);
}

static struct file_system_type extrofs_type = {
	.owner = THIS_MODULE,
	.name = "extrofs",
	.init_fs_context = extrofs_init_fs_context,
	.kill_sb = extrofs_kill_sb,
	.fs_flags = FS_REQUIRES_DEV | FS_MGTIME,
};
MODULE_ALIAS_FS("extrofs");

static int __init extrofs_init(void)
{
	int err;

	graft_file_fops = erofs_file_fops;
	graft_file_fops.owner = THIS_MODULE;
	graft_file_fops.read_iter = graft_read_iter;
	graft_file_fops.unlocked_ioctl = NULL;
	graft_file_fops.compat_ioctl = NULL;

	/* Holds a reference on the ext4 module. */
	ext4_type = get_fs_type("ext4");
	if (!ext4_type)
		return -ENODEV;
	extrofs_type.parameters = ext4_type->parameters;
	err = register_filesystem(&extrofs_type);
	if (err)
		module_put(ext4_type->owner);
	return err;
}

static void __exit extrofs_exit(void)
{
	unregister_filesystem(&extrofs_type);
	/* Wait for extrofs_free_inode. */
	rcu_barrier();
	module_put(ext4_type->owner);
}

module_init(extrofs_init);
module_exit(extrofs_exit);
MODULE_SOFTDEP("pre: ext4");
MODULE_DESCRIPTION("ext4 with an EROFS directory merged into its root");
MODULE_LICENSE("GPL");
