#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
# Work on private copies of Linux 6.18 fs/{ext4,erofs}. Build with
# make -C "$build" M="$PWD/fs/ext4" modules to produce fs/ext4/storefs.ko.
set -eu
src=${1:-$(dirname "$(realpath "$0")")}

# Register only StoreFS. Keep ext4's on-disk format and private types.
patch -p1 --fuzz=0 < "$src/storefs.patch"
cp "$src/storefs.h" "$src/pasiv-dax.c" fs/ext4/
cp "$src/storefs.c" fs/ext4/store.c

# KMEM_CACHE derives its global slab name from the structure name.
sed -i 's/KMEM_CACHE(/STOREFS_CACHE(/g' fs/ext4/*.c

# Use the same fault implementation as the physical EROFS driver.
cp -r fs/erofs fs/ext4/image
(cd fs/ext4/image && patch -p3 --fuzz=0 < "$src/erofs-shared-dax.patch")
cd fs/ext4/image

# Keep the layout of the physical driver's structures, including ZIP fields.
# Only build uncompressed read paths. No second registration, iget, trace
# points, sysfs, mount handling, compression workers or global caches.
sed -i '
  /#define EROFS_SB(sb)/i struct super_block *storefs_image_sb(struct inode *inode);\nint erofs_fill_inode(struct inode *inode);
  s/(inode)->i_sb/storefs_image_sb(inode)/g
  s/inode->i_sb/storefs_image_sb(inode)/g
' internal.h
sed -i '
  s/static int erofs_fill_inode/int erofs_fill_inode/
  /^static ino_t erofs_squash_ino/,/^int erofs_getattr/{ /^int erofs_getattr/!d; }
  /ino_t is 32-bits/{ N; s/.*/ * StoreFS provides iget./; }
' inode.c
sed -i '/^static struct dentry \*erofs_lookup/,$d' namei.c
sed -i '/^void erofs_xattr_prefixes_cleanup/,/^#ifdef CONFIG_EROFS_FS_POSIX_ACL/{ /^#ifdef CONFIG_EROFS_FS_POSIX_ACL/!d; }' xattr.c
sed -n '1,/#define CREATE_TRACE_POINTS/{ /#define CREATE_TRACE_POINTS/!p; }
  /^void _erofs_printk/,/^}/p' super.c > helpers.c
for file in data.c inode.c dir.c namei.c xattr.c fileio.c; do
  sed -i '
    /#include <trace\/events\/erofs.h>/d
    /trace_erofs_readahead(/{ N; d; }
    /trace_erofs_/d
    s/dir->i_sb/storefs_image_sb(dir)/g
    s/inode->i_sb/storefs_image_sb(inode)/g
    s/dentry->d_sb/storefs_image_sb(d_inode(dentry))/g
    s/^#ifdef CONFIG_EROFS_FS_ZIP$/#if 0/
  ' "$file"
done
