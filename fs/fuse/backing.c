// SPDX-License-Identifier: GPL-2.0
/*
 * Android FUSE backing inodes and lookup filters.
 * Based on Android common FUSE-BPF, Copyright 2021 Google LLC.
 */
#include "fuse_i.h"

#include <linux/bpf.h>
#include <linux/fs_stack.h>
#include <linux/namei.h>
#include <linux/security.h>
#include <linux/random.h>

static const struct inode_operations backing_symlink_iops;

static void copy_lower_attrs(struct inode *inode, struct inode *lower)
{
	inode->i_mode = lower->i_mode;
	inode->i_uid = lower->i_uid;
	inode->i_gid = lower->i_gid;
	set_nlink(inode, lower->i_nlink);
	fsstack_copy_attr_times(inode, lower);
	fsstack_copy_inode_size(inode, lower);
}

/* A lower path and its policy must remain paired until the last close.
 * Never merge these inodes with a daemon inode or another filter domain.
 */
struct inode *fuse_bpf_inode(struct super_block *sb, struct path *path,
			     struct bpf_prog *prog, u64 nodeid)
{
	struct inode *lower = d_inode(path->dentry);
	struct fuse_inode *fi;
	struct inode *inode;

	if (!lower || !fuse_valid_type(lower->i_mode))
		return ERR_PTR(-EOPNOTSUPP);
	if (!S_ISDIR(lower->i_mode) && !S_ISREG(lower->i_mode) &&
	    !get_fuse_conn_super(sb)->backing_root)
		return ERR_PTR(-EOPNOTSUPP);
	if ((S_ISBLK(lower->i_mode) || S_ISCHR(lower->i_mode)) && !may_open_dev(path))
		return ERR_PTR(-EACCES);
	inode = new_inode(sb);
	if (!inode)
		return ERR_PTR(-ENOMEM);

	fi = get_fuse_inode(inode);
	fi->nodeid = nodeid;
	fi->nlookup = nodeid && nodeid != FUSE_ROOT_ID;
	fi->lower = *path;
	path_get(&fi->lower);
	fi->lower_seq = read_seqcount_begin(&path->dentry->d_seq);
	if (prog) {
		bpf_prog_inc(prog);
		fi->bpf = prog;
	}
	inode->i_ino = lower->i_ino;
	inode->i_flags |= S_NOATIME | S_NOCMTIME;
	copy_lower_attrs(inode, lower);
	if (S_ISDIR(inode->i_mode)) {
		inode->i_op = &fuse_backing_dir_iops;
		inode->i_fop = &fuse_backing_dir_fops;
	} else if (S_ISLNK(inode->i_mode)) {
		inode->i_op = &backing_symlink_iops;
	} else if (special_file(inode->i_mode)) {
		inode->i_op = &fuse_backing_file_iops;
		init_special_inode(inode, inode->i_mode, lower->i_rdev);
	} else {
		fuse_init_file_inode(inode);
		inode->i_op = &fuse_backing_file_iops;
		inode->i_fop = &fuse_backing_file_fops;
	}
	/* A lower inode can appear in more than one filter domain. */
	fi->backing_cookie = 0;
	if (get_fuse_conn_super(sb)->backing_root && !prog &&
	    (nodeid == FUSE_ROOT_ID ||
	     (sb->s_root && !get_fuse_inode(d_inode(sb->s_root))->bpf))) {
		fi->backing_cookie = get_random_u64() ?: 1;
		__insert_inode_hash(inode, fi->backing_cookie);
	}
	return inode;
}

void fuse_bpf_evict(struct fuse_inode *fi)
{
	if (fi->bpf)
		bpf_prog_put(fi->bpf);
	if (fi->lower.dentry)
		path_put(&fi->lower);
}

static void backing_attr(struct fuse_attr *attr, const struct kstat *st)
{
	attr->ino = st->ino;
	attr->mode = st->mode;
	attr->size = st->size;
	attr->blocks = st->blocks;
	attr->nlink = st->nlink;
	attr->atime = st->atime.tv_sec;
	attr->atimensec = st->atime.tv_nsec;
	attr->mtime = st->mtime.tv_sec;
	attr->mtimensec = st->mtime.tv_nsec;
	attr->ctime = st->ctime.tv_sec;
	attr->ctimensec = st->ctime.tv_nsec;
	attr->blksize = st->blksize;
	attr->rdev = new_encode_dev(st->rdev);
	attr->uid = from_kuid_munged(&init_user_ns, st->uid);
	attr->gid = from_kgid_munged(&init_user_ns, st->gid);
}

static int backing_permission(struct inode *inode, int mask)
{
	struct fuse_conn *fc = get_fuse_conn(inode);
	struct fuse_access_in in = { .mask = mask };
	struct fuse_args args = {};
	int post, err;

	if (!READ_ONCE(fc->connected) || fuse_is_bad(inode))
		return -EIO;
	if (!fuse_allow_current_process(fc))
		return -EACCES;
	if (mask & MAY_NOT_BLOCK)
		return -ECHILD;
	post = fuse_bpf_begin(inode, &args, FUSE_ACCESS, &in, sizeof(in));
	if (post < 0)
		return post;
	if (post == FUSE_BPF_DAEMON)
		return fuse_access(inode, mask);
	err = inode_permission(d_inode(get_fuse_inode(inode)->lower.dentry), mask);
	return post ? fuse_bpf_after(inode, &args, err) : err;
}

static int backing_getattr(const struct path *path, struct kstat *stat,
			   u32 mask, unsigned int flags)
{
	struct inode *inode = d_inode(path->dentry);
	struct path *lower = &get_fuse_inode(inode)->lower;
	struct fuse_getattr_in in = { .getattr_flags = flags };
	struct fuse_attr_out out = {};
	struct fuse_args args = {};
	int post, err;

	if (!fuse_allow_current_process(get_fuse_conn(inode)))
		return -EACCES;
	post = fuse_bpf_begin(inode, &args, FUSE_GETATTR, &in, sizeof(in));
	if (post < 0)
		return post;
	if (post == FUSE_BPF_DAEMON)
		return fuse_dir_inode_operations.getattr(path, stat, mask, flags);
	err = vfs_getattr(lower, stat, mask, flags);
	if (!err) {
		stat->dev = inode->i_sb->s_dev;
		if (post)
			backing_attr(&out.attr, stat);
	}
	err = fuse_bpf_finish(inode, &args, post, err, &out, sizeof(out));
	if (!err && post) {
		if (fuse_invalid_attr(&out.attr) ||
		    ((out.attr.mode ^ inode->i_mode) & S_IFMT))
			return -EIO;
		fuse_fillattr(inode, &out.attr, stat);
	}
	return err;
}

static int backing_setattr(struct dentry *entry, struct iattr *attr)
{
	struct inode *inode = d_inode(entry);
	struct path *lower = &get_fuse_inode(inode)->lower;
	struct inode *target = d_inode(lower->dentry);
	struct iattr change = *attr;
	struct fuse_setattr_in in = {};
	struct fuse_attr_out out = {};
	struct fuse_args args = {};
	int post, err;

	if (!fuse_allow_current_process(get_fuse_conn(inode)))
		return -EACCES;
	if (special_file(inode->i_mode) && (attr->ia_valid & ATTR_FILE))
		return -EOPNOTSUPP;
	if (attr->ia_valid & ATTR_FILE) {
		if (!attr->ia_file || file_inode(attr->ia_file) != inode ||
		    !attr->ia_file->private_data)
			return -EBADF;
		change.ia_file = fuse_file_data(attr->ia_file)->backing_file;
		in.fh = fuse_file_data(attr->ia_file)->fh;
		in.valid |= FATTR_FH;
	}
	fuse_iattr_to_fattr(attr, &in, true);
	post = fuse_bpf_begin(inode, &args, FUSE_SETATTR, &in, sizeof(in));
	if (post < 0)
		return post;
	if (post == FUSE_BPF_DAEMON ||
	    (!post && (attr->ia_valid & ATTR_FILE) && !change.ia_file))
		return fuse_dir_inode_operations.setattr(entry, attr);
	if ((attr->ia_valid & ATTR_FILE) && !change.ia_file)
		return -EBADF;
	err = mnt_want_write(lower->mnt);
	if (err)
		return err;
	inode_lock(target);
	err = setattr_prepare(lower->dentry, &change);
	if (!err && (change.ia_valid & ATTR_SIZE))
		err = security_path_truncate(lower);
	if (!err && (change.ia_valid & ATTR_MODE))
		err = security_path_chmod(lower, change.ia_mode);
	if (!err && (change.ia_valid & (ATTR_UID | ATTR_GID)))
		err = security_path_chown(lower, change.ia_uid, change.ia_gid);
	if (!err)
		err = notify_change(lower->dentry, &change, NULL);
	if (!err)
		copy_lower_attrs(inode, target);
	inode_unlock(target);
	mnt_drop_write(lower->mnt);
	if (!err && post) {
		struct kstat stat = {};

		generic_fillattr(target, &stat);
		backing_attr(&out.attr, &stat);
	}
	return fuse_bpf_finish(inode, &args, post, err, &out, sizeof(out));
}

static int lookup_before(struct inode *dir, const struct qstr *name,
			 struct fuse_args *args)
{
	args->in.h.opcode = FUSE_LOOKUP;
	args->in.numargs = 1;
	args->in.args[0] = (struct fuse_in_arg) { name->len + 1, name->name };
	args->out.argvar = true;
	return fuse_bpf_before(dir, args);
}

static int lookup_after(struct inode *dir, struct fuse_args *args,
			struct path *path, struct fuse_bpf_entry *entry,
			struct bpf_prog **prog, struct fuse_entry_out *out)
{
	struct fuse_entry_bpf_out *action = &entry->out;
	struct kstat stat = {};
	int err, ret;

	if (IS_ERR(path->dentry))
		err = PTR_ERR(path->dentry);
	else if (d_is_negative(path->dentry))
		err = -ENOENT;
	else
		err = vfs_getattr(path, &stat, STATX_BASIC_STATS, 0);
	if (!err)
		backing_attr(&out->attr, &stat);

	args->bpf_entry = entry;
	args->out.numargs = 2;
	args->out.args[0] = (struct fuse_arg) { sizeof(*out), out };
	args->out.args[1] = (struct fuse_arg) { sizeof(*action), action };
	ret = fuse_bpf_after(dir, args, err);
	if (ret < 0)
		return ret;
	if (ret != sizeof(*action) || out->nodeid == FUSE_ROOT_ID ||
	    action->backing_action > FUSE_ACTION_REPLACE ||
	    (action->backing_action == FUSE_ACTION_REPLACE && !entry->file))
		return -EIO;
	if (entry->file && ((file_inode(entry->file)->i_mode ^ stat.mode) & S_IFMT))
		return -EIO;
	if (action->bpf_action == FUSE_ACTION_REMOVE)
		*prog = NULL;
	else if (action->bpf_action == FUSE_ACTION_REPLACE && entry->prog)
		*prog = entry->prog;
	else if (action->bpf_action != FUSE_ACTION_KEEP)
		return -EOPNOTSUPP;
	return 0;
}

static bool matches_lower(struct dentry *lower, struct dentry *parent,
			  const struct qstr *name)
{
	bool match;

	spin_lock(&lower->d_lock);
	match = !d_unhashed(lower) && lower->d_parent == parent &&
		lower->d_name.len == name->len &&
		!memcmp(lower->d_name.name, name->name, name->len);
	spin_unlock(&lower->d_lock);
	return match;
}

static struct dentry *backing_lookup(struct inode *dir, struct dentry *entry,
				     unsigned int flags)
{
	struct path *parent = &get_fuse_inode(dir)->lower;
	struct path path = { .mnt = parent->mnt };
	struct fuse_bpf_entry bpf = {};
	struct fuse_entry_out out = {};
	struct inode *inode = NULL;
	struct fuse_forget_link *forget = NULL;
	struct bpf_prog *prog = get_fuse_inode(dir)->bpf;
	struct fuse_args args = {};
	int post, err = 0;

	if (entry->d_name.len > NAME_MAX)
		return ERR_PTR(-ENAMETOOLONG);
	post = lookup_before(dir, &entry->d_name, &args);
	if (post < 0)
		return ERR_PTR(post);
	if (post == FUSE_BPF_DAEMON)
		return fuse_dir_inode_operations.lookup(dir, entry, flags);
	if (post) {
		forget = fuse_alloc_forget();
		if (!forget)
			return ERR_PTR(-ENOMEM);
	}
	path.dentry = lookup_one_len_unlocked(entry->d_name.name, parent->dentry,
					      entry->d_name.len);
	if (post)
		err = lookup_after(dir, &args, &path, &bpf, &prog, &out);
	if (IS_ERR(path.dentry)) {
		kfree(forget);
		fuse_bpf_entry_put(&bpf);
		return err ? ERR_PTR(err) : path.dentry;
	}
	if (err && !(err == -ENOENT && d_is_negative(path.dentry))) {
		inode = ERR_PTR(err);
	} else if (d_is_positive(path.dentry)) {
		struct path *selected = bpf.file ? &bpf.file->f_path : &path;

		if (!matches_lower(path.dentry, parent->dentry, &entry->d_name)) {
			inode = ERR_PTR(-ESTALE);
		} else if (bpf.out.backing_action == FUSE_ACTION_REMOVE) {
			if (!out.nodeid || fuse_invalid_attr(&out.attr) ||
			    ((out.attr.mode ^ d_inode(path.dentry)->i_mode) & S_IFMT))
				inode = ERR_PTR(-EIO);
			else {
				inode = fuse_iget(dir->i_sb, out.nodeid, out.generation,
						  &out.attr, 0, 0);
				if (!inode)
					inode = ERR_PTR(-ENOMEM);
			}
		} else {
			inode = fuse_bpf_inode(dir->i_sb, selected, prog, out.nodeid);
			if (!IS_ERR(inode))
				inode->i_generation = out.generation;
		}
	}
	fuse_bpf_entry_put(&bpf);
	dput(path.dentry);
	if (IS_ERR(inode) && !err && out.nodeid)
		fuse_queue_forget(get_fuse_conn(dir), forget, out.nodeid, 1);
	else
		kfree(forget);
	if (IS_ERR(inode))
		return ERR_CAST(inode);
	return d_splice_alias(inode, entry);
}

int fuse_bpf_revalidate(struct dentry *entry, unsigned int flags)
{
	struct inode *inode = d_inode(entry);
	struct path *path = &get_fuse_inode(inode)->lower;
	struct dentry *parent;
	struct inode *dir;
	int ret = 1;

	if (fuse_is_bad(inode) || d_unhashed(path->dentry))
		return 0;
	if (path->dentry->d_flags & DCACHE_OP_REVALIDATE) {
		ret = path->dentry->d_op->d_revalidate(path->dentry, flags);
		if (ret <= 0)
			return ret;
	}
	parent = dget_parent(entry);
	dir = d_inode(parent);
	if (!fuse_backed(dir)) {
		ret = S_ISDIR(inode->i_mode) && get_node_id(inode) &&
			!read_seqcount_retry(&path->dentry->d_seq,
					     get_fuse_inode(inode)->lower_seq);
	} else {
		struct path *base = &get_fuse_inode(dir)->lower;
		struct name_snapshot snapshot;
		struct qstr name;

		take_dentry_name_snapshot(&snapshot, entry);
		name.name = snapshot.name;
		name.len = strlen(snapshot.name);
		ret = matches_lower(path->dentry, base->dentry, &name);
		/* A cached allow from one UID cannot authorize another UID. */
		if (ret && get_fuse_inode(dir)->bpf) {
			struct bpf_prog *prog = get_fuse_inode(dir)->bpf;
			struct fuse_bpf_entry bpf = {};
			struct fuse_entry_out out = {};
			struct fuse_args args = {};
			struct fuse_forget_link *forget;

			ret = lookup_before(dir, &name, &args);
			if (ret == FUSE_BPF_DAEMON) {
				ret = 0;
				goto release_name;
			}
			if (ret > 0) {
				forget = fuse_alloc_forget();
				if (!forget) {
					ret = -ENOMEM;
					goto release_name;
				}
				ret = lookup_after(dir, &args, path, &bpf, &prog, &out);
				if (!ret && out.nodeid)
					fuse_queue_forget(get_fuse_conn(dir), forget,
							  out.nodeid, 1);
				else
					kfree(forget);
			}
			if (!ret)
				ret = bpf.out.backing_action == FUSE_ACTION_KEEP &&
					out.nodeid == get_node_id(inode) &&
					prog == get_fuse_inode(inode)->bpf &&
					matches_lower(path->dentry, base->dentry, &name);
			fuse_bpf_entry_put(&bpf);
		}
release_name:
		release_dentry_name_snapshot(&snapshot);
	}
	dput(parent);
	return ret;
}

static int create_lower(struct inode *dir, struct dentry *entry,
				umode_t mode, bool excl, const char *link,
				struct dentry *source, dev_t rdev)
{
	struct path *base = &get_fuse_inode(dir)->lower;
	struct inode *parent = d_inode(base->dentry);
	struct path path = { .mnt = base->mnt };
	struct inode *inode;
	int err;

	if ((S_ISBLK(mode) || S_ISCHR(mode)) && !may_open_dev(base))
		return -EACCES;
	err = mnt_want_write(base->mnt);
	if (err)
		return err;
	inode_lock_nested(parent, I_MUTEX_PARENT);
	path.dentry = lookup_one_len(entry->d_name.name, base->dentry,
				     entry->d_name.len);
	err = PTR_ERR(path.dentry);
	if (IS_ERR(path.dentry))
		goto unlock;
	err = -EEXIST;
	if (d_is_positive(path.dentry))
		goto put;
	if (!IS_POSIXACL(parent))
		mode &= ~current_umask();
	if (link) {
		err = security_path_symlink(base, path.dentry, link);
		if (!err)
			err = vfs_symlink(parent, path.dentry, link);
	} else if (source) {
		struct dentry *old = get_fuse_inode(d_inode(source))->lower.dentry;

		err = security_path_link(old, base, path.dentry);
		if (!err)
			err = vfs_link(old, parent, path.dentry, NULL);
		if (!err)
			copy_lower_attrs(d_inode(source), d_inode(old));
	} else if (S_ISDIR(mode)) {
		mode &= ~S_IFMT;
		err = security_path_mkdir(base, path.dentry, mode);
		if (!err)
			err = vfs_mkdir(parent, path.dentry, mode);
	} else if (special_file(mode)) {
		err = security_path_mknod(base, path.dentry, mode, rdev);
		if (!err)
			err = vfs_mknod(parent, path.dentry, mode, rdev);
	} else {
		err = security_path_mknod(base, path.dentry, mode | S_IFREG, 0);
		if (!err)
			err = vfs_create(parent, path.dentry, mode, excl);
	}
	if (err)
		goto put;
	inode = fuse_bpf_inode(dir->i_sb, &path, get_fuse_inode(dir)->bpf, 0);
	if (IS_ERR(inode)) {
		err = PTR_ERR(inode);
		d_drop(entry);
	} else {
		/* Keep the new inode private until its filter has accepted it. */
		d_drop(entry);
		d_instantiate(entry, inode);
		copy_lower_attrs(dir, parent);
	}
put:
	dput(path.dentry);
unlock:
	inode_unlock(parent);
	mnt_drop_write(base->mnt);
	return err;
}

static int set_created_id(struct inode *inode, const struct fuse_entry_out *out)
{
	struct fuse_inode *fi = get_fuse_inode(inode);

	if (out->nodeid == FUSE_ROOT_ID)
		return -EIO;
	if (out->nodeid) {
		fi->nodeid = out->nodeid;
		fi->nlookup = 1;
		inode->i_generation = out->generation;
	}
	return 0;
}

int fuse_bpf_create_open(struct inode *dir, struct dentry *entry, struct file *file,
			 unsigned int flags, umode_t mode, int *opened)
{
	struct fuse_create_in in = {
		.flags = flags & ~O_NOCTTY, .mode = mode, .umask = current_umask(),
	};
	struct fuse_entry_out out = {};
	struct fuse_open_out open = {};
	struct fuse_args args = {};
	int post, err;

	args.in.h.opcode = FUSE_CREATE;
	args.in.numargs = 2;
	args.in.args[0] = (struct fuse_in_arg) { sizeof(in), &in };
	args.in.args[1] = (struct fuse_in_arg) { entry->d_name.len + 1, entry->d_name.name };
	post = fuse_bpf_before(dir, &args);
	if (post < 0 || post == FUSE_BPF_DAEMON)
		return post;
	if (in.flags != (flags & ~O_NOCTTY) || in.umask != current_umask() ||
	    (in.mode & ~mode) || !S_ISREG(in.mode))
		return -EINVAL;
	err = create_lower(dir, entry, in.mode, true, NULL, NULL, 0);
	if (!err)
		err = finish_open(file, entry, fuse_bpf_open_created, opened);
	if (post) {
		if (!err) {
			struct kstat stat = {};

			generic_fillattr(d_inode(entry), &stat);
			backing_attr(&out.attr, &stat);
		}
		args.out.numargs = 2;
		args.out.args[0] = (struct fuse_arg) { sizeof(out), &out };
		args.out.args[1] = (struct fuse_arg) { sizeof(open), &open };
		err = fuse_bpf_after(dir, &args, err);
		if (!err)
			err = set_created_id(d_inode(entry), &out);
		if (!err) {
			struct fuse_file *ff = fuse_file_data(file);

			ff->nodeid = out.nodeid;
			ff->fh = open.fh;
		}
	}
	if (!err)
		d_rehash(entry);
	return err;
}

static int backing_create_entry(struct inode *dir, struct dentry *entry,
				umode_t mode, bool excl, const char *link,
				struct dentry *source, dev_t rdev)
{
	struct path *base = &get_fuse_inode(dir)->lower;
	struct fuse_mkdir_in mkdir_in = { .mode = mode & ~S_IFMT, .umask = current_umask() };
	struct fuse_mknod_in mknod_in = { .mode = mode, .umask = current_umask() };
	struct fuse_link_in link_in = {};
	struct fuse_entry_out out = {};
	struct fuse_in_arg name = { entry->d_name.len + 1, entry->d_name.name };
	struct fuse_args args = {};
	int post, err;

	if ((link || source || special_file(mode)) && !get_fuse_conn(dir)->backing_root)
		return -EOPNOTSUPP;
	mknod_in.rdev = new_encode_dev(rdev);
	args.in.numargs = 2;
	args.in.args[1] = name;
	if (link) {
		args.in.h.opcode = FUSE_SYMLINK;
		args.in.args[0] = name;
		args.in.args[1] = (struct fuse_in_arg) { strlen(link) + 1, link };
	} else if (source) {
		struct inode *old = d_inode(source);

		if (!fuse_backed(old) || get_fuse_inode(old)->lower.mnt != base->mnt ||
		    get_fuse_inode(old)->bpf != get_fuse_inode(dir)->bpf)
			return -EXDEV;
		link_in.oldnodeid = get_node_id(old);
		args.in.h.opcode = FUSE_LINK;
		args.in.args[0] = (struct fuse_in_arg) { sizeof(link_in), &link_in };
	} else if (S_ISDIR(mode)) {
		args.in.h.opcode = FUSE_MKDIR;
		args.in.args[0] = (struct fuse_in_arg) { sizeof(mkdir_in), &mkdir_in };
	} else {
		args.in.h.opcode = FUSE_MKNOD;
		args.in.args[0] = (struct fuse_in_arg) { sizeof(mknod_in), &mknod_in };
	}
	post = fuse_bpf_before(dir, &args);
	if (post == FUSE_BPF_DAEMON) {
		if (link)
			return fuse_dir_inode_operations.symlink(dir, entry, link);
		if (source)
			return link_in.oldnodeid ?
				fuse_dir_inode_operations.link(source, dir, entry) : -ESTALE;
		if (S_ISDIR(mode))
			return fuse_dir_inode_operations.mkdir(dir, entry, mode & ~S_IFMT);
		return fuse_dir_inode_operations.mknod(dir, entry, mode, rdev);
	}
	if (post < 0)
		return post;
	if (S_ISDIR(mode)) {
		if (mkdir_in.umask != current_umask() ||
		    (mkdir_in.mode & ~(mode & ~S_IFMT)))
			return -EINVAL;
		mode = S_IFDIR | mkdir_in.mode;
	} else if (!source && !link) {
		if (mknod_in.umask != current_umask() ||
		    mknod_in.rdev != new_encode_dev(rdev) ||
		    (mknod_in.mode & ~mode) || ((mknod_in.mode ^ mode) & S_IFMT))
			return -EINVAL;
		mode = mknod_in.mode;
	}
	err = create_lower(dir, entry, mode, excl, link, source, rdev);
	if (!err && post) {
		struct kstat stat = {};

		generic_fillattr(d_inode(entry), &stat);
		backing_attr(&out.attr, &stat);
	}
	err = fuse_bpf_finish(dir, &args, post, err, &out, sizeof(out));
	if (!err && post)
		err = set_created_id(d_inode(entry), &out);
	if (!err)
		d_rehash(entry);
	return err;
}

static int backing_create(struct inode *dir, struct dentry *entry,
			  umode_t mode, bool excl)
{
	return backing_create_entry(dir, entry, mode | S_IFREG, excl, NULL, NULL, 0);
}

static int backing_mknod(struct inode *dir, struct dentry *entry, umode_t mode, dev_t rdev)
{
	if (!special_file(mode) && !S_ISREG(mode))
		return -EINVAL;
	return backing_create_entry(dir, entry, mode, true, NULL, NULL, rdev);
}

static int backing_mkdir(struct inode *dir, struct dentry *entry, umode_t mode)
{
	return backing_create_entry(dir, entry, mode | S_IFDIR, true, NULL, NULL, 0);
}

static int backing_link(struct dentry *old, struct inode *dir, struct dentry *entry)
{
	return backing_create_entry(dir, entry, 0, true, NULL, old, 0);
}

static int backing_symlink(struct inode *dir, struct dentry *entry, const char *link)
{
	return backing_create_entry(dir, entry, 0, true, link, NULL, 0);
}

static const char *backing_get_link(struct dentry *entry, struct inode *inode,
				    struct delayed_call *done)
{
	struct name_snapshot name;
	const char *link;
	struct fuse_args args = {};
	int post, err;

	if (!entry)
		return ERR_PTR(-ECHILD);
	take_dentry_name_snapshot(&name, entry);
	post = fuse_bpf_begin(inode, &args, FUSE_READLINK, name.name, strlen(name.name) + 1);
	if (post < 0) {
		link = ERR_PTR(post);
	} else if (post == FUSE_BPF_DAEMON) {
		link = fuse_symlink_inode_operations.get_link(entry, inode, done);
	} else {
		link = vfs_get_link(get_fuse_inode(inode)->lower.dentry, done);
		if (post) {
			err = fuse_bpf_after(inode, &args, PTR_ERR_OR_ZERO(link));
			if (err) {
				do_delayed_call(done);
				clear_delayed_call(done);
				link = ERR_PTR(err);
			}
		}
	}
	release_dentry_name_snapshot(&name);
	return link;
}

static int backing_remove(struct inode *dir, struct dentry *entry, bool is_dir)
{
	struct path *base = &get_fuse_inode(dir)->lower;
	struct inode *parent = d_inode(base->dentry);
	struct dentry *lower = get_fuse_inode(d_inode(entry))->lower.dentry;
	struct dentry *child;
	struct fuse_args args = {};
	int post, err;

	post = fuse_bpf_begin(dir, &args, is_dir ? FUSE_RMDIR : FUSE_UNLINK,
			      entry->d_name.name, entry->d_name.len + 1);
	if (post < 0)
		return post;

	if (post == FUSE_BPF_DAEMON)
		return is_dir ? fuse_dir_inode_operations.rmdir(dir, entry) :
				fuse_dir_inode_operations.unlink(dir, entry);
	err = mnt_want_write(base->mnt);
	if (err)
		return err;
	inode_lock_nested(parent, I_MUTEX_PARENT);
	child = lookup_one_len(entry->d_name.name, base->dentry, entry->d_name.len);
	err = PTR_ERR(child);
	if (IS_ERR(child))
		goto unlock;
	if (child != lower) {
		err = -ESTALE;
	} else if (is_dir) {
		err = security_path_rmdir(base, child);
		if (!err)
			err = vfs_rmdir(parent, child);
	} else {
		err = security_path_unlink(base, child);
		if (!err)
			err = vfs_unlink(parent, child, NULL);
	}
	if (!err) {
		copy_lower_attrs(dir, parent);
		copy_lower_attrs(d_inode(entry), d_inode(lower));
	}
	dput(child);
unlock:
	inode_unlock(parent);
	mnt_drop_write(base->mnt);
	return post ? fuse_bpf_after(dir, &args, err) : err;
}

static int backing_unlink(struct inode *dir, struct dentry *entry)
{
	return backing_remove(dir, entry, false);
}

static int backing_rmdir(struct inode *dir, struct dentry *entry)
{
	return backing_remove(dir, entry, true);
}

static int backing_rename(struct inode *dir, struct dentry *entry,
			  struct inode *dest, struct dentry *target,
			  unsigned int flags)
{
	struct path *from = &get_fuse_inode(dir)->lower;
	struct path *to = &get_fuse_inode(dest)->lower;
	struct dentry *old, *new, *trap;
	struct fuse_rename2_in in = { .newdir = get_node_id(dest), .flags = flags };
	struct fuse_args args = {};
	int post, err;

	if (!fuse_backed(dest) || from->mnt != to->mnt ||
	    get_fuse_inode(dir)->bpf != get_fuse_inode(dest)->bpf)
		return -EXDEV;
	if (flags & ~(RENAME_NOREPLACE | RENAME_EXCHANGE))
		return -EINVAL;
	args.in.h.opcode = flags ? FUSE_RENAME2 : FUSE_RENAME;
	args.in.numargs = 3;
	args.in.args[0] = (struct fuse_in_arg) {
		flags ? sizeof(in) : sizeof(struct fuse_rename_in), &in
	};
	args.in.args[1] = (struct fuse_in_arg) { entry->d_name.len + 1, entry->d_name.name };
	args.in.args[2] = (struct fuse_in_arg) { target->d_name.len + 1, target->d_name.name };
	post = fuse_bpf_before(dir, &args);
	if (post < 0)
		return post;
	if (post == FUSE_BPF_DAEMON) {
		if (!in.newdir)
			return -ESTALE;
		return fuse_dir_inode_operations.rename(dir, entry, dest, target, flags);
	}
	err = mnt_want_write(from->mnt);
	if (err)
		return err;
	trap = lock_rename(to->dentry, from->dentry);
	old = lookup_one_len(entry->d_name.name, from->dentry, entry->d_name.len);
	err = PTR_ERR(old);
	if (IS_ERR(old))
		goto unlock;
	if (old == trap || old != get_fuse_inode(d_inode(entry))->lower.dentry) {
		err = -ESTALE;
		goto put_old;
	}

	new = lookup_one_len(target->d_name.name, to->dentry, target->d_name.len);
	err = PTR_ERR(new);
	if (IS_ERR(new))
		goto put_old;
	if (new == trap || d_is_positive(new) != d_is_positive(target) ||
	    (d_is_positive(new) && new != get_fuse_inode(d_inode(target))->lower.dentry)) {
		err = -ESTALE;
		goto put_new;
	}
	if ((flags & RENAME_NOREPLACE) && d_is_positive(new)) {
		err = -EEXIST;
		goto put_new;
	}
	if ((flags & RENAME_EXCHANGE) && d_is_negative(new)) {
		err = -ENOENT;
		goto put_new;
	}
	err = security_path_rename(from, old, to, new, flags);
	if (!err)
		err = vfs_rename(d_inode(from->dentry), old, d_inode(to->dentry),
				 new, NULL, flags);
	if (!err) {
		copy_lower_attrs(dir, d_inode(from->dentry));
		copy_lower_attrs(dest, d_inode(to->dentry));
	}
put_new:
	dput(new);
put_old:
	dput(old);
unlock:
	unlock_rename(to->dentry, from->dentry);
	mnt_drop_write(from->mnt);
	return post ? fuse_bpf_after(dir, &args, err) : err;
}

const struct inode_operations fuse_backing_dir_iops = {
	.lookup		= backing_lookup,
	.atomic_open	= fuse_atomic_open,
	.permission	= backing_permission,
	.getattr	= backing_getattr,
	.setattr	= backing_setattr,
	.listxattr	= fuse_listxattr,
	.create		= backing_create,
	.mknod		= backing_mknod,
	.link		= backing_link,
	.symlink	= backing_symlink,
	.mkdir		= backing_mkdir,
	.rmdir		= backing_rmdir,
	.unlink		= backing_unlink,
	.rename		= backing_rename,
};

static const struct inode_operations backing_symlink_iops = {
	.get_link	= backing_get_link,
	.getattr	= backing_getattr,
	.setattr	= backing_setattr,
};

const struct inode_operations fuse_backing_file_iops = {
	.permission	= backing_permission,
	.getattr	= backing_getattr,
	.setattr	= backing_setattr,
	.listxattr	= fuse_listxattr,
};
