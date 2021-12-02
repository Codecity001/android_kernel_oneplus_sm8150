/*
 * FUSE: Filesystem in Userspace
 * Copyright (C) 2001-2016  Miklos Szeredi <miklos@szeredi.hu>
 *
 * This program can be distributed under the terms of the GNU GPL.
 * See the file COPYING.
 */

#include "fuse_i.h"

#include <linux/xattr.h>
#include <linux/posix_acl_xattr.h>

int fuse_setxattr(struct inode *inode, const char *name, const void *value,
		  size_t size, int flags)
{
	struct fuse_conn *fc = get_fuse_conn(inode);
	FUSE_ARGS(args);
	struct fuse_setxattr_in inarg;
	int err;

	if (fc->no_setxattr)
		return -EOPNOTSUPP;

	memset(&inarg, 0, sizeof(inarg));
	inarg.size = size;
	inarg.flags = flags;
	args.in.h.opcode = FUSE_SETXATTR;
	args.in.h.nodeid = get_node_id(inode);
	args.in.numargs = 3;
	args.in.args[0].size = sizeof(inarg);
	args.in.args[0].value = &inarg;
	args.in.args[1].size = strlen(name) + 1;
	args.in.args[1].value = name;
	args.in.args[2].size = size;
	args.in.args[2].value = value;
	err = fuse_simple_request(fc, &args);
	if (err == -ENOSYS) {
		fc->no_setxattr = 1;
		err = -EOPNOTSUPP;
	}
	if (!err) {
		fuse_invalidate_attr(inode);
		fuse_update_ctime(inode);
	}
	return err;
}

ssize_t fuse_getxattr(struct inode *inode, const char *name, void *value,
		      size_t size)
{
	struct fuse_conn *fc = get_fuse_conn(inode);
	FUSE_ARGS(args);
	struct fuse_getxattr_in inarg;
	struct fuse_getxattr_out outarg;
	ssize_t ret;

	if (fc->no_getxattr)
		return -EOPNOTSUPP;

	memset(&inarg, 0, sizeof(inarg));
	inarg.size = size;
	args.in.h.opcode = FUSE_GETXATTR;
	args.in.h.nodeid = get_node_id(inode);
	args.in.numargs = 2;
	args.in.args[0].size = sizeof(inarg);
	args.in.args[0].value = &inarg;
	args.in.args[1].size = strlen(name) + 1;
	args.in.args[1].value = name;
	/* This is really two different operations rolled into one */
	args.out.numargs = 1;
	if (size) {
		args.out.argvar = 1;
		args.out.args[0].size = size;
		args.out.args[0].value = value;
	} else {
		args.out.args[0].size = sizeof(outarg);
		args.out.args[0].value = &outarg;
	}
	ret = fuse_simple_request(fc, &args);
	if (!ret && !size)
		ret = min_t(size_t, outarg.size, XATTR_SIZE_MAX);
	if (ret == -ENOSYS) {
		fc->no_getxattr = 1;
		ret = -EOPNOTSUPP;
	}
	return ret;
}

static int fuse_verify_xattr_list(char *list, size_t size)
{
	size_t origsize = size;

	while (size) {
		size_t thislen = strnlen(list, size);

		if (!thislen || thislen == size)
			return -EIO;

		size -= thislen + 1;
		list += thislen + 1;
	}

	return origsize;
}

#ifdef CONFIG_FUSE_BPF
static ssize_t daemon_listxattr(struct inode *inode, char *list, size_t size);

static ssize_t backing_getxattr(struct inode *inode, const char *name,
				void *value, size_t size)
{
	struct dentry *lower = get_fuse_inode(inode)->lower.dentry;
	struct fuse_getxattr_in in = { .size = size };
	struct fuse_getxattr_out out = {};
	struct fuse_args args = {};
	ssize_t ret;
	int post;

	if (!fuse_allow_current_process(get_fuse_conn(inode)))
		return -EACCES;
	if (!get_fuse_conn(inode)->backing_root ||
	    (name && strncmp(name, XATTR_USER_PREFIX, XATTR_USER_PREFIX_LEN)))
		return -EOPNOTSUPP;
	args.in.h.opcode = name ? FUSE_GETXATTR : FUSE_LISTXATTR;
	args.in.numargs = name ? 2 : 1;
	args.in.args[0] = (struct fuse_in_arg) { sizeof(in), &in };
	if (name)
		args.in.args[1] = (struct fuse_in_arg) { strlen(name) + 1, name };
	args.out.argvar = !!size;
	post = fuse_bpf_before(inode, &args);
	if (post < 0)
		return post;
	if (post == FUSE_BPF_DAEMON)
		return name ? fuse_getxattr(inode, name, value, size) :
			      daemon_listxattr(inode, value, size);
	ret = name ? vfs_getxattr(lower, name, value, size) :
		     vfs_listxattr(lower, value, size);
	if (ret < 0 || !post)
		return ret;
	if (size) {
		if (ret > size)
			return -EIO;
		return fuse_bpf_finish(inode, &args, post, 0, value, ret);
	}
	out.size = ret;
	ret = fuse_bpf_finish(inode, &args, post, 0, &out, sizeof(out));
	if (ret)
		return ret;
	return min_t(size_t, out.size, name ? XATTR_SIZE_MAX : XATTR_LIST_MAX);
}

static int backing_setxattr(struct inode *inode, const char *name,
			    const void *value, size_t size, int flags)
{
	struct path *path = &get_fuse_inode(inode)->lower;
	struct fuse_setxattr_in in = { .size = size, .flags = flags };
	struct fuse_in_arg key = { strlen(name) + 1, name };
	struct fuse_args args = {};
	int post, err;

	if (!fuse_allow_current_process(get_fuse_conn(inode)))
		return -EACCES;
	if (!get_fuse_conn(inode)->backing_root ||
	    strncmp(name, XATTR_USER_PREFIX, XATTR_USER_PREFIX_LEN))
		return -EOPNOTSUPP;
	if (value) {
		args.in.h.opcode = FUSE_SETXATTR;
		args.in.numargs = 3;
		args.in.args[0] = (struct fuse_in_arg) { sizeof(in), &in };
		args.in.args[1] = key;
		args.in.args[2] = (struct fuse_in_arg) { size, value };
	} else {
		args.in.h.opcode = FUSE_REMOVEXATTR;
		args.in.numargs = 1;
		args.in.args[0] = key;
	}
	post = fuse_bpf_before(inode, &args);
	if (post < 0)
		return post;
	if (post == FUSE_BPF_DAEMON)
		return value ? fuse_setxattr(inode, name, value, size, flags) :
			       fuse_removexattr(inode, name);
	err = mnt_want_write(path->mnt);
	if (!err) {
		err = value ? vfs_setxattr(path->dentry, name, value, size, flags) :
			      vfs_removexattr(path->dentry, name);
		mnt_drop_write(path->mnt);
	}
	return post ? fuse_bpf_after(inode, &args, err) : err;
}
#endif

static ssize_t daemon_listxattr(struct inode *inode, char *list, size_t size)
{
	struct fuse_conn *fc = get_fuse_conn(inode);
	FUSE_ARGS(args);
	struct fuse_getxattr_in inarg;
	struct fuse_getxattr_out outarg;
	ssize_t ret;

	if (fc->no_listxattr)
		return -EOPNOTSUPP;

	memset(&inarg, 0, sizeof(inarg));
	inarg.size = size;
	args.in.h.opcode = FUSE_LISTXATTR;
	args.in.h.nodeid = get_node_id(inode);
	args.in.numargs = 1;
	args.in.args[0].size = sizeof(inarg);
	args.in.args[0].value = &inarg;
	/* This is really two different operations rolled into one */
	args.out.numargs = 1;
	if (size) {
		args.out.argvar = 1;
		args.out.args[0].size = size;
		args.out.args[0].value = list;
	} else {
		args.out.args[0].size = sizeof(outarg);
		args.out.args[0].value = &outarg;
	}
	ret = fuse_simple_request(fc, &args);
	if (!ret && !size)
		ret = min_t(size_t, outarg.size, XATTR_LIST_MAX);
	if (ret > 0 && size)
		ret = fuse_verify_xattr_list(list, ret);
	if (ret == -ENOSYS) {
		fc->no_listxattr = 1;
		ret = -EOPNOTSUPP;
	}
	return ret;
}

ssize_t fuse_listxattr(struct dentry *entry, char *list, size_t size)
{
	struct inode *inode = d_inode(entry);

	if (fuse_is_bad(inode))
		return -EIO;
	if (!fuse_allow_current_process(get_fuse_conn(inode)))
		return -EACCES;
#ifdef CONFIG_FUSE_BPF
	if (fuse_backed(inode)) {
		ssize_t ret = backing_getxattr(inode, NULL, list, size);

		if (ret > 0 && size)
			return fuse_verify_xattr_list(list, ret);
		return ret;
	}
#endif
	return daemon_listxattr(inode, list, size);
}

int fuse_removexattr(struct inode *inode, const char *name)
{
	struct fuse_conn *fc = get_fuse_conn(inode);
	FUSE_ARGS(args);
	int err;

	if (fc->no_removexattr)
		return -EOPNOTSUPP;

	args.in.h.opcode = FUSE_REMOVEXATTR;
	args.in.h.nodeid = get_node_id(inode);
	args.in.numargs = 1;
	args.in.args[0].size = strlen(name) + 1;
	args.in.args[0].value = name;
	err = fuse_simple_request(fc, &args);
	if (err == -ENOSYS) {
		fc->no_removexattr = 1;
		err = -EOPNOTSUPP;
	}
	if (!err) {
		fuse_invalidate_attr(inode);
		fuse_update_ctime(inode);
	}
	return err;
}

static int fuse_xattr_get(const struct xattr_handler *handler,
			 struct dentry *dentry, struct inode *inode,
			 const char *name, void *value, size_t size)
{
	if (fuse_is_bad(inode))
		return -EIO;

#ifdef CONFIG_FUSE_BPF
	if (fuse_backed(inode))
		return backing_getxattr(inode, name, value, size);
#endif
	return fuse_getxattr(inode, name, value, size);
}

static int fuse_xattr_set(const struct xattr_handler *handler,
			  struct dentry *dentry, struct inode *inode,
			  const char *name, const void *value, size_t size,
			  int flags)
{
	if (fuse_is_bad(inode))
		return -EIO;

#ifdef CONFIG_FUSE_BPF
	if (fuse_backed(inode))
		return backing_setxattr(inode, name, value, size, flags);
#endif
	if (!value)
		return fuse_removexattr(inode, name);

	return fuse_setxattr(inode, name, value, size, flags);
}

static const struct xattr_handler fuse_xattr_handler = {
	.prefix = "",
	.get    = fuse_xattr_get,
	.set    = fuse_xattr_set,
};

const struct xattr_handler *fuse_xattr_handlers[] = {
	&fuse_xattr_handler,
	NULL
};

const struct xattr_handler *fuse_acl_xattr_handlers[] = {
	&posix_acl_access_xattr_handler,
	&posix_acl_default_xattr_handler,
	&fuse_xattr_handler,
	NULL
};
