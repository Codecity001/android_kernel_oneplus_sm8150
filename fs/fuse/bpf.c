// SPDX-License-Identifier: GPL-2.0
// Based on Android common kernel/bpf/bpf_fuse.c, Copyright 2021 Google LLC

#include "fuse_i.h"

#include <linux/file.h>
#include <linux/filter.h>
#include <linux/magic.h>

static const struct bpf_func_proto *
fuse_func_proto(enum bpf_func_id id, const struct bpf_prog *prog)
{
	switch (id) {
	case BPF_FUNC_get_current_uid_gid:
		return &bpf_get_current_uid_gid_proto;
	case BPF_FUNC_get_current_pid_tgid:
		return &bpf_get_current_pid_tgid_proto;
	case BPF_FUNC_map_lookup_elem:
		return &bpf_map_lookup_elem_proto;
	case BPF_FUNC_map_update_elem:
		return &bpf_map_update_elem_proto;
	case BPF_FUNC_trace_printk:
		return bpf_base_func_proto(id);
	default:
		return NULL;
	}
}

static bool fuse_valid_access(int off, int size, enum bpf_access_type type,
			      const struct bpf_prog *prog,
			      struct bpf_insn_access_aux *info)
{
	int i;

	if (type != BPF_READ || off < 0)
		return false;
	switch (off) {
	case offsetof(struct fuse_bpf_args, opcode):
	case offsetof(struct fuse_bpf_args, error_in):
	case offsetof(struct fuse_bpf_args, in_numargs):
	case offsetof(struct fuse_bpf_args, out_numargs):
	case offsetof(struct fuse_bpf_args, flags):
		return size == sizeof(u32);
	case offsetof(struct fuse_bpf_args, nodeid):
		return size == sizeof(u64);
	}

	for (i = 0; i < FUSE_MAX_IN_ARGS; i++) {
		if (off == offsetof(struct fuse_bpf_args, in_args[i].size))
			return size == sizeof(u32);
		if (off == offsetof(struct fuse_bpf_args, in_args[i].value)) {
			info->reg_type = PTR_TO_RDONLY_BUF;
			return size == sizeof(void *);
		}
	}
	for (i = 0; i < FUSE_MAX_OUT_ARGS; i++) {
		if (off == offsetof(struct fuse_bpf_args, out_args[i].size))
			return size == sizeof(u32);
		if (off == offsetof(struct fuse_bpf_args, out_args[i].value)) {
			info->reg_type = PTR_TO_RDWR_BUF;
			return size == sizeof(void *);
		}
	}
	return false;
}

const struct bpf_verifier_ops fuse_verifier_ops = {
	.get_func_proto = fuse_func_proto,
	.is_valid_access = fuse_valid_access,
};

const struct bpf_prog_ops fuse_prog_ops = {};

static int capture_program(struct fuse_bpf_entry *entry)
{
	struct fuse_entry_bpf_out *out = &entry->out;
	struct bpf_prog *prog;

	if (out->bpf_action == FUSE_ACTION_REMOVE ||
	    out->bpf_action == FUSE_ACTION_KEEP)
		return 0;
	if (out->bpf_action != FUSE_ACTION_REPLACE || out->bpf_fd > INT_MAX)
		return -EINVAL;
	prog = bpf_prog_get_type(out->bpf_fd, BPF_PROG_TYPE_FUSE);
	if (IS_ERR(prog))
		return PTR_ERR(prog);
	entry->prog = prog;
	return 0;
}

static int capture_backing(struct fuse_conn *fc, struct fuse_bpf_entry *entry)
{
	struct fuse_entry_bpf_out *out = &entry->out;
	struct super_block *sb;

	if (out->backing_action == FUSE_ACTION_KEEP &&
	    out->bpf_action == FUSE_ACTION_KEEP)
		return 0;
	if (!uid_eq(fc->user_id, GLOBAL_ROOT_UID) || !fc->allow_other ||
	    out->backing_action != FUSE_ACTION_REPLACE ||
	    out->backing_fd > INT_MAX)
		return -EINVAL;

	entry->file = fget(out->backing_fd);
	if (!entry->file)
		return -EBADF;
	sb = file_inode(entry->file)->i_sb;
	if ((!S_ISDIR(file_inode(entry->file)->i_mode) &&
	     !S_ISREG(file_inode(entry->file)->i_mode)) ||
	    !(entry->file->f_mode & FMODE_READ) ||
	    (sb->s_magic != EXT4_SUPER_MAGIC && sb->s_magic != F2FS_SUPER_MAGIC))
		return -EINVAL;

	return capture_program(entry);
}

int fuse_bpf_capture(struct fuse_conn *fc, struct fuse_bpf_entry *entry, bool post)
{
	if (fc->minor < 9)
		return -EINVAL;
	if (post && entry->out.backing_action != FUSE_ACTION_REPLACE) {
		if (entry->out.backing_action != FUSE_ACTION_KEEP &&
		    entry->out.backing_action != FUSE_ACTION_REMOVE)
			return -EINVAL;
		return capture_program(entry);
	}
	return capture_backing(fc, entry);
}

struct inode *fuse_bpf_root(struct fuse_conn *fc, int dirfd, int progfd)
{
	struct fuse_bpf_entry entry = {
		.out.backing_action = FUSE_ACTION_REPLACE,
		.out.backing_fd = dirfd,
		.out.bpf_action = progfd < 0 ? FUSE_ACTION_REMOVE : FUSE_ACTION_REPLACE,
		.out.bpf_fd = progfd,
	};
	struct inode *inode;
	int err;

	err = capture_backing(fc, &entry);
	if (!err && !S_ISDIR(file_inode(entry.file)->i_mode))
		err = -ENOTDIR;
	if (err)
		inode = ERR_PTR(err);
	else
		inode = fuse_bpf_inode(fc->sb, &entry.file->f_path,
				       entry.prog, FUSE_ROOT_ID);
	fuse_bpf_entry_put(&entry);
	return inode;
}

void fuse_bpf_entry_put(struct fuse_bpf_entry *entry)
{
	if (entry->file)
		fput(entry->file);
	if (entry->prog)
		bpf_prog_put(entry->prog);
}

/* The verifier allows a fixed window on every argument, including
 * unused slots. Keep both live VFS objects and short replies private.
 */
struct fuse_filter_buffers {
	u8 in[FUSE_MAX_IN_ARGS][FUSE_BPF_ARG_SIZE];
	u8 out[FUSE_MAX_OUT_ARGS][FUSE_BPF_ARG_SIZE];
};

/* Only private, mutable request copies may receive filter output. */
static int rewrite_input(struct fuse_args *args, int index, const void *value, size_t size)
{
	const struct fuse_in_arg *arg = &args->in.args[index];

	if (!memcmp(arg->value, value, size))
		return 0;
	switch (args->in.h.opcode) {
	case FUSE_WRITE:
		if (index == 1)
			break;
		fallthrough;
	case FUSE_READ:
	case FUSE_LSEEK:
	case FUSE_CREATE:
	case FUSE_MKDIR:
	case FUSE_MKNOD:
	case FUSE_OPEN:
	case FUSE_OPENDIR:
		if (index)
			return -EINVAL;
		break;
	default:
		return -EOPNOTSUPP;
	}
	memcpy((void *)arg->value, value, size);
	return 0;
}

static int run_filter(struct inode *inode, struct fuse_args *args, bool post)
{
	struct fuse_bpf_args ctx = {
		.nodeid = get_node_id(inode),
		.opcode = args->in.h.opcode | (post ? FUSE_POSTFILTER : FUSE_PREFILTER),
		.error_in = args->in.h.error_in,
		.in_numargs = args->in.numargs,
		.out_numargs = post ? args->out.numargs : args->in.numargs,
		.flags = args->out.argvar ? FUSE_BPF_OUT_ARGVAR : 0,
	};
	struct fuse_filter_buffers *buf;
	struct bpf_prog *prog = get_fuse_inode(inode)->bpf;
	int i, ret;

	if (!prog)
		return -EIO;
	if (ctx.out_numargs > FUSE_MAX_OUT_ARGS ||
	    ctx.in_numargs + (post ? ctx.out_numargs : 0) > FUSE_MAX_IN_ARGS)
		return -E2BIG;
	if (args->in.h.opcode == FUSE_FLUSH || args->in.h.opcode == FUSE_FSYNC ||
	    args->in.h.opcode == FUSE_FSYNCDIR)
		ctx.flags |= FUSE_BPF_FORCE;
	buf = kzalloc(sizeof(*buf), GFP_NOFS);
	if (!buf)
		return -ENOMEM;
	for (i = 0; i < FUSE_MAX_IN_ARGS; i++) {
		ctx.in_args[i].value = buf->in[i];
		if (i < args->in.numargs) {
			const struct fuse_in_arg *arg = &args->in.args[i];

			ctx.in_args[i].size = arg->size;
			memcpy(buf->in[i], arg->value,
			       min_t(size_t, arg->size, FUSE_BPF_ARG_SIZE));
		}
	}
	for (i = 0; i < FUSE_MAX_OUT_ARGS; i++) {
		ctx.out_args[i].value = buf->out[i];
		if (i >= ctx.out_numargs)
			continue;
		if (post) {
			struct fuse_arg *arg = &args->out.args[i];
			unsigned int n = ctx.in_numargs++;

			ctx.out_args[i].size = arg->size;
			memcpy(buf->out[i], arg->value,
			       min_t(size_t, arg->size, FUSE_BPF_ARG_SIZE));
			ctx.in_args[n].size = arg->size;
			memcpy(buf->in[n], buf->out[i], FUSE_BPF_ARG_SIZE);
		} else {
			ctx.out_args[i].size = ctx.in_args[i].size;
			memcpy(buf->out[i], buf->in[i], FUSE_BPF_ARG_SIZE);
		}
	}

	rcu_read_lock();
	ret = bpf_prog_run_pin_on_cpu(prog, &ctx);
	rcu_read_unlock();
	if (ret < -MAX_ERRNO)
		ret = -EIO;
	for (i = 0; ret >= 0 && i < ctx.out_numargs; i++) {
		size_t len = min_t(size_t, ctx.out_args[i].size, FUSE_BPF_ARG_SIZE);

		if (post)
			memcpy(args->out.args[i].value, buf->out[i], len);
		else if (ret & FUSE_BPF_BACKING) {
			int err = rewrite_input(args, i, buf->out[i], len);

			if (err)
				ret = err;
		}
	}
	kfree(buf);
	return ret;
}

static int filter_request(struct inode *inode, struct fuse_args *args)
{
	bool locked;
	int ret;

	if (!get_node_id(inode))
		return -ESTALE;
	locked = fuse_lock_inode(inode);
	ret = fuse_simple_request(get_fuse_conn(inode), args);
	fuse_unlock_inode(inode, locked);
	return ret;
}

static int user_prefilter(struct inode *inode, struct fuse_args *args, bool backing)
{
	struct fuse_args req = *args;
	size_t total = 0;
	void *reply;
	int i, err;

	for (i = 0; i < req.in.numargs; i++) {
		if (req.in.args[i].size > FUSE_MAX_PAGES_PER_REQ * PAGE_SIZE + PAGE_SIZE - total)
			return -E2BIG;
		total += req.in.args[i].size;
	}
	reply = kvmalloc(total, GFP_KERNEL);
	if (!reply)
		return -ENOMEM;
	req.in.h.opcode |= FUSE_PREFILTER;
	req.in.h.nodeid = get_node_id(inode);
	req.out.argvar = false;
	req.out.numargs = req.in.numargs;
	total = 0;
	for (i = 0; i < req.in.numargs; i++) {
		req.out.args[i].size = req.in.args[i].size;
		req.out.args[i].value = reply + total;
		total += req.in.args[i].size;
	}
	err = filter_request(inode, &req);
	for (i = 0; backing && !err && i < req.in.numargs; i++)
		err = rewrite_input(args, i, req.out.args[i].value, req.out.args[i].size);
	kvfree(reply);
	return err;
}

int fuse_bpf_before(struct inode *inode, struct fuse_args *args)
{
	int ret;

	if (!get_fuse_inode(inode)->bpf)
		return 0;
	ret = run_filter(inode, args, false);

	if (ret < 0)
		return ret;
	if (ret & ~(FUSE_BPF_BACKING | FUSE_BPF_POST_FILTER | FUSE_BPF_USER_FILTER))
		return -EACCES;
	if (ret & FUSE_BPF_USER_FILTER) {
		int err = user_prefilter(inode, args, ret & FUSE_BPF_BACKING);

		if (err)
			return err;
	}
	if (!(ret & FUSE_BPF_BACKING))
		return get_node_id(inode) ? FUSE_BPF_DAEMON : -ESTALE;
	return ret & FUSE_BPF_POST_FILTER;
}

int fuse_bpf_after(struct inode *inode, struct fuse_args *args, int error)
{
	int i, ret;

	args->in.h.error_in = error;
	ret = run_filter(inode, args, true);
	if (ret < 0)
		return ret;
	if (ret == FUSE_BPF_USER_FILTER) {
		/* ACK exposes only the byte count in a READ reply to userspace. */
		if (args->in.h.opcode == FUSE_READ)
			args->out.numargs = 1;
		args->in.h.opcode |= FUSE_POSTFILTER;
		args->in.h.nodeid = get_node_id(inode);
		for (i = 0; i < args->out.numargs; i++) {
			struct fuse_arg *out = &args->out.args[i];

			args->in.args[args->in.numargs++] =
				(struct fuse_in_arg) { out->size, out->value };
		}
		ret = filter_request(inode, args);
	} else if (ret) {
		return -EACCES;
	} else if (args->out.argvar && args->out.numargs) {
		ret = args->out.args[args->out.numargs - 1].size;
	}
	return error ?: ret;
}
