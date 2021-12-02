// SPDX-License-Identifier: GPL-2.0
/*
 * Android FUSE directory postfilter protocol.
 * Based on Android common FUSE-BPF, Copyright 2021 Google LLC.
 */
#include "fuse_i.h"

#include <linux/sched/signal.h>
#include <linux/slab.h>

/* Stay inside MediaProvider's reply buffer on larger page kernels too. */
#define FUSE_MEDIA_BATCH 4096

struct backing_batch {
	struct dir_context ctx;
	char *data;
	unsigned int used;
};

static int collect_entry(struct dir_context *ctx, const char *name, int len,
			 loff_t pos, u64 ino, unsigned int type)
{
	struct backing_batch *batch = container_of(ctx, struct backing_batch, ctx);
	struct fuse_dirent *de = (void *)(batch->data + batch->used);
	unsigned int size;

	if (len < 1 || len > NAME_MAX)
		return -EIO;
	size = FUSE_DIRENT_ALIGN(FUSE_NAME_OFFSET + len);
	if (size > FUSE_MEDIA_BATCH - batch->used)
		return -ENOSPC;
	memset(de, 0, size);
	de->ino = ino;
	de->off = pos;
	de->namelen = len;
	de->type = type;
	memcpy(de->name, name, len);
	batch->used += size;
	return 0;
}

static int filter_batch(struct inode *dir, struct fuse_args *args,
			struct backing_batch *batch, loff_t start,
			struct fuse_read_out *out)
{
	int ret;

	args->out.numargs = 2;
	args->out.args[0] = (struct fuse_arg) { sizeof(*out), out };
	args->out.args[1] = (struct fuse_arg) { batch->used, batch->data };
	ret = fuse_bpf_after(dir, args, 0);
	if (ret < 0)
		return ret;
	if (ret > batch->used || out->offset != batch->ctx.pos || out->again > 1 ||
	    (out->again && (ret || !batch->used || start == out->offset)))
		return -EIO;
	batch->used = ret;
	return 0;
}

static int emit_batch(struct backing_batch *batch, struct dir_context *ctx)
{
	unsigned int pos = 0;

	while (pos < batch->used) {
		struct fuse_dirent *de = (void *)(batch->data + pos);
		unsigned int left = batch->used - pos;

		if (left < FUSE_NAME_OFFSET || !de->namelen ||
		    de->namelen > NAME_MAX || FUSE_DIRENT_SIZE(de) > left ||
		    memchr(de->name, '/', de->namelen) ||
		    memchr(de->name, 0, de->namelen) || de->off > LLONG_MAX)
			return -EIO;
		/* The lower actor supplies this entry's cookie, not the next
		 * one. Keep it when the caller's getdents buffer fills up.
		 */
		ctx->pos = de->off;
		if (!dir_emit(ctx, de->name, de->namelen, de->ino, de->type))
			return 0;
		pos += FUSE_DIRENT_SIZE(de);
	}
	ctx->pos = batch->ctx.pos;
	return 0;
}

int fuse_bpf_readdir(struct file *file, struct dir_context *ctx)
{
	struct inode *dir = file_inode(file);
	struct file *lower = fuse_file_data(file)->backing_file;
	struct backing_batch batch = { .ctx.actor = collect_entry };
	int ret;

	if (!get_fuse_inode(dir)->bpf) {
		if (!lower)
			return -EBADF;
		lower->f_pos = ctx->pos;
		return iterate_dir(lower, ctx);
	}

	batch.data = kmalloc(FUSE_MEDIA_BATCH, GFP_KERNEL);
	if (!batch.data)
		return -ENOMEM;
	for (;;) {
		struct fuse_read_in in = {
			.fh = fuse_file_data(file)->fh,
			.offset = ctx->pos, .size = FUSE_MEDIA_BATCH,
		};
		struct fuse_read_out out = {};
		struct fuse_args args = {};

		args.in.h.opcode = FUSE_READDIR;
		args.in.numargs = 1;
		args.in.args[0] = (struct fuse_in_arg) { sizeof(in), &in };
		args.out.argvar = true;
		ret = fuse_bpf_before(dir, &args);
		if (ret < 0)
			break;
		if (ret == FUSE_BPF_DAEMON) {
			ret = fuse_dir_operations.iterate_shared(file, ctx);
			break;
		}
		if (!lower) {
			ret = -EBADF;
			break;
		}
		if (!ret) {
			lower->f_pos = ctx->pos;
			ret = iterate_dir(lower, ctx);
			break;
		}
		batch.used = 0;
		lower->f_pos = ctx->pos;
		ret = iterate_dir(lower, &batch.ctx);
		if (ret || !batch.used)
			break;

		out.offset = batch.ctx.pos;
		ret = filter_batch(dir, &args, &batch, ctx->pos, &out);
		if (ret)
			break;
		ret = emit_batch(&batch, ctx);
		if (ret || !out.again)
			break;
		if (fatal_signal_pending(current)) {
			ret = -EINTR;
			break;
		}
		cond_resched();
	}
	kfree(batch.data);
	return ret;
}
