// SPDX-License-Identifier: GPL-2.0
/* File operations for Android FUSE backing paths. */
#include "fuse_i.h"
#include "../internal.h"

#include <linux/file.h>
#include <linux/fs_stack.h>
#include <linux/mman.h>
#include <linux/security.h>
#include <linux/uio.h>

#define BACKING_IO_FLAGS (IOCB_APPEND | IOCB_DSYNC | IOCB_HIPRI | IOCB_NOWAIT | IOCB_SYNC)

static int open_lower(struct inode *inode, struct file *file, int flags, bool created)
{
	struct path *path = &get_fuse_inode(inode)->lower;
	struct fuse_file *ff;
	struct file *lower;
	int err;

	err = inode_permission(d_inode(path->dentry), MAY_OPEN |
			       (created ? 0 : ACC_MODE(flags)));
	if (err)
		return err;
	ff = fuse_file_alloc(get_fuse_conn(inode));
	if (!ff)
		return -ENOMEM;
	lower = dentry_open(path, flags, current_cred());
	if (IS_ERR(lower)) {
		fuse_file_free(ff);
		return PTR_ERR(lower);
	}
	ff->backing_file = lower;
	ff->nodeid = get_node_id(inode);
	file->private_data = ff;
	return 0;
}

int fuse_bpf_open_created(struct inode *inode, struct file *file)
{
	int flags = file->f_flags & ~(O_CREAT | O_EXCL | O_NOCTTY | O_TRUNC);

	return open_lower(inode, file, flags, true);
}

static void close_lower(struct file *file)
{
	struct fuse_file *ff = file->private_data;

	file->private_data = NULL;
	fput(ff->backing_file);
	fuse_file_free(ff);
}

static int backing_open(struct inode *inode, struct file *file)
{
	int flags = file->f_flags & ~(O_CREAT | O_EXCL | O_NOCTTY | O_TRUNC);
	struct fuse_open_in in = { .flags = flags };
	struct fuse_open_out out = {};
	struct fuse_args args = {};
	int post, err;

	post = fuse_bpf_begin(inode, &args, S_ISDIR(inode->i_mode) ?
			      FUSE_OPENDIR : FUSE_OPEN, &in, sizeof(in));
	if (post < 0)
		return post;
	if (post == FUSE_BPF_DAEMON)
		return fuse_open_common(inode, file, S_ISDIR(inode->i_mode));
	if ((in.flags ^ flags) & ~(O_SYNC | O_DSYNC | O_NONBLOCK))
		return -EINVAL;
	if ((in.flags & flags) != flags)
		return -EINVAL;
	err = open_lower(inode, file, in.flags, false);
	err = fuse_bpf_finish(inode, &args, post, err, &out, sizeof(out));
	if (err) {
		if (file->private_data)
			close_lower(file);
		return err;
	}
	fuse_file_data(file)->fh = out.fh;
	return 0;
}

static int backing_release(struct inode *inode, struct file *file)
{
	struct fuse_release_in in = { .fh = fuse_file_data(file)->fh, .flags = file->f_flags };
	struct fuse_args args = {};
	int post;

	post = fuse_bpf_begin(inode, &args, S_ISDIR(inode->i_mode) ?
			      FUSE_RELEASEDIR : FUSE_RELEASE, &in, sizeof(in));
	if (!fuse_file_data(file)->backing_file) {
		if (S_ISDIR(inode->i_mode))
			return fuse_dir_operations.release(inode, file);
		return fuse_direct_io_file_operations.release(inode, file);
	}
	if (post == FUSE_BPF_DAEMON) {
		fput(fuse_file_data(file)->backing_file);
		fuse_file_data(file)->backing_file = NULL;
		fuse_release_common(file, S_ISDIR(inode->i_mode));
		return 0;
	}
	close_lower(file);
	return post > 0 ? fuse_bpf_after(inode, &args, 0) : post;
}

static int backing_flush(struct file *file, fl_owner_t id)
{
	struct file *lower = fuse_file_data(file)->backing_file;
	struct inode *inode = file_inode(file);
	struct fuse_flush_in in = {
		.fh = fuse_file_data(file)->fh,
		.lock_owner = fuse_lock_owner_id(get_fuse_conn(inode), id),
	};
	struct fuse_args args = {};
	int post, err = 0;

	post = fuse_bpf_begin(inode, &args, FUSE_FLUSH, &in, sizeof(in));
	if (post < 0)
		return post;
	if (post == FUSE_BPF_DAEMON)
		return fuse_direct_io_file_operations.flush(file, id);
	if (!lower)
		return -EBADF;
	if (lower->f_op->flush)
		err = lower->f_op->flush(lower, id);
	return post ? fuse_bpf_after(inode, &args, err) : err;
}

static loff_t backing_llseek(struct file *file, loff_t off, int whence)
{
	struct file *lower = fuse_file_data(file)->backing_file;
	struct inode *inode = file_inode(file);
	struct fuse_lseek_in in = {
		.fh = fuse_file_data(file)->fh, .offset = off, .whence = whence,
	};
	struct fuse_lseek_out out = {};
	struct fuse_args args = {};
	int post, err;
	loff_t pos;

	post = fuse_bpf_begin(inode, &args, FUSE_LSEEK, &in, sizeof(in));
	if (post < 0)
		return post;
	if (post == FUSE_BPF_DAEMON) {
		if (S_ISDIR(inode->i_mode))
			return fuse_dir_operations.llseek(file, off, whence);
		return fuse_direct_io_file_operations.llseek(file, off, whence);
	}
	if (!lower)
		return -EBADF;
	lower->f_pos = file->f_pos;
	if (in.fh != fuse_file_data(file)->fh)
		return -EINVAL;
	pos = vfs_llseek(lower, in.offset, in.whence);
	if (pos >= 0)
		out.offset = pos;
	err = fuse_bpf_finish(inode, &args, post, pos < 0 ? pos : 0,
			      &out, sizeof(out));
	if (err)
		return err;
	return vfs_setpos(file, out.offset, file_inode(lower)->i_sb->s_maxbytes);
}

static ssize_t lower_io(struct kiocb *iocb, struct iov_iter *iter, bool write,
			bool sync)
{
	struct file *file = iocb->ki_filp;
	struct file *lower = fuse_file_data(file)->backing_file;
	struct inode *inode = file_inode(file);
	int flags = iocb_to_rw_flags(iocb->ki_flags, BACKING_IO_FLAGS);
	ssize_t ret;
	bool async = !sync && !is_sync_kiocb(iocb);

	if (async) {
		fmode_t need = write ? FMODE_WRITE | FMODE_CAN_WRITE :
				       FMODE_READ | FMODE_CAN_READ;

		if ((lower->f_mode & need) != need)
			return -EBADF;
		if (write ? !lower->f_op->write_iter : !lower->f_op->read_iter)
			return -EINVAL;
		ret = rw_verify_area(write ? WRITE : READ, lower, &iocb->ki_pos,
				     iov_iter_count(iter));
		if (ret < 0)
			return ret;
	}
	if (write)
		inode_lock(inode);
	if (async) {
		ret = fuse_lower_aio(iocb, lower, iter, write);
	} else if (write) {
		file_start_write(lower);
		ret = vfs_iter_write(lower, iter, &iocb->ki_pos, flags);
		file_end_write(lower);
		if (ret > 0) {
			fsstack_copy_inode_size(inode, file_inode(lower));
			fsstack_copy_attr_times(inode, file_inode(lower));
		}
	} else {
		ret = vfs_iter_read(lower, iter, &iocb->ki_pos, flags);
	}
	if (write)
		inode_unlock(inode);
	return ret;
}

/* A filter may sleep in the daemon. Do not expose read data to the
 * caller before its decision, or re-read user memory after a write check.
 */
static ssize_t filtered_io(struct kiocb *iocb, struct iov_iter *iter, bool write)
{
	struct file *file = iocb->ki_filp;
	struct inode *inode = file_inode(file);
	size_t limit = min_t(size_t, iov_iter_count(iter),
			     FUSE_MAX_PAGES_PER_REQ * PAGE_SIZE);
	struct fuse_write_in wr = {
		.fh = fuse_file_data(file)->fh, .offset = iocb->ki_pos, .size = limit,
	};
	struct fuse_read_in rd = { .fh = wr.fh, .offset = wr.offset, .size = limit };
	struct fuse_args args = {};
	struct iov_iter tmp = *iter;
	struct kvec vec = {};
	loff_t start = iocb->ki_pos;
	ssize_t ret;
	int post;

	if (iocb->ki_flags & IOCB_NOWAIT)
		return -EAGAIN;
	if (write) {
		if (iov_iter_is_pipe(iter))
			return -EOPNOTSUPP;
		vec.iov_base = kvmalloc(limit, GFP_KERNEL);
		if (!vec.iov_base)
			return -ENOMEM;
		ret = -EFAULT;
		if (!copy_from_iter_full(vec.iov_base, limit, &tmp))
			goto out;
		args.in.h.opcode = FUSE_WRITE;
		args.in.numargs = 2;
		args.in.args[0] = (struct fuse_in_arg) { sizeof(wr), &wr };
		args.in.args[1] = (struct fuse_in_arg) { limit, vec.iov_base };
		post = fuse_bpf_before(inode, &args);
	} else {
		post = fuse_bpf_begin(inode, &args, FUSE_READ, &rd, sizeof(rd));
	}
	ret = post;
	if (post < 0)
		goto out;
	if (post != FUSE_BPF_DAEMON && !fuse_file_data(file)->backing_file) {
		ret = -EBADF;
		goto out;
	}
	ret = -EINVAL;
	vec.iov_len = write ? wr.size : rd.size;
	if (vec.iov_len > limit || (write ? wr.fh : rd.fh) != fuse_file_data(file)->fh ||
	    (write ? wr.offset : rd.offset) != start ||
	    wr.write_flags || wr.flags || wr.lock_owner ||
	    rd.read_flags || rd.flags || rd.lock_owner)
		goto out;
	if (!write && !post && rd.size == iov_iter_count(iter))
		return lower_io(iocb, iter, false, false);
	/* A private kvec cannot preserve the caller's direct I/O alignment. */
	if (post != FUSE_BPF_DAEMON && (iocb->ki_flags & IOCB_DIRECT))
		goto out;
	if (!write) {
		vec.iov_base = kvmalloc(vec.iov_len, GFP_KERNEL);
		if (!vec.iov_base)
			return -ENOMEM;
	}
	iov_iter_kvec(&tmp, ITER_KVEC | (write ? WRITE : READ), &vec, 1, vec.iov_len);
	if (post == FUSE_BPF_DAEMON) {
		ret = write ? fuse_direct_io_file_operations.write_iter(iocb, &tmp) :
			      fuse_direct_io_file_operations.read_iter(iocb, &tmp);
		post = 0;
	} else {
		ret = vec.iov_len ? lower_io(iocb, &tmp, write, true) : 0;
	}
	if (post) {
		u64 count = ret < 0 ? 0 : ret;
		int err;

		args.out.numargs = 1;
		args.out.args[0] = (struct fuse_arg) { sizeof(count), &count };
		if (!write && ret > 0) {
			args.out.numargs++;
			args.out.args[1] = (struct fuse_arg) { ret, vec.iov_base };
		}
		err = fuse_bpf_after(inode, &args, ret < 0 ? ret : 0);
		/* Never turn a committed write into a retry. */
		if (!write || ret <= 0) {
			if (err)
				ret = err;
			else if (count > ret)
				ret = -EIO;
			else
				ret = count;
		}
	}
	if (write) {
		if (ret > 0)
			iov_iter_advance(iter, ret);
	} else {
		if (ret > 0) {
			ret = copy_to_iter(vec.iov_base, ret, iter);
			if (!ret)
				ret = -EFAULT;
		}
		iocb->ki_pos = start + max_t(ssize_t, ret, 0);
	}
out:
	kvfree(vec.iov_base);
	return ret;
}

static ssize_t backing_io(struct kiocb *iocb, struct iov_iter *iter, bool write)
{
	struct file *file = iocb->ki_filp;
	struct file *lower = fuse_file_data(file)->backing_file;

	if (!iov_iter_count(iter))
		return 0;
	if (lower && (iocb->ki_flags & IOCB_DIRECT) &&
	    !lower->f_mapping->a_ops->direct_IO)
		return -EINVAL;
	if (get_fuse_inode(file_inode(file))->bpf)
		return filtered_io(iocb, iter, write);
	return lower ? lower_io(iocb, iter, write, false) : -EBADF;
}

static ssize_t backing_read_iter(struct kiocb *iocb, struct iov_iter *iter)
{
	return backing_io(iocb, iter, false);
}

static ssize_t backing_write_iter(struct kiocb *iocb, struct iov_iter *iter)
{
	return backing_io(iocb, iter, true);
}

static int backing_fsync(struct file *file, loff_t start, loff_t end, int datasync)
{
	struct inode *inode = file_inode(file);
	struct fuse_fsync_in in = { .fh = fuse_file_data(file)->fh, .fsync_flags = !!datasync };
	struct fuse_args args = {};
	int post, err;

	post = fuse_bpf_begin(inode, &args, S_ISDIR(inode->i_mode) ?
			      FUSE_FSYNCDIR : FUSE_FSYNC, &in, sizeof(in));
	if (post < 0)
		return post;
	if (post == FUSE_BPF_DAEMON)
		return fuse_fsync_common(file, start, end, datasync, S_ISDIR(inode->i_mode));
	if (!fuse_file_data(file)->backing_file)
		return -EBADF;
	err = vfs_fsync_range(fuse_file_data(file)->backing_file, start, end, datasync);
	return post ? fuse_bpf_after(inode, &args, err) : err;
}

static long backing_fallocate(struct file *file, int mode, loff_t off, loff_t len)
{
	struct fuse_fallocate_in in = {
		.fh = fuse_file_data(file)->fh, .mode = mode, .offset = off, .length = len,
	};
	struct file *lower = fuse_file_data(file)->backing_file;
	struct inode *inode = file_inode(file);
	struct fuse_args args = {};
	int post, err;

	post = fuse_bpf_begin(inode, &args, FUSE_FALLOCATE, &in, sizeof(in));
	if (post < 0)
		return post;
	if (post == FUSE_BPF_DAEMON)
		return fuse_direct_io_file_operations.fallocate(file, mode, off, len);
	if (!lower)
		return -EBADF;
	err = vfs_fallocate(lower, mode, off, len);
	if (!err)
		fsstack_copy_inode_size(inode, file_inode(lower));
	return post ? fuse_bpf_after(inode, &args, err) : err;
}

static ssize_t backing_copy_range(struct file *src, loff_t from,
				  struct file *dst, loff_t to,
				  size_t len, unsigned int flags)
{
	struct fuse_args args = {};
	struct inode *inode = file_inode(src);
	struct inode *target = file_inode(dst);
	struct file *lower = fuse_file_data(dst)->backing_file;
	struct fuse_copy_file_range_in in = {
		.off_in = from, .off_out = to, .len = len, .flags = flags,
		.nodeid_out = get_node_id(target),
	};
	struct fuse_write_out out = {};
	ssize_t ret;
	int post, err;

	/* A copy requires two handles of the same kind. */
	if (src->f_op != &fuse_backing_file_fops ||
	    !!fuse_file_data(src)->backing_file != !!lower ||
	    get_fuse_inode(inode)->bpf != get_fuse_inode(target)->bpf)
		return -EXDEV;
	in.fh_in = fuse_file_data(src)->fh;
	in.fh_out = fuse_file_data(dst)->fh;
	post = fuse_bpf_begin(inode, &args, FUSE_COPY_FILE_RANGE, &in, sizeof(in));
	if (post < 0)
		return post == -EOPNOTSUPP ? -EACCES : post;
	if (post == FUSE_BPF_DAEMON) {
		if (!in.nodeid_out)
			return -ESTALE;
		args.in.h.nodeid = get_node_id(inode);
		args.out.numargs = 1;
		args.out.args[0] = (struct fuse_arg) { sizeof(out), &out };
		err = fuse_simple_request(get_fuse_conn(inode), &args);
		if (err)
			return err;
		if (out.size > len)
			return -EIO;
		fuse_invalidate_attr(target);
		return out.size;
	}
	if (!lower)
		return -EBADF;
	ret = vfs_copy_file_range(fuse_file_data(src)->backing_file, from, lower, to,
				  min_t(size_t, len, MAX_RW_COUNT), flags);
	if (ret > 0) {
		fsstack_copy_inode_size(target, file_inode(lower));
		fsstack_copy_attr_times(target, file_inode(lower));
		out.size = ret;
	}
	err = fuse_bpf_finish(inode, &args, post, ret < 0 ? ret : 0,
			      &out, sizeof(out));
	return ret > 0 ? ret : err;
}

static long backing_ioctl(struct file *file, unsigned int cmd, unsigned long arg)
{
	struct inode *inode = file_inode(file);
	struct file *lower = fuse_file_data(file)->backing_file;
	int err;

	if (!lower) {
		if (S_ISDIR(inode->i_mode))
			return fuse_dir_operations.unlocked_ioctl(file, cmd, arg);
		return fuse_direct_io_file_operations.unlocked_ioctl(file, cmd, arg);
	}
	/* Never expose filesystem management ioctls through a delegated fd. */
	if (!get_fuse_conn(inode)->backing_root || get_fuse_inode(inode)->bpf)
		return -ENOTTY;
	switch (cmd) {
	case FS_IOC_GETFLAGS:
	case FS_IOC_GETVERSION:
	case FS_IOC_FSGETXATTR:
		err = security_file_ioctl(lower, cmd, arg);
		if (err)
			return err;
		return vfs_ioctl(lower, cmd, arg);
	default:
		return -ENOTTY;
	}
}

static int backing_flock(struct file *file, int cmd, struct file_lock *fl)
{
	struct file *lower = fuse_file_data(file)->backing_file;
	int err;

	if (!lower)
		return fuse_direct_io_file_operations.flock(file, cmd, fl);
	err = security_file_lock(lower, fl->fl_type);
	if (err)
		return err;
	fl->fl_file = lower;
	fl->fl_owner = lower;
	if (lower->f_op->flock)
		return lower->f_op->flock(lower, cmd, fl);
	return locks_lock_file_wait(lower, fl);
}

static int backing_mmap(struct file *file, struct vm_area_struct *vma)
{
	struct file *lower = fuse_file_data(file)->backing_file;
	unsigned long prot = 0;
	int err;

	if (file != vma->vm_file)
		return -EIO;
	/* A mapping would bypass the READ and WRITE filters. */
	if (!lower || get_fuse_inode(file_inode(file))->bpf || !lower->f_op->mmap)
		return -ENODEV;
	if (vma->vm_flags & VM_READ)
		prot |= PROT_READ;
	if (vma->vm_flags & VM_WRITE)
		prot |= PROT_WRITE;
	if (vma->vm_flags & VM_EXEC)
		prot |= PROT_EXEC;
	err = security_mmap_file(lower, prot, vma->vm_flags & VM_SHARED ?
				 MAP_SHARED : MAP_PRIVATE);
	if (err)
		return err;
	vma->vm_file = get_file(lower);
	err = call_mmap(lower, vma);
	if (err) {
		vma->vm_file = file;
		fput(lower);
	} else {
		fput(file);
	}
	return err;
}

const struct file_operations fuse_backing_file_fops = {
	.open		= backing_open,
	.release	= backing_release,
	.flush		= backing_flush,
	.llseek		= backing_llseek,
	.read_iter	= backing_read_iter,
	.write_iter	= backing_write_iter,
	.fsync		= backing_fsync,
	.fallocate	= backing_fallocate,
	.copy_file_range = backing_copy_range,
	.mmap		= backing_mmap,
	.flock		= backing_flock,
	.unlocked_ioctl	= backing_ioctl,
	.splice_read	= generic_file_splice_read,
	.splice_write	= iter_file_splice_write,
};

const struct file_operations fuse_backing_dir_fops = {
	.open		= backing_open,
	.release	= backing_release,
	.llseek		= backing_llseek,
	.read		= generic_read_dir,
	.iterate_shared	= fuse_bpf_readdir,
	.unlocked_ioctl	= backing_ioctl,
	.fsync		= backing_fsync,
};
