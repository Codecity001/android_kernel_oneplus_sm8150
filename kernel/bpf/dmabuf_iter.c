// SPDX-License-Identifier: GPL-2.0-only
/* Copyright (c) 2025 Google LLC */
#include <linux/bpf.h>
#include <linux/btf_ids.h>
#include <linux/dma-buf.h>
#include <linux/kernel.h>
#include <linux/seq_file.h>

struct dmabuf_iter_priv {
	struct dma_buf *pending;
};

static void *dmabuf_iter_seq_start(struct seq_file *seq, loff_t *pos)
{
	struct dmabuf_iter_priv *priv = seq->private;

	if (*pos) {
		struct dma_buf *pending = priv->pending;

		priv->pending = NULL;
		return pending;
	}

	++*pos;
	return dma_buf_iter_next(NULL);
}

static void *dmabuf_iter_seq_next(struct seq_file *seq, void *v, loff_t *pos)
{
	++*pos;
	cond_resched();
	return dma_buf_iter_next(v);
}

struct bpf_iter__dmabuf {
	__bpf_md_ptr(struct bpf_iter_meta *, meta);
	__bpf_md_ptr(struct dma_buf *, dmabuf);
};

static int dmabuf_iter_seq_show(struct seq_file *seq, void *v)
{
	struct bpf_iter_meta meta = { .seq = seq };
	struct bpf_iter__dmabuf ctx = { .meta = &meta, .dmabuf = v };
	struct bpf_prog *prog = bpf_iter_get_info(&meta, false);
	struct dma_buf *dmabuf = v;
	int ret;

	if (!prog)
		return 0;

	/* A file reference alone does not stabilize the user-supplied name. */
	mutex_lock(&dmabuf->lock);
	ret = bpf_iter_run_prog(prog, &ctx);
	mutex_unlock(&dmabuf->lock);
	return ret;
}

static void dmabuf_iter_seq_stop(struct seq_file *seq, void *v)
{
	struct dmabuf_iter_priv *priv = seq->private;

	/* A short read stops on the first buffer still to be emitted. */
	priv->pending = v;
}

static void dmabuf_iter_fini(void *data)
{
	struct dmabuf_iter_priv *priv = data;

	if (priv->pending)
		dma_buf_put(priv->pending);
}

static const struct seq_operations dmabuf_iter_seq_ops = {
	.start	= dmabuf_iter_seq_start,
	.next	= dmabuf_iter_seq_next,
	.stop	= dmabuf_iter_seq_stop,
	.show	= dmabuf_iter_seq_show,
};

static void bpf_iter_dmabuf_show_fdinfo(const struct bpf_iter_aux_info *aux,
					struct seq_file *seq)
{
	seq_puts(seq, "dmabuf iter\n");
}

static const struct bpf_iter_seq_info dmabuf_iter_seq_info = {
	.seq_ops		= &dmabuf_iter_seq_ops,
	.fini_seq_private	= dmabuf_iter_fini,
	.seq_priv_size		= sizeof(struct dmabuf_iter_priv),
};

static struct bpf_iter_reg bpf_dmabuf_reg_info = {
	.target			= "dmabuf",
	.show_fdinfo		= bpf_iter_dmabuf_show_fdinfo,
	.ctx_arg_info_size	= 1,
	.ctx_arg_info		= {
		{ offsetof(struct bpf_iter__dmabuf, dmabuf),
		  PTR_TO_BTF_ID_OR_NULL },
	},
	.seq_info		= &dmabuf_iter_seq_info,
};

DEFINE_BPF_ITER_FUNC(dmabuf, struct bpf_iter_meta *meta, struct dma_buf *dmabuf)
BTF_ID_LIST_SINGLE(bpf_dmabuf_btf_id, struct, dma_buf)

static int __init dmabuf_iter_init(void)
{
	bpf_dmabuf_reg_info.ctx_arg_info[0].btf_id = bpf_dmabuf_btf_id[0];
	return bpf_iter_reg_target(&bpf_dmabuf_reg_info);
}

late_initcall(dmabuf_iter_init);
