// TEEC World-Shared-Memory (WSM) dumper for vivo V2314A / MT6895 / 5.10.233
//
// Purpose: one-shot experiment to determine whether the real RPMB key ever
// appears in Normal World memory during TEEC calls (gatekeeper enroll /
// keymint). If the key is generated/used entirely inside the Trustonic
// secure world, no WSM buffer will contain a 32-byte high-entropy key and
// the Linux-side kprobe path is a dead end.
//
// Two hook points (both EXPORT_SYMBOL, runtime addresses passed as params):
//   gz_tz_system :: KREE_TeeServiceCall
//       x0=session x1=cmdID x2=paramTypes x3=MTEEC_PARAM[4] x4=retOrigin
//       MTEEC_PARAM[i] = { void *buffer(+0,8B); uint32_t len(+8,4B) }
//   mcDrvModule  :: teec_invoke_command
//       x0=session x1=cmdID x2=TEEC_Operation* x3=retOrigin
//       TEEC_Operation = { started(+0) paramTypes(+4) params[4](+8,16B each) }
//       params[i] = { void *buffer(+0,8B); size_t size(+8,8B) }
//
// paramTypes: 4 bits per param. type>=4 => memref (buffer/len valid).
//
// Output: /proc/tee_wsm_dump
// Usage:
//   insmod tee_wsm_dump.ko kree_addr=0x.. teec_addr=0x..
//   cat /proc/tee_wsm_dump
//   rmmod tee_wsm_dump
//
// All imports (copy_from_kernel_nofault, proc_create, seq_*, simple_strtoul,
// scnprintf, raw spinlocks, memcpy) have known CRCs on the target vendor
// kernel, already pinned in the workflow's extra_symbols.symvers.

#include <linux/init.h>
#include <linux/kernel.h>
#include <linux/kprobes.h>
#include <linux/module.h>
#include <linux/moduleparam.h>
#include <linux/proc_fs.h>
#include <linux/seq_file.h>
#include <linux/spinlock.h>
#include <linux/string.h>
#include <linux/uaccess.h>
#include <linux/errno.h>

#define MAX_DUMPS 32
#define MAX_PARAMS 4
#define DUMP_LEN 64

static unsigned long kree_addr;
static unsigned long teec_addr;

/* custom param ops: avoid param_ops_ulong (no CRC on target kernel) */
static int addr_set(const char *val, const struct kernel_param *kp)
{
	*(unsigned long *)kp->arg = simple_strtoul(val, NULL, 0);
	return 0;
}
static int addr_get(char *buf, const struct kernel_param *kp)
{
	return scnprintf(buf, PAGE_SIZE, "0x%lx\n", *(unsigned long *)kp->arg);
}
static const struct kernel_param_ops addr_ops = {
	.set = addr_set,
	.get = addr_get,
};
module_param_cb(kree_addr, &addr_ops, &kree_addr, 0400);
module_param_cb(teec_addr, &addr_ops, &teec_addr, 0400);
MODULE_PARM_DESC(kree_addr, "runtime address of gz_tz_system::KREE_TeeServiceCall");
MODULE_PARM_DESC(teec_addr, "runtime address of mcDrvModule::teec_invoke_command");

struct param_rec {
	u32 type;
	u32 len;
	u8 data[DUMP_LEN];
};

struct wsm_rec {
	u64 seq;
	u32 src;          /* 0=KREE 1=TEEC */
	u32 cmd;
	u32 param_types;
	u32 nparams;
	struct param_rec params[MAX_PARAMS];
};

static struct wsm_rec records[MAX_DUMPS];
static unsigned int record_count;
static unsigned long seq_counter;
static DEFINE_SPINLOCK(record_lock);

/* copy up to DUMP_LEN bytes from a WSM buffer, safe under kprobe context */
static void read_buf(struct param_rec *pr, unsigned long ptr, u32 len)
{
	u32 n = len > DUMP_LEN ? DUMP_LEN : len;

	pr->len = len;
	if (!ptr || !n)
		return;
	copy_from_kernel_nofault(pr->data, (void *)ptr, n);
}

/* KREE path: x2=paramTypes, x3=MTEEC_PARAM[4] */
static int __kprobes kree_pre(struct kprobe *p, struct pt_regs *regs)
{
	u32 ptypes = (u32)regs->regs[2];
	unsigned long parr = regs->regs[3];
	unsigned long flags;
	struct wsm_rec *r;
	int i;

	if (!parr)
		return 0;

	spin_lock_irqsave(&record_lock, flags);
	r = &records[record_count % MAX_DUMPS];
	r->seq = seq_counter++;
	r->src = 0;
	r->cmd = (u32)regs->regs[1];
	r->param_types = ptypes;
	r->nparams = MAX_PARAMS;
	for (i = 0; i < MAX_PARAMS; i++) {
		unsigned long ent = parr + i * 16;
		unsigned long buf;
		u32 len = 0;

		r->params[i].type = (ptypes >> (4 * i)) & 0xf;
		r->params[i].len = 0;
		memset(r->params[i].data, 0, DUMP_LEN);
		if (r->params[i].type < 4)
			continue;
		if (copy_from_kernel_nofault(&buf, (void *)ent, 8))
			continue;
		if (copy_from_kernel_nofault(&len, (void *)(ent + 8), 4))
			len = 0;
		read_buf(&r->params[i], buf, len);
	}
	record_count++;
	spin_unlock_irqrestore(&record_lock, flags);
	return 0;
}

/* TEEC path: x1=cmdID, x2=TEEC_Operation* */
static int __kprobes teec_pre(struct kprobe *p, struct pt_regs *regs)
{
	unsigned long op = regs->regs[2];
	u32 ptypes;
	unsigned long flags;
	struct wsm_rec *r;
	int i;

	if (!op)
		return 0;
	if (copy_from_kernel_nofault(&ptypes, (void *)(op + 4), 4))
		return 0;

	spin_lock_irqsave(&record_lock, flags);
	r = &records[record_count % MAX_DUMPS];
	r->seq = seq_counter++;
	r->src = 1;
	r->cmd = (u32)regs->regs[1];
	r->param_types = ptypes;
	r->nparams = MAX_PARAMS;
	for (i = 0; i < MAX_PARAMS; i++) {
		unsigned long ent = op + 8 + i * 16;
		unsigned long buf;
		u64 size = 0;

		r->params[i].type = (ptypes >> (4 * i)) & 0xf;
		r->params[i].len = 0;
		memset(r->params[i].data, 0, DUMP_LEN);
		if (r->params[i].type < 4)
			continue;
		if (copy_from_kernel_nofault(&buf, (void *)ent, 8))
			continue;
		if (copy_from_kernel_nofault(&size, (void *)(ent + 8), 8))
			size = 0;
		read_buf(&r->params[i], buf, (u32)size);
	}
	record_count++;
	spin_unlock_irqrestore(&record_lock, flags);
	return 0;
}

static struct kprobe kree_kp = { .pre_handler = kree_pre };
static struct kprobe teec_kp = { .pre_handler = teec_pre };

static int dump_show(struct seq_file *m, void *v)
{
	unsigned long flags;
	unsigned int n, i, j;

	spin_lock_irqsave(&record_lock, flags);
	n = record_count < MAX_DUMPS ? record_count : MAX_DUMPS;
	seq_printf(m, "dumps=%u total=%u\n", n, record_count);
	for (i = 0; i < n; i++) {
		struct wsm_rec *r = &records[i];
		seq_printf(m, "seq=%llu src=%s cmd=0x%x ptypes=0x%x\n",
			   (unsigned long long)r->seq,
			   r->src ? "TEEC" : "KREE", r->cmd, r->param_types);
		for (j = 0; j < r->nparams; j++) {
			struct param_rec *pr = &r->params[j];
			int k;
			if (pr->type < 4)
				continue;
			seq_printf(m, "  p%u type=%u len=%u data=", j,
				   pr->type, pr->len);
			for (k = 0; k < (pr->len > DUMP_LEN ? DUMP_LEN : pr->len); k++)
				seq_printf(m, "%02x", pr->data[k]);
			seq_putc(m, '\n');
		}
	}
	spin_unlock_irqrestore(&record_lock, flags);
	return 0;
}

static int dump_open(struct inode *inode, struct file *file)
{
	return single_open(file, dump_show, NULL);
}

static const struct proc_ops dump_fops = {
	.proc_open = dump_open,
	.proc_read = seq_read,
	.proc_lseek = seq_lseek,
	.proc_release = single_release,
};

static struct proc_dir_entry *dump_proc;

static int __init tee_wsm_dump_init(void)
{
	int ret;

	if (!kree_addr && !teec_addr) {
		pr_err("tee_wsm_dump: kree_addr or teec_addr required\n");
		return -EINVAL;
	}

	if (kree_addr) {
		kree_kp.addr = (void *)kree_addr;
		ret = register_kprobe(&kree_kp);
		if (ret < 0) {
			pr_err("tee_wsm_dump: register kree_kprobe failed rc=%d\n", ret);
			return ret;
		}
		pr_info("tee_wsm_dump: hooked KREE_TeeServiceCall @0x%lx\n", kree_addr);
	}
	if (teec_addr) {
		teec_kp.addr = (void *)teec_addr;
		ret = register_kprobe(&teec_kp);
		if (ret < 0) {
			pr_err("tee_wsm_dump: register teec_kprobe failed rc=%d\n", ret);
			if (kree_addr)
				unregister_kprobe(&kree_kp);
			return ret;
		}
		pr_info("tee_wsm_dump: hooked teec_invoke_command @0x%lx\n", teec_addr);
	}

	dump_proc = proc_create("tee_wsm_dump", 0400, NULL, &dump_fops);
	if (!dump_proc) {
		if (kree_addr)
			unregister_kprobe(&kree_kp);
		if (teec_addr)
			unregister_kprobe(&teec_kp);
		pr_err("tee_wsm_dump: proc_create failed\n");
		return -ENOMEM;
	}
	return 0;
}

static void __exit tee_wsm_dump_exit(void)
{
	remove_proc_entry("tee_wsm_dump", NULL);
	if (kree_addr)
		unregister_kprobe(&kree_kp);
	if (teec_addr)
		unregister_kprobe(&teec_kp);
	pr_info("tee_wsm_dump: unloaded, %u dumps\n", record_count);
}

module_init(tee_wsm_dump_init);
module_exit(tee_wsm_dump_exit);

MODULE_LICENSE("GPL");
MODULE_AUTHOR("reverse-engineered for vivo V2314A 5.10.233");
MODULE_DESCRIPTION("Dump TEEC world-shared-memory to test if RPMB key is in Normal World");

asm(".pushsection __ex_table, \"a\"\n"
    ".popsection\n");
