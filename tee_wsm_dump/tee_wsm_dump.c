// TEEC WSM dumper for vivo V2314A / MT6895 / 5.10.233
//
// Experiment: is the real RPMB key ever visible in Normal World memory?
// Hook points:
//   mcDrvModule::user_ioctl                        - log ioctl cmd
//   mcDrvModule::protocol_be_gp_invoke_command_worker - dump x0..x3 buffers
//
// The GP invoke worker is the kernel-side aggregation point for every
// TEEC invoke command; its arguments live in kernel-space WSM buffers,
// readable with copy_from_kernel_nofault. If no 32-byte high-entropy
// value appears here during gatekeeper/keymint operations, the RPMB key
// never leaves the secure world and the Linux-side path is a dead end.
//
// Output: /proc/tee_wsm_dump
// Usage: insmod tee_wsm_dump.ko ioctl_addr=0x.. gp_addr=0x..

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

#define MAX_DUMPS 64
#define DUMP_LEN 256

static unsigned long ioctl_addr;
static unsigned long gp_addr;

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
module_param_cb(ioctl_addr, &addr_ops, &ioctl_addr, 0400);
module_param_cb(gp_addr, &addr_ops, &gp_addr, 0400);
MODULE_PARM_DESC(ioctl_addr, "runtime address of mcDrvModule::user_ioctl");
MODULE_PARM_DESC(gp_addr, "runtime address of mcDrvModule::protocol_be_gp_invoke_command_worker");

struct wsm_rec {
	u64 seq;
	u32 src;          /* 0=ioctl 1=gp-argN */
	u32 cmd;          /* ioctl cmd or arg index */
	u32 len;          /* nonzero byte count */
	u8 data[DUMP_LEN];
};

static struct wsm_rec records[MAX_DUMPS];
static unsigned int record_count;
static unsigned long seq_counter;
static DEFINE_SPINLOCK(record_lock);

static void save_buf(u32 src, u32 cmd, unsigned long ptr, u32 *dlen)
{
	unsigned long flags;
	struct wsm_rec *r;
	u8 tmp[DUMP_LEN];
	u32 i, nz = 0;

	if (!ptr || ptr < 0x1000)
		return;
	if (copy_from_kernel_nofault(tmp, (void *)ptr, DUMP_LEN))
		return;
	for (i = 0; i < DUMP_LEN; i++)
		if (tmp[i])
			nz++;
	if (nz < 16)          /* ignore all-zero / near-empty regs */
		return;

	spin_lock_irqsave(&record_lock, flags);
	r = &records[record_count % MAX_DUMPS];
	r->seq = seq_counter++;
	r->src = src;
	r->cmd = cmd;
	r->len = nz;
	memcpy(r->data, tmp, DUMP_LEN);
	record_count++;
	spin_unlock_irqrestore(&record_lock, flags);
	if (dlen)
		*dlen = nz;
}

/* src=0: /dev/mobicore-user ioctl. x1=cmd, x2=user arg pointer.
 * user VA is PAN-protected in kprobe context; try but expect zeros. */
static int __kprobes ioctl_pre(struct kprobe *p, struct pt_regs *regs)
{
	save_buf(0, (u32)regs->regs[1], regs->regs[2], NULL);
	return 0;
}

/* src=1: GP invoke worker. Dump x0..x3 (kernel WSM pointers). */
static int __kprobes gp_pre(struct kprobe *p, struct pt_regs *regs)
{
	int i;

	for (i = 0; i < 4; i++)
		save_buf(1, i, regs->regs[i], NULL);
	return 0;
}

static struct kprobe ioctl_kp = { .pre_handler = ioctl_pre };
static struct kprobe gp_kp = { .pre_handler = gp_pre };

static int dump_show(struct seq_file *m, void *v)
{
	unsigned long flags;
	unsigned int n, i, j;

	spin_lock_irqsave(&record_lock, flags);
	n = record_count < MAX_DUMPS ? record_count : MAX_DUMPS;
	seq_printf(m, "dumps=%u total=%u\n", n, record_count);
	for (i = 0; i < n; i++) {
		struct wsm_rec *r = &records[i];
		seq_printf(m, "seq=%llu src=%s cmd=0x%x nz=%u data=",
			   (unsigned long long)r->seq,
			   r->src ? "GP" : "IOCTL", r->cmd, r->len);
		for (j = 0; j < DUMP_LEN; j++)
			seq_printf(m, "%02x", r->data[j]);
		seq_putc(m, '\n');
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

	if (!ioctl_addr && !gp_addr) {
		pr_err("tee_wsm_dump: ioctl_addr or gp_addr required\n");
		return -EINVAL;
	}

	if (ioctl_addr) {
		ioctl_kp.addr = (void *)ioctl_addr;
		ret = register_kprobe(&ioctl_kp);
		if (ret < 0) {
			pr_err("tee_wsm_dump: register ioctl_kprobe failed rc=%d\n", ret);
			return ret;
		}
		pr_info("tee_wsm_dump: hooked user_ioctl @0x%lx\n", ioctl_addr);
	}
	if (gp_addr) {
		gp_kp.addr = (void *)gp_addr;
		ret = register_kprobe(&gp_kp);
		if (ret < 0) {
			pr_err("tee_wsm_dump: register gp_kprobe failed rc=%d\n", ret);
			if (ioctl_addr)
				unregister_kprobe(&ioctl_kp);
			return ret;
		}
		pr_info("tee_wsm_dump: hooked gp_invoke_worker @0x%lx\n", gp_addr);
	}

	dump_proc = proc_create("tee_wsm_dump", 0400, NULL, &dump_fops);
	if (!dump_proc) {
		if (ioctl_addr)
			unregister_kprobe(&ioctl_kp);
		if (gp_addr)
			unregister_kprobe(&gp_kp);
		pr_err("tee_wsm_dump: proc_create failed\n");
		return -ENOMEM;
	}
	return 0;
}

static void __exit tee_wsm_dump_exit(void)
{
	remove_proc_entry("tee_wsm_dump", NULL);
	if (ioctl_addr)
		unregister_kprobe(&ioctl_kp);
	if (gp_addr)
		unregister_kprobe(&gp_kp);
	pr_info("tee_wsm_dump: unloaded, %u dumps\n", record_count);
}

module_init(tee_wsm_dump_init);
module_exit(tee_wsm_dump_exit);

MODULE_LICENSE("GPL");
MODULE_AUTHOR("reverse-engineered for vivo V2314A 5.10.233");
MODULE_DESCRIPTION("Dump GP TEEC invoke WSM buffers to test key visibility in Normal World");

asm(".pushsection __ex_table, \"a\"\n"
    ".popsection\n");
