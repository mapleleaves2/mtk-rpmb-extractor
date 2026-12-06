// TEEC WSM dumper for vivo V2314A / MT6895 / 5.10.233
//
// Diagnostic: record EVERY hook hit with raw argument registers, no filtering.
// Hooks (all selectable by module param):
//   ioctl_addr = mcDrvModule::user_ioctl        - x1=cmd, x2=user arg
//   gp_addr    = mcDrvModule::protocol_be_gp_invoke_command_worker - x0..x3
//   cfu_addr   = mcDrvModule::_copy_from_user   - x0=kernel dest, x2=len
//   iwp_addr   = mcDrvModule::iwp_invoke_command
//   cg_addr    = mcDrvModule::client_gp_invoke_command
//
// For each hit: store src tag + all 6 argument registers (raw values) +
// a best-effort dump of the first arg register if it looks like a kernel ptr.
// Output: /proc/tee_wsm_dump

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

#define MAX_DUMPS 128
#define DUMP_LEN 128

static unsigned long ioctl_addr, gp_addr, cfu_addr, iwp_addr, cg_addr;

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
	.set = addr_set, .get = addr_get,
};
module_param_cb(ioctl_addr, &addr_ops, &ioctl_addr, 0400);
module_param_cb(gp_addr, &addr_ops, &gp_addr, 0400);
module_param_cb(cfu_addr, &addr_ops, &cfu_addr, 0400);
module_param_cb(iwp_addr, &addr_ops, &iwp_addr, 0400);
module_param_cb(cg_addr, &addr_ops, &cg_addr, 0400);

struct wsm_rec {
	u32 src;
	u32 hit;                    /* per-source hit counter */
	unsigned long regs[6];      /* x0..x5 raw */
	u32 nz;                     /* nonzero bytes in dumped buffer */
	u8 data[DUMP_LEN];
};

static struct wsm_rec records[MAX_DUMPS];
static unsigned int record_count;
static DEFINE_SPINLOCK(record_lock);

static void save_regs(u32 src, struct pt_regs *regs, int dump_idx)
{
	unsigned long flags;
	struct wsm_rec *r;
	u8 tmp[DUMP_LEN];
	u32 i, nz = 0;
	unsigned long ptr = dump_idx >= 0 ? regs->regs[dump_idx] : 0;

	memset(tmp, 0, sizeof(tmp));
	if (ptr >= 0x1000 && !copy_from_kernel_nofault(tmp, (void *)ptr, DUMP_LEN))
		for (i = 0; i < DUMP_LEN; i++)
			if (tmp[i]) nz++;

	spin_lock_irqsave(&record_lock, flags);
	r = &records[record_count % MAX_DUMPS];
	r->src = src;
	r->hit = record_count;
	for (i = 0; i < 6; i++)
		r->regs[i] = regs->regs[i];
	r->nz = nz;
	memcpy(r->data, tmp, DUMP_LEN);
	record_count++;
	spin_unlock_irqrestore(&record_lock, flags);
}

static int __kprobes ioctl_pre(struct kprobe *p, struct pt_regs *regs)
{
	save_regs(0, regs, 2);   /* dump x2 (user arg, may fault -> zeros) */
	return 0;
}
static int __kprobes gp_pre(struct kprobe *p, struct pt_regs *regs)
{
	save_regs(1, regs, 0);   /* dump x0 */
	return 0;
}
static int __kprobes cfu_pre(struct kprobe *p, struct pt_regs *regs)
{
	save_regs(2, regs, 0);   /* dump x0 = kernel dest (before copy, may be old) */
	return 0;
}
static int __kprobes iwp_pre(struct kprobe *p, struct pt_regs *regs)
{
	save_regs(3, regs, 0);
	return 0;
}
static int __kprobes cg_pre(struct kprobe *p, struct pt_regs *regs)
{
	save_regs(4, regs, 0);
	return 0;
}

static struct kprobe kps[5] = {
	{ .pre_handler = ioctl_pre },
	{ .pre_handler = gp_pre },
	{ .pre_handler = cfu_pre },
	{ .pre_handler = iwp_pre },
	{ .pre_handler = cg_pre },
};
static unsigned long addrs[5];

static int dump_show(struct seq_file *m, void *v)
{
	unsigned long flags;
	unsigned int n, i, j;

	spin_lock_irqsave(&record_lock, flags);
	n = record_count < MAX_DUMPS ? record_count : MAX_DUMPS;
	seq_printf(m, "dumps=%u total=%u [1=ioctl 2=gp 3=cfu 4=iwp 5=cg]\n", n, record_count);
	for (i = 0; i < n; i++) {
		struct wsm_rec *r = &records[i];
		seq_printf(m, "src=%u hit=%u regs=%lx %lx %lx %lx %lx %lx nz=%u data=",
			   r->src, r->hit, r->regs[0], r->regs[1], r->regs[2],
			   r->regs[3], r->regs[4], r->regs[5], r->nz);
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
	.proc_open = dump_open, .proc_read = seq_read,
	.proc_lseek = seq_lseek, .proc_release = single_release,
};
static struct proc_dir_entry *dump_proc;

static int __init tee_wsm_dump_init(void)
{
	unsigned long a[5] = { ioctl_addr, gp_addr, cfu_addr, iwp_addr, cg_addr };
	int i, ret, hooked = 0;

	for (i = 0; i < 5; i++) {
		if (!a[i]) continue;
		kps[i].addr = (void *)a[i];
		ret = register_kprobe(&kps[i]);
		if (ret < 0) {
			pr_err("tee_wsm_dump: hook %d @0x%lx failed rc=%d\n", i, a[i], ret);
			continue;
		}
		addrs[i] = a[i];
		hooked++;
		pr_info("tee_wsm_dump: hook %d @0x%lx ok\n", i, a[i]);
	}
	if (!hooked) { pr_err("tee_wsm_dump: no hooks registered\n"); return -EINVAL; }

	dump_proc = proc_create("tee_wsm_dump", 0400, NULL, &dump_fops);
	if (!dump_proc) {
		for (i = 0; i < 5; i++) if (addrs[i]) unregister_kprobe(&kps[i]);
		return -ENOMEM;
	}
	pr_info("tee_wsm_dump: ready, %d hooks\n", hooked);
	return 0;
}

static void __exit tee_wsm_dump_exit(void)
{
	int i;
	remove_proc_entry("tee_wsm_dump", NULL);
	for (i = 0; i < 5; i++) if (addrs[i]) unregister_kprobe(&kps[i]);
	pr_info("tee_wsm_dump: unloaded, %u hits\n", record_count);
}

module_init(tee_wsm_dump_init);
module_exit(tee_wsm_dump_exit);
MODULE_LICENSE("GPL");
MODULE_AUTHOR("reverse-engineered for vivo V2314A 5.10.233");
MODULE_DESCRIPTION("Diagnostic raw-register dumper for MobiCore TEEC call paths");
