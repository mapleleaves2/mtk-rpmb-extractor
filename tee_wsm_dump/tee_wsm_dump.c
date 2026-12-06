// TEEC WSM two-level dumper for vivo V2314A / MT6895 / 5.10.233
//
// Level 1: dump the argument register that points to a kernel structure.
// Level 2: scan that buffer for kernel pointers (0xffffff....) and dump
//          what they point to. This reaches the actual WSM memref buffers
//          where TEEC parameters (and possibly the RPMB key) live.
//
// Hooks: user_ioctl(0) / gp_worker(1) / _copy_from_user(2) /
//        iwp_invoke_command(3) / client_gp_invoke_command(4)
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

#define MAX_DUMPS 96
#define DUMP_LEN 128
#define NSEC 3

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
static const struct kernel_param_ops addr_ops = { .set = addr_set, .get = addr_get };
module_param_cb(ioctl_addr, &addr_ops, &ioctl_addr, 0400);
module_param_cb(gp_addr, &addr_ops, &gp_addr, 0400);
module_param_cb(cfu_addr, &addr_ops, &cfu_addr, 0400);
module_param_cb(iwp_addr, &addr_ops, &iwp_addr, 0400);
module_param_cb(cg_addr, &addr_ops, &cg_addr, 0400);

struct wsm_rec {
	u32 src;
	u32 hit;
	unsigned long regs[6];
	u32 nz;
	u8 data[DUMP_LEN];
	u32 nsec;
	u32 sec_ptr[NSEC];
	u32 sec_nz[NSEC];
	u8 sec[NSEC][DUMP_LEN];
};

static struct wsm_rec records[MAX_DUMPS];
static unsigned int record_count;
static DEFINE_SPINLOCK(record_lock);

static int is_kptr(unsigned long v)
{
	/* arm64 kernel logical pointers */
	return v >= 0xffffff0000000000UL && v < 0xfffffffffffff000UL &&
	       (v & 0x7) == 0;
}

static u32 dump_buf(unsigned long ptr, u8 *out)
{
	u32 i, nz = 0;
	memset(out, 0, DUMP_LEN);
	if (ptr >= 0x1000 && !copy_from_kernel_nofault(out, (void *)ptr, DUMP_LEN))
		for (i = 0; i < DUMP_LEN; i++)
			if (out[i]) nz++;
	return nz;
}

/* src: 0=ioctl 1=gp 2=cfu 3=iwp 4=cg. idx = arg register to dump at L1. */
static void save(u32 src, struct pt_regs *regs, int idx)
{
	unsigned long flags;
	struct wsm_rec *r;
	unsigned long ptr = idx >= 0 ? regs->regs[idx] : 0;
	u8 tmp[DUMP_LEN];
	u32 nz, i, j, ns = 0;

	nz = dump_buf(ptr, tmp);

	spin_lock_irqsave(&record_lock, flags);
	r = &records[record_count % MAX_DUMPS];
	r->src = src;
	r->hit = record_count;
	for (i = 0; i < 6; i++) r->regs[i] = regs->regs[i];
	r->nz = nz;
	memcpy(r->data, tmp, DUMP_LEN);

	/* level 2: find kernel pointers inside L1 buffer, deref them */
	for (i = 0; i + 8 <= DUMP_LEN && ns < NSEC; i += 8) {
		unsigned long p;
		memcpy(&p, tmp + i, 8);
		if (!is_kptr(p)) continue;
		/* skip pointers that are just echoes of nearby struct fields */
		if (ns && p == r->sec_ptr[ns - 1]) continue;
		r->sec_ptr[ns] = (u32)p;
		r->sec_nz[ns] = dump_buf(p, r->sec[ns]);
		ns++;
	}
	r->nsec = ns;
	record_count++;
	spin_unlock_irqrestore(&record_lock, flags);
}

static int __kprobes ioctl_pre(struct kprobe *p, struct pt_regs *regs) { save(0, regs, 2); return 0; }
static int __kprobes gp_pre(struct kprobe *p, struct pt_regs *regs)   { save(1, regs, 0); return 0; }
static int __kprobes cfu_pre(struct kprobe *p, struct pt_regs *regs)  { save(2, regs, 0); return 0; }
static int __kprobes iwp_pre(struct kprobe *p, struct pt_regs *regs)  { save(3, regs, 0); return 0; }
static int __kprobes cg_pre(struct kprobe *p, struct pt_regs *regs)   { save(4, regs, 0); return 0; }

static struct kprobe kps[5] = {
	{ .pre_handler = ioctl_pre }, { .pre_handler = gp_pre },
	{ .pre_handler = cfu_pre }, { .pre_handler = iwp_pre },
	{ .pre_handler = cg_pre },
};
static unsigned long addrs[5];

static void print_hex(struct seq_file *m, u8 *d, u32 n)
{
	u32 j;
	for (j = 0; j < n; j++) seq_printf(m, "%02x", d[j]);
}

static int dump_show(struct seq_file *m, void *v)
{
	unsigned long flags;
	unsigned int n, i, k;

	spin_lock_irqsave(&record_lock, flags);
	n = record_count < MAX_DUMPS ? record_count : MAX_DUMPS;
	seq_printf(m, "dumps=%u total=%u [1=ioctl 2=gp 3=cfu 4=iwp 5=cg]\n", n, record_count);
	for (i = 0; i < n; i++) {
		struct wsm_rec *r = &records[i];
		seq_printf(m, "src=%u hit=%u regs=%lx %lx %lx %lx %lx %lx nz=%u L1=",
			   r->src, r->hit, r->regs[0], r->regs[1], r->regs[2],
			   r->regs[3], r->regs[4], r->regs[5], r->nz);
		print_hex(m, r->data, DUMP_LEN);
		for (k = 0; k < r->nsec; k++) {
			seq_printf(m, "\n  L2[%u] ptr=0x%x nz=%u d=", k,
				   r->sec_ptr[k], r->sec_nz[k]);
			print_hex(m, r->sec[k], DUMP_LEN);
		}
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
		if (ret < 0) { pr_err("tee_wsm_dump: hook %d failed rc=%d\n", i, ret); continue; }
		addrs[i] = a[i]; hooked++;
	}
	if (!hooked) return -EINVAL;
	dump_proc = proc_create("tee_wsm_dump", 0400, NULL, &dump_fops);
	if (!dump_proc) {
		for (i = 0; i < 5; i++) if (addrs[i]) unregister_kprobe(&kps[i]);
		return -ENOMEM;
	}
	pr_info("tee_wsm_dump: ready, %d hooks, two-level dump\n", hooked);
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
MODULE_DESCRIPTION("Two-level MobiCore TEEC WSM dumper to locate RPMB key in Normal World");
