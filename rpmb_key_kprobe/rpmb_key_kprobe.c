// kprobe-based RPMB key capture for vivo V2314A / MT6895 / 5.10.233
//
// Target: rpmb_mtk.ko :: hmac_sha256(key, data, len, out)
//   - 8 call sites (read/write/get_wc on both eMMC and UFS)
//   - x0 = 32-byte RPMB key pointer (verified by static RE analysis)
//   - hook on entry, copy regs->regs[0] (32 bytes) into a static buffer
//
// Key is supplied by userspace via /dev/rpmb0 ioctl on every RPMB operation
// (standard RPMB mechanism), so no program-key ioctl is required.
//
// Usage:
//   insmod rpmb_key_kprobe.ko hmac_addr=0x<addr from kallsyms>
//   adb shell cat /sys/kernel/debug/rpmb_key_capture/key
//   rmmod rpmb_key_kprobe
//
// Address is passed as a module parameter because hmac_sha256 is a static
// (non-exported) symbol inside rpmb_mtk.ko, and kallsyms_lookup_name is not
// linked into vendor modules (no CRC available). Under KASLR the address
// changes every boot; fetch it at insmod time from /proc/kallsyms.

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

#define RPMB_KEY_SIZE 32
#define MAX_CAPTURES 8

static unsigned long hmac_addr;

/* Custom param ops avoid linking param_ops_ulong, whose CRC is not
 * available on the target vendor kernel (no module imports it). We use
 * simple_strtoul + scnprintf, both with known target-kernel CRCs. */
static int hmac_addr_set(const char *val, const struct kernel_param *kp)
{
	*(unsigned long *)kp->arg = simple_strtoul(val, NULL, 0);
	return 0;
}

static int hmac_addr_get(char *buf, const struct kernel_param *kp)
{
	return scnprintf(buf, PAGE_SIZE, "0x%lx\n", *(unsigned long *)kp->arg);
}

static const struct kernel_param_ops hmac_addr_ops = {
	.set = hmac_addr_set,
	.get = hmac_addr_get,
};
module_param_cb(hmac_addr, &hmac_addr_ops, &hmac_addr, 0400);
MODULE_PARM_DESC(hmac_addr, "runtime address of rpmb_mtk::hmac_sha256");

struct key_record {
	u64 seq;
	u32 len;
	u8 key[RPMB_KEY_SIZE];
};

static struct key_record records[MAX_CAPTURES];
static unsigned int record_count;
static unsigned long seq_counter;
static DEFINE_SPINLOCK(record_lock);

/* kprobe pre-handler: called with interrupts disabled on hmac_sha256 entry.
 * regs->regs[0] = x0 = key pointer. copy_from_kernel_nofault is safe here
 * (never faults, no sleeping) and is EXPORT_SYMBOL on the target kernel. */
static int __kprobes hmac_pre(struct kprobe *p, struct pt_regs *regs)
{
	unsigned long key_ptr = regs->regs[0];
	unsigned long flags;
	struct key_record *r;
	u8 tmp[RPMB_KEY_SIZE];
	int ret;

	if (!key_ptr)
		return 0;

	ret = copy_from_kernel_nofault(tmp, (void *)key_ptr, RPMB_KEY_SIZE);
	if (ret)
		return 0;

	spin_lock_irqsave(&record_lock, flags);
	r = &records[record_count % MAX_CAPTURES];
	r->seq = seq_counter++;
	r->len = RPMB_KEY_SIZE;
	memcpy(r->key, tmp, RPMB_KEY_SIZE);
	record_count++;
	spin_unlock_irqrestore(&record_lock, flags);

	return 0;
}

static struct kprobe hmac_kp = {
	.pre_handler = hmac_pre,
};

/* debugfs-free proc interface: /proc/rpmb_key_capture */
static int cap_show(struct seq_file *m, void *v)
{
	unsigned long flags;
	unsigned int n, i;

	spin_lock_irqsave(&record_lock, flags);
	n = record_count < MAX_CAPTURES ? record_count : MAX_CAPTURES;
	seq_printf(m, "captures=%u total=%u\n", n, record_count);
	for (i = 0; i < n; i++) {
		struct key_record *r = &records[i];
		int j;
		seq_printf(m, "seq=%llu len=%u key=",
			   (unsigned long long)r->seq, r->len);
		for (j = 0; j < RPMB_KEY_SIZE; j++)
			seq_printf(m, "%02x", r->key[j]);
		seq_putc(m, '\n');
	}
	spin_unlock_irqrestore(&record_lock, flags);
	return 0;
}

static int cap_open(struct inode *inode, struct file *file)
{
	return single_open(file, cap_show, NULL);
}

static const struct proc_ops cap_fops = {
	.proc_open = cap_open,
	.proc_read = seq_read,
	.proc_lseek = seq_lseek,
	.proc_release = single_release,
};

static struct proc_dir_entry *cap_proc;

static int __init rpmb_key_kprobe_init(void)
{
	int ret;

	if (!hmac_addr) {
		pr_err("rpmb_key_kprobe: hmac_addr must be specified\n");
		return -EINVAL;
	}

	hmac_kp.addr = (void *)hmac_addr;
	ret = register_kprobe(&hmac_kp);
	if (ret < 0) {
		pr_err("rpmb_key_kprobe: register_kprobe failed rc=%d\n", ret);
		return ret;
	}

	cap_proc = proc_create("rpmb_key_capture", 0400, NULL, &cap_fops);
	if (!cap_proc) {
		unregister_kprobe(&hmac_kp);
		pr_err("rpmb_key_kprobe: proc_create failed\n");
		return -ENOMEM;
	}

	pr_info("rpmb_key_kprobe: loaded, hooked hmac_sha256 @0x%lx\n",
		hmac_addr);
	return 0;
}

static void __exit rpmb_key_kprobe_exit(void)
{
	remove_proc_entry("rpmb_key_capture", NULL);
	unregister_kprobe(&hmac_kp);
	pr_info("rpmb_key_kprobe: unloaded, %u captures\n", record_count);
}

module_init(rpmb_key_kprobe_init);
module_exit(rpmb_key_kprobe_exit);

MODULE_LICENSE("GPL");
MODULE_AUTHOR("reverse-engineered for vivo V2314A 5.10.233");
MODULE_DESCRIPTION("Capture 32-byte RPMB key at rpmb_mtk::hmac_sha256 entry");

/* Cloud-build shim: ensure an (empty) __ex_table exists to match vendor ABI. */
asm(".pushsection __ex_table, \"a\"\n"
    ".popsection\n");
