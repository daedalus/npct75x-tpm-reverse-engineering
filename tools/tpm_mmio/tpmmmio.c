// SPDX-License-Identifier: GPL-2.0
/* tpmmmio: userspace window onto the LPC TPM TIS MMIO range (0xFED40000).
 *
 * Deliberately dumb: ioremap + bounded read/write at a file offset.
 * All TIS protocol logic (localities, FIFO) lives in userspace.
 * Exists because CONFIG_STRICT_DEVMEM blocks /dev/mem even for root,
 * and the platform device exposes no sysfs resource file.
 */
#include <linux/fs.h>
#include <linux/io.h>
#include <linux/miscdevice.h>
#include <linux/module.h>
#include <linux/slab.h>
#include <linux/uaccess.h>

#define TPM_MMIO_PHYS 0xFED40000ULL
#define TPM_MMIO_LEN  0x5000

static void __iomem *tpmmmio_base;

static ssize_t tpmmmio_read(struct file *f, char __user *buf, size_t count,
			    loff_t *ppos)
{
	char kbuf[64];
	size_t done = 0;

	if (*ppos < 0 || *ppos >= TPM_MMIO_LEN)
		return 0;
	count = min(count, (size_t)(TPM_MMIO_LEN - *ppos));
	while (done < count) {
		size_t chunk = min(count - done, sizeof(kbuf));

		memcpy_fromio(kbuf, tpmmmio_base + *ppos + done, chunk);
		if (copy_to_user(buf + done, kbuf, chunk))
			return done ? done : -EFAULT;
		done += chunk;
	}
	*ppos += done;
	return done;
}

static ssize_t tpmmmio_write(struct file *f, const char __user *buf,
			     size_t count, loff_t *ppos)
{
	char kbuf[64];
	size_t done = 0;

	if (*ppos < 0 || *ppos >= TPM_MMIO_LEN)
		return -EINVAL;
	count = min(count, (size_t)(TPM_MMIO_LEN - *ppos));
	while (done < count) {
		size_t chunk = min(count - done, sizeof(kbuf));

		if (copy_from_user(kbuf, buf + done, chunk))
			return done ? done : -EFAULT;
		memcpy_toio(tpmmmio_base + *ppos + done, kbuf, chunk);
		done += chunk;
	}
	*ppos += done;
	return done;
}

static const struct file_operations tpmmmio_fops = {
	.owner = THIS_MODULE,
	.read = tpmmmio_read,
	.write = tpmmmio_write,
	.llseek = default_llseek,
};

static struct miscdevice tpmmmio_dev = {
	.minor = MISC_DYNAMIC_MINOR,
	.name = "tpmmmio",
	.mode = 0600,
	.fops = &tpmmmio_fops,
};

static int __init tpmmmio_init(void)
{
	int rc;

	tpmmmio_base = ioremap(TPM_MMIO_PHYS, TPM_MMIO_LEN);
	if (!tpmmmio_base) {
		pr_err("tpmmmio: ioremap(0x%llx) failed\n", TPM_MMIO_PHYS);
		return -ENOMEM;
	}
	rc = misc_register(&tpmmmio_dev);
	if (rc) {
		pr_err("tpmmmio: misc_register failed rc=%d\n", rc);
		iounmap(tpmmmio_base);
		return rc;
	}
	pr_info("tpmmmio: mapped 0x%llx len 0x%x at %p, /dev/%s (minor %d)\n",
		TPM_MMIO_PHYS, TPM_MMIO_LEN, tpmmmio_base,
		tpmmmio_dev.name, tpmmmio_dev.minor);
	return 0;
}

static void __exit tpmmmio_exit(void)
{
	misc_deregister(&tpmmmio_dev);
	iounmap(tpmmmio_base);
	pr_info("tpmmmio: unloaded\n");
}

module_init(tpmmmio_init);
module_exit(tpmmmio_exit);
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("Userspace window onto LPC TPM TIS MMIO (FED40000)");
MODULE_AUTHOR("npct75x-tpm-reverse-engineering");
