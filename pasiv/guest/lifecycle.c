// SPDX-License-Identifier: GPL-2.0
#include <linux/module.h>
#include <linux/net.h>
#include <linux/oom.h>
#include <linux/workqueue.h>
#include <linux/reboot.h>
#include <linux/random.h>
#include <net/net_namespace.h>
#include <uapi/linux/vm_sockets.h>

// Connecting is the entire message. The host owns a listener per event.
static void notify_host(unsigned int port)
{
	struct sockaddr_vm host = {
		.svm_family = AF_VSOCK,
		.svm_cid = VMADDR_CID_HOST,
		.svm_port = port,
	};
	struct socket *sock;

	if (!sock_create_kern(&init_net, AF_VSOCK, SOCK_STREAM, 0, &sock)) {
		kernel_connect(sock, (struct sockaddr *)&host, sizeof(host), 0);
		sock_release(sock);
	}
}

// Only an orderly restart runs this notifier before the VMM resets.
static int notify_reboot(struct notifier_block *nb, unsigned long action, void *arg)
{
	if (action == SYS_RESTART)
		notify_host(1025);
	return NOTIFY_DONE;
}

// Never allocate a socket or wait for the host in the OOM path. Report
// pressure even if virtio-balloon releases enough pages to avoid a kill.
static void report_oom(struct work_struct *work)
{
	notify_host(1027);
}
static DECLARE_WORK(oom_work, report_oom);

static int notify_oom(struct notifier_block *nb, unsigned long action, void *arg)
{
	schedule_work(&oom_work);
	return NOTIFY_DONE;
}

static struct notifier_block oom_notifier = {
	.notifier_call = notify_oom,
};

static struct notifier_block reboot_notifier = {
	.notifier_call = notify_reboot,
};

#ifdef CONFIG_X86
// Firecracker has no ACPI power switch. Its i8042 reset exits the VMM.
// Run after native poweroff handlers so ACPI guests keep their normal path.
static int reset_on_poweroff(struct sys_off_data *data)
{
	emergency_restart();
	return NOTIFY_DONE;
}
#endif

// Not all VMMs and architectures provide VMGenID. Force a synchronous
// reseed with fresh host randomness before PID 1 opens the guest disk.
static int reseed(const char *seed, const struct kernel_param *kp)
{
	// The module parameter lock serializes writes. Each clone gets one seed.
	static bool seeded;

	if (seeded)
		return -EPERM;
	if (strlen(seed) != 64 || strspn(seed, "0123456789abcdefABCDEF") != 64)
		return -EINVAL;
	add_vmfork_randomness(seed, 64);
	seeded = true;
	return 0;
}

static const struct kernel_param_ops seed_ops = {
	.set = reseed,
};
module_param_cb(fork_seed, &seed_ops, NULL, 0200);

static int __init pasiv_lifecycle_init(void)
{
	int ret;

	ret = register_reboot_notifier(&reboot_notifier);
	if (ret)
		return ret;
	ret = register_oom_notifier(&oom_notifier);
	if (ret) {
		unregister_reboot_notifier(&reboot_notifier);
		return ret;
	}
#ifdef CONFIG_X86
	ret = PTR_ERR_OR_ZERO(register_sys_off_handler(SYS_OFF_MODE_POWER_OFF,
			SYS_OFF_PRIO_LOW, reset_on_poweroff, NULL));
	if (ret) {
		unregister_oom_notifier(&oom_notifier);
		cancel_work_sync(&oom_work);
		unregister_reboot_notifier(&reboot_notifier);
	}
#endif
	return ret;
}
module_init(pasiv_lifecycle_init);
MODULE_DESCRIPTION("Pasiv guest reboot notification and poweroff fallback");
MODULE_LICENSE("GPL");
