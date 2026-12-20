// SPDX-License-Identifier: GPL-2.0
#include <linux/module.h>
#include <linux/net.h>
#include <linux/reboot.h>
#include <linux/random.h>
#include <net/net_namespace.h>
#include <uapi/linux/vm_sockets.h>

// Both a panic and a clean reboot reset the VMM. Only an orderly restart
// runs the reboot notifier, while vsock is still available. Connecting is
// the entire message: the broker checks its accept queue on VMM exit.
static int notify_reboot(struct notifier_block *nb, unsigned long action, void *arg)
{
	struct sockaddr_vm host = {
		.svm_family = AF_VSOCK,
		.svm_cid = VMADDR_CID_HOST,
		.svm_port = 1025,
	};
	struct socket *sock;

	if (action == SYS_RESTART &&
	    !sock_create_kern(&init_net, AF_VSOCK, SOCK_STREAM, 0, &sock)) {
		kernel_connect(sock, (struct sockaddr *)&host, sizeof(host), 0);
		sock_release(sock);
	}
	return NOTIFY_DONE;
}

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
static char fork_seed[65];
module_param_string(fork_seed, fork_seed, sizeof(fork_seed), 0);

static int __init pasiv_lifecycle_init(void)
{
	int ret;

	if (strlen(fork_seed) != sizeof(fork_seed) - 1)
		return -EINVAL;
	add_vmfork_randomness(fork_seed, sizeof(fork_seed) - 1);
	memzero_explicit(fork_seed, sizeof(fork_seed));
	ret = register_reboot_notifier(&reboot_notifier);
	if (ret)
		return ret;
#ifdef CONFIG_X86
	ret = PTR_ERR_OR_ZERO(register_sys_off_handler(SYS_OFF_MODE_POWER_OFF,
			SYS_OFF_PRIO_LOW, reset_on_poweroff, NULL));
	if (ret)
		unregister_reboot_notifier(&reboot_notifier);
#endif
	return ret;
}
module_init(pasiv_lifecycle_init);
MODULE_DESCRIPTION("Pasiv guest reboot notification and poweroff fallback");
MODULE_LICENSE("GPL");
