/* SPDX-License-Identifier: BSD-3-Clause */

/*
 * PCI bus on macOS.
 *
 * Devices are listed from the I/O Registry. macOS by itself gives a process
 * no way to map a PCI device's registers or to read its configuration space:
 * a driver either reaches its device through a kernel driver of its own (as
 * mlx5 does) and is only matched and probed by address here, or the device
 * is held by the PCIPass driver extension, which hands it to one process
 * much as VFIO does on Linux. For such a device the registers are mapped
 * into this process, the configuration space is read and written through
 * the extension, and the extension maps the memory of this process for the
 * device and says at which addresses the device finds it. macOS chooses
 * those addresses, so with such a device I/O addresses are not virtual
 * addresses ("PA" mode) and every memory segment is mapped when it appears.
 *
 * The device's interrupt is a message interrupt taken by the extension, which
 * tells this process each time: a byte is then written to a pipe whose other
 * end is the device's interrupt handle.
 *
 * When a device is unplugged its primary process is told, as on other
 * systems, by a device event (RTE_DEV_EVENT_REMOVE). The registers are gone
 * then: the application must stop using the port and not wait for it.
 *
 * The same is said when the system goes to sleep, before the device loses
 * its power: reading a register of a device without power stops the whole
 * system. From then on, as after an unplug, memory that reads as all ones is
 * where the registers were, in this process, so that a thread still polling
 * the port comes to no harm. The extension for its part ends the connection
 * of every process before the power goes. The device does not come back to
 * the process at wake: the application removes the port and probes it again,
 * or ends and is started again.
 *
 * A secondary process maps the registers where the primary has them (the
 * primary leaves the addresses in a memory zone) and can read the
 * configuration space. The memory, the interrupt and all that changes the
 * device stay with the primary; the extension refuses them to a secondary.
 *
 * Not there yet: more than one such device in a process.
 */

#include <errno.h>
#include <fcntl.h>
#include <unistd.h>
#include <dispatch/dispatch.h>
#include <inttypes.h>
#include <limits.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/queue.h>

#include <CoreFoundation/CoreFoundation.h>
#include <IOKit/IOKitLib.h>
#include <IOKit/IOMessage.h>
#include <IOKit/pwr_mgt/IOPMLib.h>

#include <eal_export.h>
#include <rte_errno.h>
#include <rte_log.h>
#include <rte_dev.h>
#include <rte_eal.h>
#include <rte_eal_darwin.h>
#include <rte_eal_paging.h>
#include <rte_spinlock.h>
#include <rte_memory.h>
#include <rte_memzone.h>
#include <rte_bus_pci.h>

#include "private.h"
#include "pci_registry.h"
#include "pcipass_abi.h"
#include "rte_pci_darwin.h"

#define PASS_MAX_DEVICES 8
#define PASS_MAX_MAPPINGS 2048

/* A device held by the PCIPass driver extension. */
struct pass_device {
	struct rte_pci_addr addr;
	io_service_t service; /* the extension's service on the device */
	io_connect_t conn;    /* open while the device is mapped */
	mach_vm_address_t bar_addr[PCI_MAX_RESOURCE];
	mach_vm_size_t bar_len[PCI_MAX_RESOURCE]; /* as mapped, whole pages */
	bool watched;         /* the event queue may now replace these mappings */
	bool dead;            /* unplugged or without power: its registers are plain memory */
	uint32_t bar_memory[PCI_MAX_RESOURCE];
	IONotificationPortRef intr_port;
	dispatch_queue_t intr_queue;
	int intr_fd[2];       /* read by the interrupt thread, written at each interrupt */
	io_object_t gone_notice; /* tells when the device is unplugged */
	char name[PCI_PRI_STR_SIZE];
};

static struct pass_device pass_devices[PASS_MAX_DEVICES];
static unsigned int pass_nb_devices;

/* Where the primary has the registers of its devices, for secondary processes. */
#define PASS_SHARED_ZONE "pcipass_registers"
struct pass_shared {
	struct {
		struct rte_pci_addr addr;
		bool mapped;
		uint64_t bar_addr[PCI_MAX_RESOURCE];
		uint64_t bar_len[PCI_MAX_RESOURCE];
	} device[PASS_MAX_DEVICES];
};

/* Where the next registers go: an address a secondary is likely to have free too. */
static uintptr_t pass_bar_next;

/* A run stays mapped until the last of its segments is given back. */
struct pass_mapping {
	void *addr;
	size_t len;
	size_t left; /* zero while a map or unmap is in progress */
	rte_iova_t iova;
	uint64_t slot;
	bool application;
};

static struct {
	struct pass_device *owner;
	rte_spinlock_t lock;
	struct pass_mapping map[PASS_MAX_MAPPINGS];
} pass_dma = { .lock = RTE_SPINLOCK_INITIALIZER };

static struct pass_device *
pass_find(const struct rte_pci_addr *addr)
{
	unsigned int i;

	for (i = 0; i < pass_nb_devices; i++)
		if (rte_pci_addr_cmp(&pass_devices[i].addr, addr) == 0)
			return &pass_devices[i];
	return NULL;
}

static int
pass_call(struct pass_device *pd, uint32_t selector, const uint64_t *in, uint32_t nb_in,
	uint64_t *out, uint32_t nb_out)
{
	uint32_t count = nb_out;
	kern_return_t kr = IOConnectCallScalarMethod(pd->conn, selector, in, nb_in, out, &count);

	return kr == KERN_SUCCESS && count == nb_out ? 0 : -EIO;
}

static int
pass_map_range(struct pass_device *pd, void *addr, size_t len, rte_iova_t *iova,
		bool application)
{
	struct pcipass_seg segs[PCIPASS_MAX_SEGS];
	struct pass_mapping *map = NULL;
	uintptr_t a = (uintptr_t)addr;
	size_t segs_len = sizeof(segs);
	uint64_t out[2];
	uint32_t nb_out = 2;
	unsigned int i;
	kern_return_t kr;

	/* Reserve the range before dropping the lock to call the extension. */
	rte_spinlock_lock(&pass_dma.lock);
	for (i = 0; i < PASS_MAX_MAPPINGS; i++) {
		struct pass_mapping *m = &pass_dma.map[i];
		uintptr_t start = (uintptr_t)m->addr;

		if (m->addr == NULL) {
			if (map == NULL)
				map = m;
		} else if ((application || m->application) &&
				a < start + m->len && start < a + len) {
			rte_spinlock_unlock(&pass_dma.lock);
			return -EINVAL;
		}
	}
	if (map != NULL)
		*map = (struct pass_mapping){ .addr = addr, .len = len,
			.application = application };
	rte_spinlock_unlock(&pass_dma.lock);
	if (map == NULL)
		return -ENOMEM;

	/* Memory of over 4096 bytes reaches the extension as the memory itself. */
	kr = IOConnectCallMethod(pd->conn, PCIPASS_DMA_MAP_CALLER, NULL, 0, addr, len,
		out, &nb_out, segs, &segs_len);
	if (kr != KERN_SUCCESS) {
		PCI_LOG(ERR, "Cannot map %zu bytes at %p for the device: 0x%x "
			"(a device reaches about 2 GiB)", len, addr, kr);
		goto fail;
	}
	if (out[1] != 1 || segs[0].length < len) {
		PCI_LOG(ERR, "%zu bytes at %p are in %" PRIu64 " pieces for the device",
			len, addr, out[1]);
		pass_call(pd, PCIPASS_DMA_FREE, out, 1, NULL, 0);
		goto fail;
	}
	rte_spinlock_lock(&pass_dma.lock);
	map->left = len;
	map->iova = segs[0].address;
	map->slot = out[0];
	rte_spinlock_unlock(&pass_dma.lock);
	*iova = segs[0].address;
	return 0;
fail:
	rte_spinlock_lock(&pass_dma.lock);
	map->addr = NULL;
	rte_spinlock_unlock(&pass_dma.lock);
	return -ENOMEM;
}

static int
pass_dma_map(void *addr, size_t len, rte_iova_t *iova, void *arg)
{
	return pass_map_range(arg, addr, len, iova, false);
}

static void
pass_dma_unmap(void *addr, size_t len, void *arg)
{
	struct pass_device *pd = arg;
	rte_iova_t iova = rte_mem_virt2iova(addr);
	uint64_t slot = UINT64_MAX;
	unsigned int i;

	rte_spinlock_lock(&pass_dma.lock);
	for (i = 0; i < PASS_MAX_MAPPINGS; i++) {
		struct pass_mapping *map = &pass_dma.map[i];
		size_t offset = RTE_PTR_DIFF(addr, map->addr);

		if (map->addr == NULL || map->application || len > map->left ||
				offset > map->len - len)
			continue;
		/*
		 * EAL can reuse a returned segment while the rest of its run
		 * is still mapped. Only the current run has this segment's
		 * IOVA. Registration rollback returns whole mappings before
		 * their IOVAs have been published.
		 */
		if (len != map->len && map->iova + offset != iova)
			continue;
		map->left -= len;
		if (map->left == 0) {
			slot = map->slot;
			map->addr = NULL;
		}
		break;
	}
	rte_spinlock_unlock(&pass_dma.lock);
	if (slot != UINT64_MAX)
		pass_call(pd, PCIPASS_DMA_FREE, &slot, 1, NULL, 0);
}

/* The mapped device behind dev, or NULL. */
static struct pass_device *
pass_mapped(const struct rte_device *device)
{
	const struct rte_pci_device *dev;
	struct pass_device *pd;

	if (device == NULL || device->bus == NULL || strcmp(rte_bus_name(device->bus), "pci") != 0)
		return NULL;
	dev = container_of(device, const struct rte_pci_device, device);
	if (dev->kdrv != RTE_PCI_KDRV_PCIPASS)
		return NULL;
	pd = pass_find(&dev->addr);
	return pd != NULL && pass_dma.owner == pd ? pd : NULL;
}

RTE_EXPORT_EXPERIMENTAL_SYMBOL(rte_pci_darwin_dma_map, 26.11)
int
rte_pci_darwin_dma_map(const struct rte_device *dev, void *addr, size_t len, rte_iova_t *iova)
{
	struct pass_device *pd = pass_mapped(dev);
	size_t page = rte_mem_page_size();
	uintptr_t a = (uintptr_t)addr;

	if (pd == NULL)
		return -ENOTSUP;
	if (addr == NULL || iova == NULL || len == 0 || (a & (page - 1)) != 0 ||
			(len & (page - 1)) != 0 || a + len < a)
		return -EINVAL;
	return pass_map_range(pd, addr, len, iova, true);
}

RTE_EXPORT_EXPERIMENTAL_SYMBOL(rte_pci_darwin_dma_unmap, 26.11)
int
rte_pci_darwin_dma_unmap(const struct rte_device *dev, void *addr, size_t len)
{
	struct pass_device *pd = pass_mapped(dev);
	unsigned int i;

	if (pd == NULL)
		return -ENOTSUP;
	if (addr == NULL || len == 0)
		return -ENOENT;
	rte_spinlock_lock(&pass_dma.lock);
	for (i = 0; i < PASS_MAX_MAPPINGS; i++) {
		struct pass_mapping *map = &pass_dma.map[i];
		int ret;

		if (!map->application || map->addr != addr || map->left != len)
			continue;
		/* Keep the range reserved until the extension confirms release. */
		map->left = 0;
		rte_spinlock_unlock(&pass_dma.lock);
		ret = pass_call(pd, PCIPASS_DMA_FREE, &map->slot, 1, NULL, 0);
		rte_spinlock_lock(&pass_dma.lock);
		if (ret == 0)
			map->addr = NULL;
		else
			map->left = len;
		rte_spinlock_unlock(&pass_dma.lock);
		return ret;
	}
	rte_spinlock_unlock(&pass_dma.lock);
	return -ENOENT;
}

/* Called on a queue of the system's each time the device has interrupted. */
static void
pass_interrupt(void *refcon, IOReturn result __rte_unused, void **args __rte_unused,
	uint32_t nb_args __rte_unused)
{
	struct pass_device *pd = refcon;

	/* A full pipe has enough in it to wake the reader. */
	if (pd->intr_fd[1] >= 0 && write(pd->intr_fd[1], "!", 1) < 0)
		return;
}

static void
pass_interrupt_close_pipe(void *arg)
{
	struct pass_device *pd = arg;

	close(pd->intr_fd[1]);
	close(pd->intr_fd[0]);
	pd->intr_fd[0] = pd->intr_fd[1] = -1;
}

static void
pass_interrupt_cleanup(struct pass_device *pd, struct rte_pci_device *dev)
{
	if (pd->intr_port == NULL)
		return;

	if (pass_call(pd, PCIPASS_INTR_DISABLE, NULL, 0, NULL, 0) < 0)
		PCI_LOG(WARNING, "%s: cannot disable PCIPass interrupts", dev->name);
	IONotificationPortDestroy(pd->intr_port);
	pd->intr_port = NULL;
	/* Finish any notification already writing to the pipe before closing it. */
	dispatch_sync_f(pd->intr_queue, pd, pass_interrupt_close_pipe);
	dispatch_release(pd->intr_queue);
	pd->intr_queue = NULL;
	rte_intr_fd_set(dev->intr_handle, -1);
	rte_intr_dev_fd_set(dev->intr_handle, -1);
	rte_intr_type_set(dev->intr_handle, RTE_INTR_HANDLE_UNKNOWN);
}

static int
pass_interrupt_setup(struct pass_device *pd, struct rte_pci_device *dev)
{
	uint64_t ref[kIOAsyncCalloutCount] = { 0 };
	uint32_t nb_out = 0;
	kern_return_t kr;

	if (pipe(pd->intr_fd) < 0)
		return -errno;
	if (fcntl(pd->intr_fd[0], F_SETFL, O_NONBLOCK) < 0 ||
			fcntl(pd->intr_fd[1], F_SETFL, O_NONBLOCK) < 0)
		goto fail;
	pd->intr_queue = dispatch_queue_create("org.dpdk.pcipass.interrupt", DISPATCH_QUEUE_SERIAL);
	if (pd->intr_queue == NULL)
		goto fail;
	pd->intr_port = IONotificationPortCreate(kIOMainPortDefault);
	if (pd->intr_port == NULL) {
		dispatch_release(pd->intr_queue);
		pd->intr_queue = NULL;
		goto fail;
	}
	IONotificationPortSetDispatchQueue(pd->intr_port, pd->intr_queue);
	ref[kIOAsyncCalloutFuncIndex] = (uint64_t)(uintptr_t)pass_interrupt;
	ref[kIOAsyncCalloutRefconIndex] = (uint64_t)(uintptr_t)pd;
	kr = IOConnectCallAsyncScalarMethod(pd->conn, PCIPASS_INTR_ENABLE,
		IONotificationPortGetMachPort(pd->intr_port), ref, kIOAsyncCalloutCount,
		NULL, 0, NULL, &nb_out);
	if (kr != KERN_SUCCESS) {
		PCI_LOG(WARNING, "%s: no interrupts from the PCIPass extension: 0x%x", dev->name, kr);
		pass_interrupt_cleanup(pd, dev);
		return -EIO;
	}
	if (rte_intr_fd_set(dev->intr_handle, pd->intr_fd[0]) < 0 ||
			rte_intr_dev_fd_set(dev->intr_handle, pd->intr_fd[1]) < 0 ||
			rte_intr_type_set(dev->intr_handle, RTE_INTR_HANDLE_UIO) < 0) {
		pass_interrupt_cleanup(pd, dev);
		return -EINVAL;
	}
	return 0;
fail:
	pass_interrupt_close_pipe(pd);
	return -EIO;
}

/*
 * Where registers are or were mapped. A fault there is a device that went
 * away under a thread using it, not an error of the program's.
 */
#define PASS_MAX_RANGES (PASS_MAX_DEVICES * PCI_MAX_RESOURCE)
static struct {
	uintptr_t addr;
	size_t len;
} pass_range[PASS_MAX_RANGES];
static struct sigaction pass_old_action[2];
static const int pass_fault_signal[2] = { SIGBUS, SIGSEGV };

/* Memory in place of registers, reading as a device that is not there. */
static int
pass_range_fill(uintptr_t addr, size_t len)
{
	void *at = mmap((void *)addr, len, PROT_READ | PROT_WRITE,
		MAP_FIXED | MAP_ANON | MAP_PRIVATE, -1, 0);

	if (at == MAP_FAILED)
		return -1;
	memset(at, 0xff, len);
	return 0;
}

static void
pass_range_add(uintptr_t addr, size_t len)
{
	int i;

	for (i = 0; i < PASS_MAX_RANGES; i++)
		if (pass_range[i].len == 0) {
			pass_range[i].addr = addr;
			pass_range[i].len = len;
			return;
		}
}

static void
pass_range_del(uintptr_t addr)
{
	int i;

	for (i = 0; i < PASS_MAX_RANGES; i++)
		if (pass_range[i].addr == addr)
			pass_range[i].len = 0;
}

/* Only system calls and memory of this file: this runs in a signal handler. */
static void
pass_fault(int sig, siginfo_t *info, void *context)
{
	uintptr_t addr = (uintptr_t)info->si_addr;
	const struct sigaction *old = &pass_old_action[sig == SIGSEGV];
	int i;

	for (i = 0; i < PASS_MAX_RANGES; i++)
		if (pass_range[i].len != 0 && addr >= pass_range[i].addr &&
				addr - pass_range[i].addr < pass_range[i].len) {
			if (pass_range_fill(pass_range[i].addr, pass_range[i].len) == 0)
				return; /* the access is made again */
			break;
		}
	/* Not ours: as if this handler was not there. */
	if ((old->sa_flags & SA_SIGINFO) != 0 && old->sa_sigaction != NULL) {
		old->sa_sigaction(sig, info, context);
		return;
	}
	if (old->sa_handler != SIG_DFL && old->sa_handler != SIG_IGN) {
		old->sa_handler(sig);
		return;
	}
	signal(sig, SIG_DFL);
}

static void
pass_fault_watch(void)
{
	static bool watching;
	struct sigaction action;
	int i;

	if (watching)
		return;
	watching = true;
	memset(&action, 0, sizeof(action));
	action.sa_sigaction = pass_fault;
	action.sa_flags = SA_SIGINFO;
	sigemptyset(&action.sa_mask);
	for (i = 0; i < 2; i++)
		if (sigaction(pass_fault_signal[i], &action, &pass_old_action[i]) < 0)
			PCI_LOG(WARNING, "no fault handler: a thread using a device that "
				"goes away ends the process");
}

/*
 * Sleep can arrive on the event queue while a secondary process is mapping
 * or closing a device. Publish only complete mappings. Withdrawing one
 * waits for any replacement of its registers, never for an application
 * callback (which may itself unmap the device).
 */
static pthread_mutex_t pass_watch_lock = PTHREAD_MUTEX_INITIALIZER;
static uint64_t pass_sleep_generation;
static bool pass_sleeping;

static void
pass_dead(struct pass_device *pd, const char *reason)
{
	char name[PCI_PRI_STR_SIZE];
	int errors[PCI_MAX_RESOURCE] = { 0 };
	int bar;

	pthread_mutex_lock(&pass_watch_lock);
	if (!pd->watched) {
		pthread_mutex_unlock(&pass_watch_lock);
		return;
	}
	pd->watched = false;
	pd->dead = true;
	strlcpy(name, pd->name, sizeof(name));
	/* Replace each range in one step: threads may be reading it right now. */
	for (bar = 0; bar < PCI_MAX_RESOURCE; bar++)
		if (pd->bar_addr[bar] != 0 && pd->bar_len[bar] != 0 &&
				pass_range_fill(pd->bar_addr[bar], pd->bar_len[bar]) < 0)
			errors[bar] = errno;
	pthread_mutex_unlock(&pass_watch_lock);

	for (bar = 0; bar < PCI_MAX_RESOURCE; bar++)
		if (errors[bar] != 0)
			PCI_LOG(ERR, "%s: cannot replace the registers of BAR%d: %s",
				name, bar, strerror(errors[bar]));
	PCI_LOG(NOTICE, "%s: %s", name, reason);
	rte_dev_event_callback_process(name, RTE_DEV_EVENT_REMOVE);
}

/*
 * Sleep and unplug are told on one serial queue: a device is declared lost
 * once, and the two notices never raise its removal at the same time.
 */
static dispatch_queue_t
pass_event_queue(void)
{
	static dispatch_queue_t queue;

	/* Devices are mapped from one thread. */
	if (queue == NULL)
		queue = dispatch_queue_create("org.dpdk.pcipass.event", DISPATCH_QUEUE_SERIAL);
	return queue;
}

/* Called on the event queue when something happens to the extension's service. */
static void
pass_gone(void *refcon, io_service_t service __rte_unused, uint32_t type,
	void *argument __rte_unused)
{
	if (type == kIOMessageServiceIsTerminated)
		pass_dead(refcon, "unplugged");
}

static io_connect_t pass_power_root;

/* The system is about to sleep, and waits for the answer given here. */
static void
pass_power(void *refcon __rte_unused, io_service_t service __rte_unused, uint32_t type,
	void *argument)
{
	unsigned int i;

	if (type == kIOMessageSystemWillSleep || type == kIOMessageSystemHasPoweredOn) {
		pthread_mutex_lock(&pass_watch_lock);
		pass_sleeping = type == kIOMessageSystemWillSleep;
		if (pass_sleeping)
			pass_sleep_generation++;
		pthread_mutex_unlock(&pass_watch_lock);
	}
	/* A scan may be adding devices. Only the watched flag is shared. */
	if (type == kIOMessageSystemWillSleep)
		for (i = 0; i < PASS_MAX_DEVICES; i++)
			pass_dead(&pass_devices[i], "the system sleeps, the device is lost");
	if (type == kIOMessageSystemWillSleep || type == kIOMessageCanSystemSleep)
		IOAllowPowerChange(pass_power_root, (long)argument);
}

static void
pass_power_watch(void)
{
	static IONotificationPortRef port;
	static io_object_t notifier;

	if (port != NULL)
		return;
	pass_power_root = IORegisterForSystemPower(NULL, &port, pass_power, &notifier);
	if (pass_power_root == IO_OBJECT_NULL) {
		PCI_LOG(WARNING, "system sleep will not be told: stop before the system sleeps");
		return;
	}
	IONotificationPortSetDispatchQueue(port, pass_event_queue());
}

static void
pass_gone_watch(struct pass_device *pd)
{
	static IONotificationPortRef port;

	if (port == NULL) {
		port = IONotificationPortCreate(kIOMainPortDefault);
		if (port == NULL)
			return;
		IONotificationPortSetDispatchQueue(port, pass_event_queue());
	}
	if (IOServiceAddInterestNotification(port, pd->service, kIOGeneralInterest, pass_gone,
			pd, &pd->gone_notice) != KERN_SUCCESS)
		PCI_LOG(WARNING, "%s: an unplug will not be told", pd->name);
}

static struct pass_shared *
pass_shared_get(void)
{
	const struct rte_memzone *mz = rte_memzone_lookup(PASS_SHARED_ZONE);

	if (mz == NULL && rte_eal_process_type() == RTE_PROC_PRIMARY) {
		mz = rte_memzone_reserve(PASS_SHARED_ZONE, sizeof(struct pass_shared),
			SOCKET_ID_ANY, 0);
		if (mz != NULL)
			memset(mz->addr, 0, sizeof(struct pass_shared));
	}
	return mz != NULL ? mz->addr : NULL;
}

/* Tell secondary processes where the registers are, or that they are gone. */
static void
pass_shared_set(const struct pass_device *pd, const struct rte_pci_device *dev, bool mapped)
{
	struct pass_shared *sh = pass_shared_get();
	int bar, i, at = -1;

	if (sh == NULL) {
		if (mapped)
			PCI_LOG(WARNING, "%s: no memory zone for its registers: "
				"secondary processes cannot use it", dev->name);
		return;
	}
	for (i = 0; i < PASS_MAX_DEVICES; i++) {
		if (rte_pci_addr_cmp(&sh->device[i].addr, &pd->addr) == 0 &&
				sh->device[i].mapped) {
			at = i;
			break;
		}
		if (at < 0 && !sh->device[i].mapped)
			at = i;
	}
	if (at < 0)
		return;
	sh->device[at].addr = pd->addr;
	for (bar = 0; bar < PCI_MAX_RESOURCE; bar++) {
		sh->device[at].bar_addr[bar] = mapped ? pd->bar_addr[bar] : 0;
		sh->device[at].bar_len[bar] = mapped ? dev->mem_resource[bar].len : 0;
	}
	sh->device[at].mapped = mapped;
}

static void
pass_close(struct pass_device *pd, struct rte_pci_device *dev)
{
	int bar;

	pthread_mutex_lock(&pass_watch_lock);
	pd->watched = false;
	pthread_mutex_unlock(&pass_watch_lock);

	pass_interrupt_cleanup(pd, dev);

	if (rte_eal_process_type() == RTE_PROC_PRIMARY)
		pass_shared_set(pd, dev, false);
	for (bar = 0; bar < PCI_MAX_RESOURCE; bar++) {
		/* What stands in for the registers of a dead device stays to the end. */
		if (pd->bar_addr[bar] != 0 && !pd->dead) {
			pass_range_del(pd->bar_addr[bar]);
			IOConnectUnmapMemory64(pd->conn, PCIPASS_MEM_BAR(pd->bar_memory[bar]),
				mach_task_self(), pd->bar_addr[bar]);
		}
		if (!pd->dead) {
			pd->bar_addr[bar] = 0;
			pd->bar_len[bar] = 0;
		}
		dev->mem_resource[bar].addr = NULL;
		dev->mem_resource[bar].len = 0;
	}
	IOServiceClose(pd->conn);
	pd->conn = IO_OBJECT_NULL;
	/* Closing takes away what the system had mapped at those addresses. */
	for (bar = 0; pd->dead && bar < PCI_MAX_RESOURCE; bar++)
		if (pd->bar_addr[bar] != 0)
			pass_range_fill(pd->bar_addr[bar], pd->bar_len[bar]);
}

static int
pass_max_end_va(const struct rte_memseg_list *msl, void *arg)
{
	uintptr_t *max = arg, end = (uintptr_t)msl->base_va + msl->len;

	if (end > *max)
		*max = end;
	return 0;
}

/*
 * Map the registers behind one BAR. Wherever macOS likes can be in use in
 * another process, so the first try is past the end of the EAL's memory,
 * which every process of the application has at the same addresses.
 */
static kern_return_t
pass_bar_map(struct pass_device *pd, int bar, mach_vm_size_t *size)
{
	size_t page = rte_mem_page_size();
	kern_return_t kr;

	if (pass_bar_next == 0) {
		rte_memseg_list_walk(pass_max_end_va, &pass_bar_next);
		pass_bar_next = RTE_ALIGN_CEIL(pass_bar_next, page);
	}
	if (pass_bar_next != 0) {
		pd->bar_addr[bar] = pass_bar_next;
		kr = IOConnectMapMemory64(pd->conn, PCIPASS_MEM_BAR(pd->bar_memory[bar]),
			mach_task_self(), &pd->bar_addr[bar], size, 0);
		if (kr == KERN_SUCCESS) {
			pass_bar_next = RTE_ALIGN_CEIL(pass_bar_next + *size, page);
			return kr;
		}
	}
	pd->bar_addr[bar] = 0;
	return IOConnectMapMemory64(pd->conn, PCIPASS_MEM_BAR(pd->bar_memory[bar]),
		mach_task_self(), &pd->bar_addr[bar], size, kIOMapAnywhere);
}

/* The mapping can include page padding beyond the end of the BAR. */
static int
pass_bar_set(const struct pass_device *pd, struct rte_pci_device *dev, int bar,
		uint64_t mapped, uint64_t length)
{
	if (pd->bar_addr[bar] == 0 || mapped < length) {
		PCI_LOG(ERR, "%s: incomplete BAR%d mapping", dev->name, bar);
		return -EIO;
	}
	dev->mem_resource[bar].addr = (void *)(uintptr_t)pd->bar_addr[bar];
	dev->mem_resource[bar].len = length;
	dev->mem_resource[bar].phys_addr = 0;
	return 0;
}

/* A secondary process: the registers, at the addresses the primary has them. */
static int
pass_map_secondary(struct pass_device *pd, struct rte_pci_device *dev)
{
	const struct rte_memzone *mz = rte_memzone_lookup(PASS_SHARED_ZONE);
	const struct pass_shared *sh = mz != NULL ? mz->addr : NULL;
	uint64_t in[1], out[3], generation;
	kern_return_t kr;
	int bar, i, ret = -EIO;

	for (i = 0; sh != NULL && i < PASS_MAX_DEVICES; i++)
		if (sh->device[i].mapped &&
				rte_pci_addr_cmp(&sh->device[i].addr, &pd->addr) == 0)
			break;
	if (sh == NULL || i == PASS_MAX_DEVICES) {
		PCI_LOG(ERR, "%s: the primary process does not have the device", dev->name);
		return -ENODEV;
	}
	pass_power_watch();
	pthread_mutex_lock(&pass_watch_lock);
	if (pass_sleeping) {
		pthread_mutex_unlock(&pass_watch_lock);
		return -ENODEV;
	}
	generation = pass_sleep_generation;
	pthread_mutex_unlock(&pass_watch_lock);

	kr = IOServiceOpen(pd->service, mach_task_self(), PCIPASS_OPEN_SECONDARY, &pd->conn);
	if (kr != KERN_SUCCESS) {
		PCI_LOG(ERR, "%s: cannot open the PCIPass extension as a secondary process: 0x%x "
			"(an extension before 0.7 has no such thing)", dev->name, kr);
		pd->conn = IO_OBJECT_NULL;
		return -EIO;
	}
	if (pass_call(pd, PCIPASS_INFO, NULL, 0, out, 3) < 0 || out[2] != PCIPASS_ABI_VERSION) {
		PCI_LOG(ERR, "%s: the PCIPass extension speaks another version", dev->name);
		ret = -EPROTO;
		goto fail;
	}
	for (bar = 0; bar < PCI_MAX_RESOURCE; bar++) {
		mach_vm_size_t size = 0;

		if (sh->device[i].bar_addr[bar] == 0)
			continue;
		in[0] = bar;
		if (pass_call(pd, PCIPASS_BAR_INFO, in, 1, out, 3) < 0 || out[1] == 0 ||
				out[1] != sh->device[i].bar_len[bar])
			goto fail;
		pd->bar_memory[bar] = (uint32_t)out[0];
		pd->bar_addr[bar] = sh->device[i].bar_addr[bar];
		kr = IOConnectMapMemory64(pd->conn, PCIPASS_MEM_BAR(out[0]), mach_task_self(),
			&pd->bar_addr[bar], &size, 0);
		if (kr != KERN_SUCCESS || pd->bar_addr[bar] != sh->device[i].bar_addr[bar]) {
			PCI_LOG(ERR, "%s: cannot map BAR%d at 0x%" PRIx64 " as the primary "
				"process has it: 0x%x", dev->name, bar,
				sh->device[i].bar_addr[bar], kr);
			if (kr != KERN_SUCCESS)
				pd->bar_addr[bar] = 0;
			goto fail;
		}
		pd->bar_len[bar] = size;
		pass_range_add(pd->bar_addr[bar], size);
		if (pass_bar_set(pd, dev, bar, size, out[1]) < 0)
			goto fail;
	}
	strlcpy(pd->name, dev->name, sizeof(pd->name));
	/* A sleep, even one followed by a wake, invalidates the connection. */
	pthread_mutex_lock(&pass_watch_lock);
	if (generation != pass_sleep_generation) {
		pthread_mutex_unlock(&pass_watch_lock);
		ret = -ENODEV;
		goto fail;
	}
	pd->watched = true;
	pthread_mutex_unlock(&pass_watch_lock);
	return 0;
fail:
	pass_close(pd, dev);
	return ret;
}

RTE_EXPORT_SYMBOL(rte_pci_map_device)
int
rte_pci_map_device(struct rte_pci_device *dev)
{
	struct pass_device *pd = pass_find(&dev->addr);
	uint64_t in[1], out[3], generation;
	kern_return_t kr;
	int bar, ret;

	/* Not a device this process can have: for another driver, or for macOS. */
	if (pd == NULL)
		return 1;
	if (pd->conn != IO_OBJECT_NULL)
		return -EBUSY;
	if (pd->dead) {
		/* Probed again after a sleep or a replug: new registers, at new addresses. */
		pd->dead = false;
		memset(pd->bar_addr, 0, sizeof(pd->bar_addr));
		memset(pd->bar_len, 0, sizeof(pd->bar_len));
	}
	pass_fault_watch();
	if (rte_eal_process_type() != RTE_PROC_PRIMARY)
		return pass_map_secondary(pd, dev);
	if (pass_dma.owner != NULL) {
		PCI_LOG(ERR, "%s: only one device of the PCIPass extension in a process for now",
			dev->name);
		return -ENOTSUP;
	}
	/* As for a secondary process: a sleep during the mapping must not go unseen. */
	pass_power_watch();
	pthread_mutex_lock(&pass_watch_lock);
	if (pass_sleeping) {
		pthread_mutex_unlock(&pass_watch_lock);
		PCI_LOG(ERR, "%s: the system is going to sleep", dev->name);
		return -ENODEV;
	}
	generation = pass_sleep_generation;
	pthread_mutex_unlock(&pass_watch_lock);
	/* The extension takes a moment to clean up after the process that had the device. */
	for (bar = 0; bar < 50; bar++) {
		kr = IOServiceOpen(pd->service, mach_task_self(), 0, &pd->conn);
		if (kr == KERN_SUCCESS)
			break;
		usleep(100 * 1000);
	}
	if (kr != KERN_SUCCESS) {
		PCI_LOG(ERR, "%s: cannot open the PCIPass extension: 0x%x "
			"(does another process have the device?)", dev->name, kr);
		pd->conn = IO_OBJECT_NULL;
		return -EIO;
	}
	if (pass_call(pd, PCIPASS_INFO, NULL, 0, out, 3) < 0 || out[2] != PCIPASS_ABI_VERSION) {
		PCI_LOG(ERR, "%s: the PCIPass extension speaks another version", dev->name);
		ret = -EPROTO;
		goto fail;
	}
	for (bar = 0; bar < PCI_MAX_RESOURCE; bar++) {
		mach_vm_size_t size = 0;

		in[0] = bar;
		if (pass_call(pd, PCIPASS_BAR_INFO, in, 1, out, 3) < 0 || out[1] == 0)
			continue;
		pd->bar_memory[bar] = (uint32_t)out[0];
		kr = pass_bar_map(pd, bar, &size);
		if (kr != KERN_SUCCESS) {
			PCI_LOG(ERR, "%s: cannot map BAR%d: 0x%x", dev->name, bar, kr);
			pd->bar_addr[bar] = 0;
			ret = -EIO;
			goto fail;
		}
		pd->bar_len[bar] = size;
		pass_range_add(pd->bar_addr[bar], size);
		ret = pass_bar_set(pd, dev, bar, size, out[1]);
		if (ret < 0)
			goto fail;
		PCI_LOG(DEBUG, "%s: BAR%d at %p, 0x%" PRIx64 " bytes", dev->name, bar,
			dev->mem_resource[bar].addr, dev->mem_resource[bar].len);
	}
	/*
	 * The registers are all mapped: from here a sleep replaces them. Before
	 * the memory is mapped for the device, which stays for the process's life.
	 */
	strlcpy(pd->name, dev->name, sizeof(pd->name));
	pthread_mutex_lock(&pass_watch_lock);
	if (generation != pass_sleep_generation) {
		pthread_mutex_unlock(&pass_watch_lock);
		PCI_LOG(ERR, "%s: the system slept while the device was being mapped", dev->name);
		ret = -ENODEV;
		goto fail;
	}
	pd->watched = true;
	pthread_mutex_unlock(&pass_watch_lock);
	/* A driver can do without: it then has to look at the link itself. */
	pass_interrupt_setup(pd, dev);
	ret = rte_eal_darwin_dma_register(pass_dma_map, pass_dma_unmap, pd);
	if (ret < 0) {
		PCI_LOG(ERR, "%s: cannot map memory for the device", dev->name);
		goto fail;
	}
	pass_dma.owner = pd;
	pass_shared_set(pd, dev, true);
	pass_gone_watch(pd);
	return 0;
fail:
	pass_close(pd, dev);
	return ret;
}

RTE_EXPORT_SYMBOL(rte_pci_unmap_device)
void
rte_pci_unmap_device(struct rte_pci_device *dev)
{
	struct pass_device *pd = pass_find(&dev->addr);

	/*
	 * The memory stays mapped for the device until the process ends: its
	 * addresses are in use all over, and the extension lets go of everything
	 * when the connection closes with the process.
	 */
	if (pd == NULL || pd->conn == IO_OBJECT_NULL)
		return;
	if (pass_dma.owner == pd)
		pass_interrupt_cleanup(pd, dev);
	else
		pass_close(pd, dev);
}

/* Check the entire request before the first transfer. Byte counts return as int. */
static bool
pass_range_valid(off_t offset, size_t len, uint64_t size)
{
	return offset >= 0 && (uint64_t)offset <= size && len <= size - (uint64_t)offset &&
		len <= INT_MAX;
}

/* Configuration space, in the widest steps the offset and length allow. */
static int
pass_config(const struct rte_pci_device *dev, uint8_t *buf, size_t len, off_t offset, bool write)
{
	struct pass_device *pd;
	size_t done = 0;

	if (dev == NULL || (buf == NULL && len != 0) ||
			!pass_range_valid(offset, len, RTE_PCI_CFG_SPACE_EXP_SIZE)) {
		rte_errno = EINVAL;
		return -1;
	}
	pd = pass_find(&dev->addr);
	if (pd == NULL || pd->conn == IO_OBJECT_NULL) {
		rte_errno = ENOTSUP;
		return -1;
	}
	while (done < len) {
		uint64_t at = (uint64_t)offset + done, in[3], out[1] = { 0 };
		size_t left = len - done, width = 1;

		if ((at & 3) == 0 && left >= 4)
			width = 4;
		else if ((at & 1) == 0 && left >= 2)
			width = 2;
		in[0] = at;
		in[1] = width;
		if (write) {
			in[2] = 0;
			memcpy(&in[2], buf + done, width);
			if (pass_call(pd, PCIPASS_CFG_WRITE, in, 3, NULL, 0) < 0)
				break;
		} else {
			if (pass_call(pd, PCIPASS_CFG_READ, in, 2, out, 1) < 0)
				break;
			memcpy(buf + done, &out[0], width);
		}
		done += width;
	}
	if (done < len) {
		rte_errno = EIO;
		return -1;
	}
	return (int)len;
}

RTE_EXPORT_SYMBOL(rte_pci_read_config)
int
rte_pci_read_config(const struct rte_pci_device *dev, void *buf, size_t len, off_t offset)
{
	return pass_config(dev, buf, len, offset, false);
}

RTE_EXPORT_SYMBOL(rte_pci_write_config)
int
rte_pci_write_config(const struct rte_pci_device *dev, const void *buf, size_t len, off_t offset)
{
	return pass_config(dev, (uint8_t *)(uintptr_t)buf, len, offset, true);
}

static bool
pass_mmio_valid(const struct rte_pci_device *dev, int bar, const void *buf,
		size_t len, off_t offset)
{
	if (dev == NULL || bar < 0 || bar >= PCI_MAX_RESOURCE || (buf == NULL && len != 0) ||
			dev->mem_resource[bar].addr == NULL ||
			!pass_range_valid(offset, len, dev->mem_resource[bar].len)) {
		rte_errno = EINVAL;
		return false;
	}
	return true;
}

RTE_EXPORT_EXPERIMENTAL_SYMBOL(rte_pci_mmio_read, 23.07)
int
rte_pci_mmio_read(const struct rte_pci_device *dev, int bar,
		      void *buf, size_t len, off_t offset)
{
	if (!pass_mmio_valid(dev, bar, buf, len, offset))
		return -1;
	if (len != 0)
		memcpy(buf, (uint8_t *)dev->mem_resource[bar].addr + offset, len);
	return (int)len;
}

RTE_EXPORT_EXPERIMENTAL_SYMBOL(rte_pci_mmio_write, 23.07)
int
rte_pci_mmio_write(const struct rte_pci_device *dev, int bar,
		       const void *buf, size_t len, off_t offset)
{
	if (!pass_mmio_valid(dev, bar, buf, len, offset))
		return -1;
	if (len != 0)
		memcpy((uint8_t *)dev->mem_resource[bar].addr + offset, buf, len);
	return (int)len;
}

int
pci_device_dma_map(struct rte_device *dev, void *addr, uint64_t iova, size_t len)
{
	return pci_dma_map(dev, addr, iova, len);
}

int
pci_device_dma_unmap(struct rte_device *dev, void *addr, uint64_t iova, size_t len)
{
	return pci_dma_unmap(dev, addr, iova, len);
}

enum rte_iova_mode
pci_device_iova_mode(const struct rte_pci_driver *pdrv __rte_unused,
		const struct rte_pci_device *pdev)
{
	/* macOS names the addresses at which such a device finds memory. */
	if (pdev->kdrv == RTE_PCI_KDRV_PCIPASS)
		return RTE_IOVA_PA;
	return RTE_IOVA_DC;
}

bool
pci_device_iommu_support_va(const struct rte_pci_device *dev __rte_unused)
{
	return true;
}

RTE_EXPORT_SYMBOL(rte_pci_ioport_map)
int
rte_pci_ioport_map(struct rte_pci_device *dev __rte_unused,
	int bar __rte_unused, struct rte_pci_ioport *p __rte_unused)
{
	return -ENOTSUP;
}

RTE_EXPORT_SYMBOL(rte_pci_ioport_read)
void
rte_pci_ioport_read(struct rte_pci_ioport *p __rte_unused,
	void *data __rte_unused, size_t len __rte_unused,
	off_t offset __rte_unused)
{
}

RTE_EXPORT_SYMBOL(rte_pci_ioport_write)
void
rte_pci_ioport_write(struct rte_pci_ioport *p __rte_unused,
		const void *data __rte_unused, size_t len __rte_unused,
		off_t offset __rte_unused)
{
}

RTE_EXPORT_SYMBOL(rte_pci_ioport_unmap)
int
rte_pci_ioport_unmap(struct rte_pci_ioport *p __rte_unused)
{
	return -ENOTSUP;
}

int
pci_uio_remap_resource(struct rte_pci_device *dev __rte_unused)
{
	return -1;
}

/* A registry number property: little-endian bytes, up to four of them. */
static bool
registry_number(io_registry_entry_t entry, CFStringRef key, uint32_t *out)
{
	CFTypeRef value = IORegistryEntryCreateCFProperty(entry, key, kCFAllocatorDefault, 0);
	bool found = false;

	*out = 0;
	if (value == NULL)
		return false;
	if (CFGetTypeID(value) == CFDataGetTypeID()) {
		CFIndex len = CFDataGetLength(value);
		const uint8_t *bytes = CFDataGetBytePtr(value);
		CFIndex i;

		for (i = 0; i < len && i < 4; i++)
			*out |= (uint32_t)bytes[i] << (8 * i);
		found = len > 0;
	} else if (CFGetTypeID(value) == CFNumberGetTypeID()) {
		found = CFNumberGetValue(value, kCFNumberSInt32Type, out);
	}
	CFRelease(value);
	return found;
}

/* The PCIPass extension's service on a device, if it holds the device. */
static io_service_t
registry_pass_service(io_registry_entry_t entry)
{
	io_iterator_t children = IO_OBJECT_NULL;
	io_service_t child, found = IO_OBJECT_NULL;

	if (IORegistryEntryGetChildIterator(entry, kIOServicePlane, &children) != KERN_SUCCESS)
		return IO_OBJECT_NULL;
	while ((child = IOIteratorNext(children)) != IO_OBJECT_NULL) {
		io_name_t name;

		if (found == IO_OBJECT_NULL &&
				IORegistryEntryGetName(child, name) == KERN_SUCCESS &&
				strcmp(name, PCIPASS_SERVICE) == 0)
			found = child;
		else
			IOObjectRelease(child);
	}
	IOObjectRelease(children);
	return found;
}

static int
pci_scan_one(io_registry_entry_t entry)
{
	io_service_t pass;
	struct rte_pci_device_internal *pdev;
	struct rte_pci_device *dev, *dev2 = NULL;
	struct rte_pci_addr addr;
	char name[PCI_PRI_STR_SIZE];
	uint32_t vendor, device, subvendor = 0, subdevice = 0, class_code = 0;
	int ret;

	if (!registry_address(entry, &addr) ||
			!registry_number(entry, CFSTR("vendor-id"), &vendor) ||
			!registry_number(entry, CFSTR("device-id"), &device))
		return 0;
	registry_number(entry, CFSTR("subsystem-vendor-id"), &subvendor);
	registry_number(entry, CFSTR("subsystem-id"), &subdevice);
	registry_number(entry, CFSTR("class-code"), &class_code);

	rte_pci_device_name(&addr, name, sizeof(name));
	if (rte_bus_device_is_ignored(&rte_pci_bus, name))
		return 0;

	pdev = calloc(1, sizeof(*pdev));
	if (pdev == NULL) {
		PCI_LOG(ERR, "Cannot allocate memory for internal pci device");
		return -1;
	}
	dev = &pdev->device;
	dev->addr = addr;
	dev->id.vendor_id = (uint16_t)vendor;
	dev->id.device_id = (uint16_t)device;
	dev->id.subsystem_vendor_id = (uint16_t)subvendor;
	dev->id.subsystem_device_id = (uint16_t)subdevice;
	dev->id.class_id = class_code & 0xffffff;
	dev->max_vfs = 0;
	dev->device.numa_node = SOCKET_ID_ANY;
	dev->kdrv = RTE_PCI_KDRV_UNKNOWN;
	pass = registry_pass_service(entry);
	if (pass != IO_OBJECT_NULL) {
		struct pass_device *pd = pass_find(&addr);

		if (pd == NULL && pass_nb_devices < PASS_MAX_DEVICES) {
			/* Static, zero-initialized slots are assigned only once. */
			pd = &pass_devices[pass_nb_devices++];
			pd->addr = addr;
		}
		if (pd != NULL && pd->conn == IO_OBJECT_NULL) {
			if (pd->service != IO_OBJECT_NULL)
				IOObjectRelease(pd->service);
			pd->service = pass;
			dev->kdrv = RTE_PCI_KDRV_PCIPASS;
			/* Where the memory it can reach is, if not everywhere. */
			dev->device.numa_node = rte_eal_darwin_dma_socket();
		} else {
			if (pd != NULL)
				dev->kdrv = RTE_PCI_KDRV_PCIPASS;
			IOObjectRelease(pass);
		}
	}
	pci_common_set(dev);
	PCI_LOG(DEBUG, "Found %s: %04x:%04x class %06x", name, dev->id.vendor_id,
		dev->id.device_id, dev->id.class_id);

	/* add in list, sorted by address */
	RTE_BUS_FOREACH_DEV(dev2, &rte_pci_bus) {
		ret = rte_pci_addr_cmp(&dev->addr, &dev2->addr);
		if (ret > 0)
			continue;
		if (ret < 0) {
			rte_bus_insert_device(&rte_pci_bus, &dev2->device, &dev->device);
		} else { /* already registered */
			dev2->kdrv = dev->kdrv;
			dev2->max_vfs = dev->max_vfs;
			pci_common_set(dev2);
			pci_free(pdev);
		}
		return 0;
	}
	rte_bus_add_device(&rte_pci_bus, &dev->device);
	return 0;
}

/*
 * Scan the content of the PCI bus, and add the devices in the devices list.
 */
int
rte_pci_scan(void)
{
	io_iterator_t iterator = IO_OBJECT_NULL;
	io_registry_entry_t entry;
	unsigned int count = 0;
	int ret = 0;

	/* for debug purposes, PCI can be disabled */
	if (!rte_eal_has_pci())
		return 0;

	if (IOServiceGetMatchingServices(kIOMainPortDefault,
			IOServiceMatching("IOPCIDevice"), &iterator) != KERN_SUCCESS) {
		PCI_LOG(ERR, "Cannot list PCI devices from the I/O Registry");
		return -1;
	}
	while ((entry = IOIteratorNext(iterator)) != IO_OBJECT_NULL) {
		if (ret == 0) {
			ret = pci_scan_one(entry);
			count++;
		}
		IOObjectRelease(entry);
	}
	IOObjectRelease(iterator);
	if (ret < 0)
		return -1;
	PCI_LOG(DEBUG, "PCI scan looked at %u devices", count);
	return 0;
}
