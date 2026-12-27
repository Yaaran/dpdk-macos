/* SPDX-License-Identifier: BSD-3-Clause */
/* Asks the PCIPass driver the questions the DPDK design depends on. */
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <signal.h>
#include <unistd.h>
#include <sys/mman.h>
#include <mach/mach.h>
#include <mach/mach_time.h>
#include <IOKit/IOKitLib.h>

#include "pcipass_abi.h"

static io_connect_t conn;

static kern_return_t
call(uint32_t sel, const uint64_t *in, uint32_t nin, uint64_t *out, uint32_t nout,
	void *sout, size_t *sout_len)
{
	uint32_t n = nout;

	return IOConnectCallMethod(conn, sel, in, nin, NULL, 0, out, &n, sout, sout_len);
}

/* gone: where the registers are, and how often reading them faulted */
static volatile uintptr_t gone_addr;
static volatile size_t gone_len;
static volatile sig_atomic_t gone_faults;

static void
gone_fault(int sig, siginfo_t *info, void *context)
{
	uintptr_t at = (uintptr_t)info->si_addr;

	(void)context;
	if (at < gone_addr || at - gone_addr >= gone_len ||
			mmap((void *)gone_addr, gone_len, PROT_READ | PROT_WRITE,
			MAP_FIXED | MAP_ANON | MAP_PRIVATE, -1, 0) == MAP_FAILED) {
		signal(sig, SIG_DFL);
		return;
	}
	memset((void *)gone_addr, 0xff, gone_len);
	gone_faults++;
}

static double
now_ns(void)
{
	static mach_timebase_info_data_t tb;

	if (tb.denom == 0)
		mach_timebase_info(&tb);
	return (double)mach_absolute_time() * tb.numer / tb.denom;
}

static void
show_segs(const char *what, kern_return_t kr, const uint64_t *out, const struct pcipass_seg *s)
{
	uint64_t i, total = 0;

	if (kr != KERN_SUCCESS) {
		printf("  %s: failed 0x%x\n", what, kr);
		return;
	}
	for (i = 0; i < out[1]; i++)
		total += s[i].length;
	printf("  %s: slot %llu, %llu segment(s), %llu bytes:", what, out[0], out[1], total);
	for (i = 0; i < out[1] && i < 4; i++)
		printf(" [0x%llx +0x%llx]", s[i].address, s[i].length);
	printf("%s\n", out[1] > 4 ? " ..." : "");
}

int
main(int argc, char **argv)
{
	uint64_t in[4], out[4];
	struct pcipass_seg segs[PCIPASS_MAX_SEGS];
	size_t len;
	kern_return_t kr;
	io_service_t svc;
	int bar, i;
	uint64_t mem0 = 0, size0 = 0;

	svc = IOServiceGetMatchingService(kIOMainPortDefault, IOServiceNameMatching(PCIPASS_SERVICE));
	if (svc == IO_OBJECT_NULL) {
		printf("no %s service: the driver holds no device\n", PCIPASS_SERVICE);
		return 1;
	}
	if (argc > 2 && strcmp(argv[2], "gone") == 0) {
		/*
		 * gone [revoke]: what a process sees at the registers once it has put
		 * memory there and closed, as it must before the system sleeps, or once
		 * the extension has ended its connection. The device keeps its power here.
		 */
		bool revoke = argc > 3 && strcmp(argv[3], "revoke") == 0;
		struct sigaction action = { .sa_sigaction = gone_fault, .sa_flags = SA_SIGINFO };
		mach_vm_address_t at = 0;
		mach_vm_size_t size = 0;
		volatile uint32_t *reg;
		double start;
		uint32_t v = 0;

		kr = IOServiceOpen(svc, mach_task_self(), PCIPASS_OPEN_OWNER, &conn);
		if (kr != KERN_SUCCESS) {
			printf("cannot open: 0x%x\n", kr);
			return 1;
		}
		in[0] = 0;
		kr = call(PCIPASS_BAR_INFO, in, 1, out, 3, NULL, NULL);
		if (kr == KERN_SUCCESS)
			kr = IOConnectMapMemory64(conn, PCIPASS_MEM_BAR(out[0]), mach_task_self(),
				&at, &size, kIOMapAnywhere);
		if (kr != KERN_SUCCESS) {
			printf("cannot map BAR0: 0x%x\n", kr);
			return 1;
		}
		reg = (volatile uint32_t *)(at + 8);
		gone_addr = at;
		gone_len = size;
		sigaction(SIGBUS, &action, NULL);
		sigaction(SIGSEGV, &action, NULL);
		printf("BAR0 at 0x%llx, 0x%llx bytes, register 8 reads 0x%08x\n", at, size, *reg);
		if (!revoke) {
			if (mmap((void *)at, size, PROT_READ | PROT_WRITE,
					MAP_FIXED | MAP_ANON | MAP_PRIVATE, -1, 0) == MAP_FAILED) {
				perror("memory over the registers");
				return 1;
			}
			memset((void *)at, 0xff, size);
			printf("memory over the registers: reads 0x%08x, %d faults\n", *reg,
				(int)gone_faults);
			IOServiceClose(conn);
			v = *reg;
			printf("after the close: reads 0x%08x, %d faults\n", v, (int)gone_faults);
			return v == 0xffffffff ? 0 : 1;
		}
		kr = call(PCIPASS_REVOKE, NULL, 0, NULL, 0, NULL, NULL);
		printf("revoke: 0x%x\n", kr);
		start = now_ns();
		while (gone_faults == 0 && now_ns() - start < 1e9) {
			v = *reg;
			usleep(1000);
		}
		/* The extension cannot unmap: this is why a process must look after itself. */
		if (gone_faults == 0)
			printf("the registers are still mapped: reads 0x%08x\n", v);
		else
			printf("unmapped after %.0f ms\n", (now_ns() - start) / 1e6);
		kr = call(PCIPASS_INFO, NULL, 0, out, 3, NULL, NULL);
		printf("a call on the ended connection: 0x%x (not 0: it has ended)\n", kr);
		IOServiceClose(conn);
		v = *reg;
		printf("after the close: reads 0x%08x, %d faults\n", v, (int)gone_faults);
		kr = IOServiceOpen(svc, mach_task_self(), PCIPASS_OPEN_OWNER, &conn);
		printf("the device can be opened again: 0x%x\n", kr);
		return kr == KERN_SUCCESS ? 0 : 1;
	}
	if (argc > 2 && strcmp(argv[2], "second") == 0) {
		/* second: what a secondary process may do, while another process has the device */
		mach_vm_address_t at = 0;
		mach_vm_size_t size = 0;

		kr = IOServiceOpen(svc, mach_task_self(), PCIPASS_OPEN_SECONDARY, &conn);
		if (kr != KERN_SUCCESS) {
			printf("cannot open as a secondary: 0x%x (0xe00002d8 = no process has the device)\n", kr);
			return 1;
		}
		kr = call(PCIPASS_INFO, NULL, 0, out, 3, NULL, NULL);
		printf("info: kr 0x%x, device %04llx:%04llx, abi %llu\n", kr,
			out[0] & 0xffff, out[0] >> 16, out[2]);
		in[0] = 0;
		kr = call(PCIPASS_BAR_INFO, in, 1, out, 3, NULL, NULL);
		printf("BAR0: kr 0x%x, memory %llu, 0x%llx bytes\n", kr, out[0], out[1]);
		kr = IOConnectMapMemory64(conn, PCIPASS_MEM_BAR(out[0]), mach_task_self(), &at, &size,
			kIOMapAnywhere);
		printf("map BAR0: kr 0x%x at 0x%llx\n", kr, (unsigned long long)at);
		if (kr == KERN_SUCCESS)
			printf("status register, mapped: 0x%08x\n", *(volatile uint32_t *)(at + 8));
		in[0] = 0; in[1] = 8;
		kr = call(PCIPASS_MMIO_READ32, in, 2, out, 1, NULL, NULL);
		printf("status register, by call: 0x%08llx (kr 0x%x)\n", out[0], kr);
		in[0] = 4; in[1] = 2;
		kr = call(PCIPASS_CFG_READ, in, 2, out, 1, NULL, NULL);
		printf("command register: 0x%04llx (kr 0x%x)\n", out[0], kr);
		/* All of these must be refused: 0xe00002e2. */
		in[0] = 4; in[1] = 2; in[2] = 0;
		printf("configuration write: kr 0x%x\n", call(PCIPASS_CFG_WRITE, in, 3, NULL, 0, NULL, NULL));
		in[0] = 65536;
		len = sizeof(segs);
		printf("memory for the device: kr 0x%x\n", call(PCIPASS_DMA_ALLOC, in, 1, out, 2, segs, &len));
		in[0] = 0;
		printf("reset: kr 0x%x\n", call(PCIPASS_RESET, in, 1, out, 1, NULL, NULL));
		printf("interrupts off: kr 0x%x\n", call(PCIPASS_INTR_DISABLE, NULL, 0, NULL, 0, NULL, NULL));
		return 0;
	}
	kr = IOServiceOpen(svc, mach_task_self(), 0, &conn);
	if (kr != KERN_SUCCESS) {
		printf("cannot open the driver: 0x%x\n", kr);
		return 1;
	}
	kr = call(PCIPASS_INFO, NULL, 0, out, 3, NULL, NULL);
	printf("info: kr 0x%x, device %04llx:%04llx at %02llx:%02llx.%llx, abi %llu\n", kr,
		out[0] & 0xffff, out[0] >> 16, out[1] >> 16, (out[1] >> 8) & 0xff, out[1] & 0xff, out[2]);

	kr = call(PCIPASS_RESET_STATUS, NULL, 0, out, 2, NULL, NULL);
	printf("resets when this process came: function 0x%llx, hot 0x%llx (kr 0x%x; 0xffffffff = not tried)\n",
		out[0], out[1], kr);
	if (argc > 2 && strncmp(argv[2], "reset", 5) == 0) {
		in[0] = strtoull(argv[2] + 5, NULL, 10);
		kr = call(PCIPASS_RESET, in, 1, out, 1, NULL, NULL);
		printf("reset type %llu: answer 0x%llx (kr 0x%x)\n", in[0], out[0], kr);
	}
	if (argc > 2 && strncmp(argv[2], "resetcheck", 10) == 0) {
		/* RAL(1), a plain read/write register that a device reset clears. */
		in[0] = 0; in[1] = 0x5408; in[2] = 0x12345678;
		call(PCIPASS_MMIO_WRITE32, in, 3, NULL, 0, NULL, NULL);
		call(PCIPASS_MMIO_READ32, in, 2, out, 1, NULL, NULL);
		printf("register before: 0x%08llx\n", out[0]);
		in[0] = strtoull(argv[2] + 10, NULL, 10);
		kr = call(PCIPASS_RESET, in, 1, out, 1, NULL, NULL);
		printf("reset type %llu: answer 0x%llx (kr 0x%x)\n", in[0], out[0], kr);
		in[0] = 0; in[1] = 0x5408;
		call(PCIPASS_MMIO_READ32, in, 2, out, 1, NULL, NULL);
		printf("register after: 0x%08llx\n", out[0]);
		return 0;
	}
	if (argc > 3 && strcmp(argv[2], "rd") == 0) {
		/* rd <offset>...: registers of BAR0, read through the extension */
		for (int n = 3; n < argc; n++) {
			in[0] = 0; in[1] = strtoull(argv[n], NULL, 0);
			kr = call(PCIPASS_MMIO_READ32, in, 2, out, 1, NULL, NULL);
			printf("0x%05llx: 0x%08llx (kr 0x%x)\n", in[1], out[0], kr);
		}
		return 0;
	}
	if (argc > 2 && strcmp(argv[2], "aerclear") == 0) {
		in[0] = 0x104; in[1] = 4; in[2] = 0xffffffff;
		kr = call(PCIPASS_CFG_WRITE, in, 3, NULL, 0, NULL, NULL);
		in[0] = 0xaa; in[1] = 2; in[2] = 0xf;
		call(PCIPASS_CFG_WRITE, in, 3, NULL, 0, NULL, NULL);
		printf("cleared the error status (kr 0x%x)\n", kr);
		return 0;
	}
	if (argc > 2 && strcmp(argv[2], "cfg") == 0) {
#define CFG(off, w) (in[0] = (off), in[1] = (w), call(PCIPASS_CFG_READ, in, 2, out, 1, NULL, NULL), (unsigned)out[0])
		unsigned cap, ext;

		printf("command 0x%04x status 0x%04x\n", CFG(4, 2), CFG(6, 2));
		for (cap = CFG(0x34, 1); cap != 0 && cap != 0xff; cap = CFG(cap + 1, 1)) {
			unsigned id = CFG(cap, 1);

			printf("cap 0x%02x at 0x%02x\n", id, cap);
			if (id == 0x10)
				printf("  pcie: devcap 0x%08x devctl 0x%04x devsta 0x%04x lnksta 0x%04x\n",
					CFG(cap + 4, 4), CFG(cap + 8, 2), CFG(cap + 10, 2), CFG(cap + 18, 2));
			if (id == 0x01)
				printf("  pm: pmcsr 0x%04x\n", CFG(cap + 4, 2));
		}
		for (ext = 0x100; ext != 0; ) {
			unsigned h = CFG(ext, 4);

			if (h == 0 || h == 0xffffffff)
				break;
			printf("ext cap 0x%04x at 0x%03x\n", h & 0xffff, ext);
			if ((h & 0xffff) == 1)
				printf("  aer: uncor 0x%08x mask 0x%08x sev 0x%08x cor 0x%08x ctl 0x%08x hdr %08x %08x %08x %08x\n",
					CFG(ext + 4, 4), CFG(ext + 8, 4), CFG(ext + 12, 4), CFG(ext + 16, 4), CFG(ext + 24, 4),
					CFG(ext + 28, 4), CFG(ext + 32, 4), CFG(ext + 36, 4), CFG(ext + 40, 4));
			ext = h >> 20;
		}
		return 0;
	}
	in[0] = 4; in[1] = 2;
	kr = call(PCIPASS_CFG_READ, in, 2, out, 1, NULL, NULL);
	printf("config: command register 0x%04llx (kr 0x%x)\n", out[0], kr);

	for (bar = 0; bar < 6; bar++) {
		in[0] = bar;
		kr = call(PCIPASS_BAR_INFO, in, 1, out, 3, NULL, NULL);
		if (kr != KERN_SUCCESS)
			continue;
		printf("BAR%d: memory index %llu, size 0x%llx, type %llu\n", bar, out[0], out[1], out[2]);
		if (bar == 0) {
			mem0 = out[0];
			size0 = out[1];
		}
	}

	/* Question 1: do the registers map into this process? */
	{
		mach_vm_address_t addr = 0;
		mach_vm_size_t msize = 0;

		kr = IOConnectMapMemory64(conn, PCIPASS_MEM_BAR(mem0), mach_task_self(), &addr, &msize,
			kIOMapAnywhere);
		printf("Q1 map BAR0 into this process: kr 0x%x, address 0x%llx, size 0x%llx (BAR size 0x%llx)\n",
			kr, addr, msize, size0);
		if (kr == KERN_SUCCESS && argc > 1 && strcmp(argv[1], "igc") == 0) {
			volatile uint32_t *reg = (volatile uint32_t *)addr;
			uint32_t ral = reg[0x5400 / 4], rah = reg[0x5404 / 4];
			double t0, t1;
			uint32_t sink = 0;

			printf("   mapped: STATUS 0x%08x, MAC %02x:%02x:%02x:%02x:%02x:%02x\n", reg[8 / 4],
				ral & 0xff, (ral >> 8) & 0xff, (ral >> 16) & 0xff, ral >> 24,
				rah & 0xff, (rah >> 8) & 0xff);
			in[0] = mem0; in[1] = 8;
			kr = call(PCIPASS_MMIO_READ32, in, 2, out, 1, NULL, NULL);
			printf("   through the driver: STATUS 0x%08llx (kr 0x%x)\n", out[0], kr);
			t0 = now_ns();
			for (i = 0; i < 100000; i++)
				sink += reg[8 / 4];
			t1 = now_ns();
			printf("   register read, mapped: %.0f ns each\n", (t1 - t0) / 100000);
			t0 = now_ns();
			for (i = 0; i < 2000; i++)
				call(PCIPASS_MMIO_READ32, in, 2, out, 1, NULL, NULL);
			t1 = now_ns();
			printf("   register read, through the driver: %.0f ns each\n", (t1 - t0) / 2000);
			(void)sink;
		}
	}

	/* Question 2: memory the device can reach. */
	printf("Q2 memory for the device, allocated by the driver:\n");
	{
		static const uint64_t sizes[] = { 16384, 2 << 20, 64 << 20, 256 << 20, 1024ull << 20 };
		char what[64];

		for (i = 0; i < 5; i++) {
			mach_vm_address_t addr = 0;
			mach_vm_size_t msize = 0;

			in[0] = sizes[i];
			len = sizeof(segs);
			kr = call(PCIPASS_DMA_ALLOC, in, 1, out, 2, segs, &len);
			snprintf(what, sizeof(what), "%llu KiB", sizes[i] >> 10);
			show_segs(what, kr, out, segs);
			if (kr != KERN_SUCCESS)
				continue;
			kr = IOConnectMapMemory64(conn, PCIPASS_MEM_DMA(out[0]), mach_task_self(), &addr,
				&msize, kIOMapAnywhere);
			printf("     mapped here: kr 0x%x at 0x%llx size 0x%llx\n", kr, addr, msize);
			if (kr == KERN_SUCCESS) {
				memset((void *)addr, 0x5a, 4096);
				IOConnectUnmapMemory64(conn, PCIPASS_MEM_DMA(out[0]), mach_task_self(), addr);
			}
			in[0] = out[0];
			call(PCIPASS_DMA_FREE, in, 1, NULL, 0, NULL, NULL);
		}
	}
	printf("Q2 memory of this process, mapped for the device:\n");
	{
		static const size_t sizes[] = { 16384, 2 << 20, 64 << 20 };
		char what[64];

		for (i = 0; i < 3; i++) {
			void *mine = NULL;
			uint32_t n = 2;

			if (posix_memalign(&mine, 16384, sizes[i]) != 0)
				continue;
			memset(mine, 1, sizes[i]);
			len = sizeof(segs);
			kr = IOConnectCallMethod(conn, PCIPASS_DMA_MAP_CALLER, NULL, 0, mine, sizes[i],
				out, &n, segs, &len);
			snprintf(what, sizeof(what), "%zu KiB at %p", sizes[i] >> 10, mine);
			show_segs(what, kr, out, segs);
			if (kr == KERN_SUCCESS) {
				in[0] = out[0];
				call(PCIPASS_DMA_FREE, in, 1, NULL, 0, NULL, NULL);
			}
			free(mine);
		}
	}
	/* Several mappings at once: where do they land, and how much is there? */
	if (argc > 2 && strcmp(argv[2], "limits") == 0) {
		uint64_t slots[24], total = 0;
		int n = 0;

		printf("Q2 mappings held at once (256 MiB each, up to 6 GiB):\n");
		for (n = 0; n < 24; n++) {
			in[0] = 256ull << 20;
			len = sizeof(segs);
			kr = call(PCIPASS_DMA_ALLOC, in, 1, out, 2, segs, &len);
			if (kr != KERN_SUCCESS) {
				printf("  mapping %d failed 0x%x after %llu MiB\n", n, kr, total >> 20);
				break;
			}
			slots[n] = out[0];
			total += in[0];
			printf("  %2d: %llu segment(s), first [0x%llx +0x%llx]\n", n, out[1],
				segs[0].address, segs[0].length);
		}
		printf("  held %llu MiB in %d mappings\n", total >> 20, n);
		for (i = 0; i < n; i++) {
			in[0] = slots[i];
			call(PCIPASS_DMA_FREE, in, 1, NULL, 0, NULL, NULL);
		}
	}
	IOServiceClose(conn);
	return 0;
}
