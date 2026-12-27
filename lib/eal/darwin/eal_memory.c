/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright(c) 2010-2014 Intel Corporation
 */
#include <sys/mman.h>
#include <unistd.h>
#include <sys/types.h>
#include <sys/sysctl.h>
#include <inttypes.h>
#include <errno.h>
#include <string.h>
#include <fcntl.h>

#include <rte_eal.h>
#include <rte_eal_paging.h>
#include <rte_errno.h>
#include <rte_log.h>
#include <rte_string_fns.h>

#include <eal_export.h>
#include "eal_private.h"
#include "eal_internal_cfg.h"
#include "eal_filesystem.h"
#include "eal_memcfg.h"
#include "eal_memalloc.h"
#include "eal_options.h"

uint64_t eal_get_baseaddr(void)
{
	/*
	 * Far from everything macOS places by itself on Apple Silicon: the
	 * program and the shared library cache are below 0x1000000000, a
	 * range reserved for the GPU runs from there to 0x7000000000, the
	 * system's own mappings and malloc zones follow at addresses that
	 * differ from one process to the next, and another malloc zone is
	 * at 0x600000000000. A secondary process has to find the same ranges
	 * free as the primary did, so they must not be among those.
	 */
	return 0x100000000000ULL;
}

/*
 * Get physical address of any mapped virtual address in the current process.
 */
RTE_EXPORT_SYMBOL(rte_mem_virt2phy)
phys_addr_t
rte_mem_virt2phy(const void *virtaddr)
{
	if (virtaddr == NULL || rte_eal_iova_mode() != RTE_IOVA_PA)
		return RTE_BAD_IOVA;
	/* when IOVA == PA, return the IOVA */
	return rte_mem_virt2iova(virtaddr);
}

RTE_EXPORT_SYMBOL(rte_mem_virt2iova)
rte_iova_t
rte_mem_virt2iova(const void *virtaddr)
{
	if (virtaddr == NULL)
		return RTE_BAD_IOVA;

	if (rte_eal_iova_mode() == RTE_IOVA_VA)
		return (uintptr_t)virtaddr;

	/* An unused slot in a reserved list has a zeroed descriptor.
	 * Check its extent since zero itself is a valid external IOVA.
	 */
	const struct rte_memseg *ms = rte_mem_virt2memseg(virtaddr, NULL);
	if (ms != NULL && ms->iova != RTE_BAD_IOVA &&
			RTE_PTR_DIFF(virtaddr, ms->addr) < ms->len)
		return ms->iova + RTE_PTR_DIFF(virtaddr, ms->addr);

	return RTE_BAD_IOVA;
}

int
rte_eal_hugepage_init(void)
{
	struct rte_mem_config *mcfg;
	void *addr;
	struct internal_config *internal_conf =
		eal_get_internal_configuration();

	/* get pointer to global configuration */
	mcfg = rte_eal_get_configuration()->mem_config;

	/* for debug purposes, hugetlbfs can be disabled */
	if (internal_conf->no_hugetlbfs) {
		struct rte_memseg_list *msl;
		uint64_t mem_sz, page_sz;
		int n_segs;

		/* create a memseg list */
		msl = &mcfg->memsegs[0];

		mem_sz = internal_conf->memory;
		/* 16 KiB on Apple Silicon */
		page_sz = rte_mem_page_size();
		mem_sz = RTE_ALIGN_CEIL(mem_sz, page_sz);
		n_segs = mem_sz / page_sz;

		if (eal_memseg_list_init_named(
				msl, "nohugemem", page_sz, n_segs, 0, true)) {
			return -1;
		}

		addr = mmap(NULL, mem_sz, PROT_READ | PROT_WRITE,
				MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
		if (addr == MAP_FAILED) {
			EAL_LOG(ERR, "%s: mmap() failed: %s", __func__,
					strerror(errno));
			return -1;
		}

		msl->base_va = addr;
		msl->len = mem_sz;

		eal_memseg_list_populate(msl, addr, n_segs);

		return 0;
	}

	/* Otherwise memory comes and goes with the heap. */
	return eal_dynmem_hugepage_init();
}

int
rte_eal_hugepage_attach(void)
{
	const struct rte_mem_config *mcfg =
		rte_eal_get_configuration()->mem_config;

	/*
	 * Only memory that comes and goes is made of shared objects; the
	 * fixed reservation of --legacy-mem is anonymous.
	 */
	if (mcfg->legacy_mem) {
		EAL_LOG(ERR, "A primary process started with --legacy-mem cannot be joined on macOS");
		return -ENOTSUP;
	}
	if (eal_memalloc_sync_with_primary() < 0) {
		EAL_LOG(ERR, "Could not map memory from primary process");
		return -1;
	}
	return 0;
}

int
rte_eal_using_phys_addrs(void)
{
	return 0;
}

static int
memseg_list_alloc(struct rte_memseg_list *msl)
{
	int flags = 0;

#ifdef RTE_ARCH_PPC_64
	flags |= EAL_RESERVE_HUGEPAGES;
#endif
	return eal_memseg_list_alloc(msl, flags);
}

static int
memseg_primary_init(void)
{
	return eal_dynmem_memseg_lists_init();
}

static int
memseg_secondary_init(void)
{
	struct rte_mem_config *mcfg = rte_eal_get_configuration()->mem_config;
	int msl_idx = 0;
	struct rte_memseg_list *msl;

	for (msl_idx = 0; msl_idx < RTE_MAX_MEMSEG_LISTS; msl_idx++) {

		msl = &mcfg->memsegs[msl_idx];

		/* skip empty and external memseg lists */
		if (msl->memseg_arr.len == 0 || msl->external)
			continue;

		if (rte_fbarray_attach(&msl->memseg_arr)) {
			EAL_LOG(ERR, "Cannot attach to primary process memseg lists");
			return -1;
		}

		/* preallocate VA space */
		if (memseg_list_alloc(msl)) {
			EAL_LOG(ERR, "Cannot preallocate VA space for hugepage memory");
			return -1;
		}
	}

	return 0;
}

int
rte_eal_memseg_init(void)
{
	return rte_eal_process_type() == RTE_PROC_PRIMARY ?
			memseg_primary_init() :
			memseg_secondary_init();
}
