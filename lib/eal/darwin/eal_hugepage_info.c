/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright (c) 2026 Michael David
 */

#include <string.h>

#include <rte_common.h>
#include <rte_log.h>

#include "eal_private.h"
#include "eal_hugepages.h"
#include "eal_internal_cfg.h"

/*
 * macOS gives a process no huge pages. What the rest of the EAL calls a
 * huge page is here a piece of ordinary anonymous memory of this size,
 * mapped when the heap grows and unmapped when it shrinks: large enough
 * that the bookkeeping stays small, small enough that little is wasted.
 */
#define EAL_DARWIN_SEGMENT_SIZE (2ULL << 20)

static int
segment_info(void)
{
	struct internal_config *internal_conf =
		eal_get_internal_configuration();
	struct hugepage_info *hpi = &internal_conf->hugepage_info[0];

	memset(hpi, 0, sizeof(*hpi));
	hpi->hugepage_sz = EAL_DARWIN_SEGMENT_SIZE;
	/* As many as the address range reserved for them will hold. */
	hpi->num_pages[0] = (uint32_t)(RTE_MIN(
			(uint64_t)RTE_MAX_MEM_MB_PER_TYPE << 20,
			(uint64_t)RTE_MAX_MEMSEG_PER_TYPE * hpi->hugepage_sz) /
			hpi->hugepage_sz);
	hpi->lock_descriptor = -1;
	internal_conf->num_hugepage_sizes = 1;
	return 0;
}

int
eal_hugepage_info_init(void)
{
	return segment_info();
}

int
eal_hugepage_info_read(void)
{
	return segment_info();
}
