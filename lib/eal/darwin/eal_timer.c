/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright(c) 2010-2014 Intel Corporation
 */
#include <string.h>
#include <stdio.h>
#include <unistd.h>
#include <inttypes.h>
#include <sys/types.h>
#include <sys/sysctl.h>
#include <errno.h>

#include <rte_common.h>
#include <rte_log.h>
#include <rte_cycles.h>
#include <rte_memory.h>
#include <rte_eal.h>
#include <rte_debug.h>

#include <eal_export.h>
#include "eal_private.h"
#include "eal_internal_cfg.h"

#ifdef RTE_LIBEAL_USE_HPET
#warning HPET is not supported in macOS
#endif

RTE_EXPORT_SYMBOL(eal_timer_source)
enum timer_source eal_timer_source = EAL_TIMER_TSC;

uint64_t
get_tsc_freq(uint64_t arch_hz)
{
	uint64_t hz = 0;
	size_t sz = sizeof(hz);

	/* the frequency of the counter the architecture code reads */
	if (arch_hz != 0)
		return arch_hz;
	if (sysctlbyname("hw.tbfrequency", &hz, &sz, NULL, 0) != 0) {
		EAL_LOG(WARNING, "hw.tbfrequency: %s", strerror(errno));
		return 0;
	}
	return hz;
}

int
rte_eal_timer_init(void)
{
	return init_tsc_freq();
}
