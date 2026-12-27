/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright(c) 2010-2014 Intel Corporation
 */

#include <pthread.h>
#include <unistd.h>
#include <sys/sysctl.h>

#include <rte_log.h>
#include <rte_eal.h>
#include <rte_lcore.h>
#include <rte_common.h>
#include <rte_debug.h>

#include "eal_private.h"
#include "eal_thread.h"

/* No topology information available on FreeBSD including NUMA info */
unsigned
eal_cpu_core_id(__rte_unused unsigned lcore_id)
{
	return 0;
}

static unsigned int ncpus;
static pthread_once_t cpu_once = PTHREAD_ONCE_INIT;

static void
detect_cpus(void)
{
	int mib[2] = {CTL_HW, HW_NCPU};
	int ncpu;
	size_t len = sizeof(ncpu);

	if (sysctl(mib, 2, &ncpu, &len, NULL, 0) != 0 || ncpu <= 0) {
		EAL_LOG(ERR, "Cannot determine logical CPU count");
		return;
	}
	ncpus = ncpu;
	EAL_LOG(INFO, "Sysctl reports %u cpus", ncpus);
}

unsigned
eal_cpu_socket_id(__rte_unused unsigned cpu_id)
{
	return 0;
}

int
eal_cpu_detected(unsigned lcore_id)
{
	/* Unplaced threads can query their CPU sets before EAL initialization. */
	pthread_once(&cpu_once, detect_cpus);
	return lcore_id < ncpus;
}
