/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright(c) 2010-2014 Intel Corporation
 */

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <unistd.h>
#include <sched.h>
#include <pthread.h>
#include <pthread/qos.h>
#include <mach/port.h>
#include <sys/queue.h>

#include <rte_debug.h>
#include <rte_atomic.h>
#include <rte_launch.h>
#include <rte_log.h>
#include <rte_memory.h>
#include <rte_per_lcore.h>
#include <rte_eal.h>
#include <rte_lcore.h>

#include <eal_export.h>
#include "eal_private.h"
#include "eal_thread.h"

/* require calling thread tid by gettid() */
RTE_EXPORT_SYMBOL(rte_sys_gettid)
int rte_sys_gettid(void)
{
	uint64_t tid = 0;

	pthread_threadid_np(NULL, &tid);
	return (int)tid;
}

RTE_EXPORT_SYMBOL(rte_thread_set_name)
void rte_thread_set_name(rte_thread_t thread_id, const char *thread_name)
{
	char truncated[RTE_THREAD_NAME_SIZE];
	const size_t truncatedsz = sizeof(truncated);

	if (strlcpy(truncated, thread_name, truncatedsz) >= truncatedsz)
		EAL_LOG(DEBUG, "Truncated thread name");

	/* macOS lets a thread name only itself */
	if (pthread_equal((pthread_t)thread_id.opaque_id, pthread_self()))
		pthread_setname_np(truncated);
}

/*
 * macOS on Apple Silicon schedules threads itself. Remember the requested
 * CPU set for each thread and let workers request interactive QoS on entry.
 */
#define DARWIN_AFFINITY_SLOTS 1024
static struct {
	mach_port_t port;
	uint64_t tid;
	rte_cpuset_t set;
} darwin_affinity[DARWIN_AFFINITY_SLOTS];
static pthread_mutex_t darwin_affinity_lock = PTHREAD_MUTEX_INITIALIZER;

/* The port name can be reused. Only the thread ID identifies a saved mask. */
static unsigned int
affinity_slot(mach_port_t port)
{
	unsigned int i;

	for (i = 0; i < DARWIN_AFFINITY_SLOTS; i++)
		if (darwin_affinity[i].port == port || darwin_affinity[i].port == MACH_PORT_NULL)
			return i;

	/* Reclaim entries from exited threads without dereferencing stale pthreads. */
	for (i = 0; i < DARWIN_AFFINITY_SLOTS; i++)
		if (pthread_from_mach_thread_np(darwin_affinity[i].port) == NULL)
			break;
	return i;
}

RTE_EXPORT_SYMBOL(rte_darwin_thread_setaffinity)
int
rte_darwin_thread_setaffinity(pthread_t thread, size_t size, const rte_cpuset_t *set)
{
	unsigned int slot;
	mach_port_t port;
	uint64_t tid;
	int ret;

	if (thread == NULL || set == NULL || size != sizeof(*set) || CPU_COUNT(set) == 0)
		return EINVAL;
	port = pthread_mach_thread_np(thread);
	ret = port == MACH_PORT_NULL ? ESRCH : pthread_threadid_np(thread, &tid);
	if (ret != 0)
		return ret;

	pthread_mutex_lock(&darwin_affinity_lock);
	slot = affinity_slot(port);
	if (slot == DARWIN_AFFINITY_SLOTS) {
		ret = ENOSPC;
	} else {
		darwin_affinity[slot].port = port;
		darwin_affinity[slot].tid = tid;
		darwin_affinity[slot].set = *set;
	}
	pthread_mutex_unlock(&darwin_affinity_lock);
	/* An explicit scheduling policy can prevent this optional QoS hint. */
	if (ret == 0 && pthread_equal(thread, pthread_self()))
		pthread_set_qos_class_self_np(QOS_CLASS_USER_INTERACTIVE, 0);
	return ret;
}

RTE_EXPORT_SYMBOL(rte_darwin_thread_getaffinity)
int
rte_darwin_thread_getaffinity(pthread_t thread, size_t size, rte_cpuset_t *set)
{
	unsigned int i;
	uint64_t tid;
	int ret;

	if (thread == NULL || set == NULL || size != sizeof(*set))
		return EINVAL;
	ret = pthread_threadid_np(thread, &tid);
	if (ret != 0)
		return ret;

	/* A pthread handle can be recycled as soon as a thread is joined. */
	pthread_mutex_lock(&darwin_affinity_lock);
	for (i = 0; i < DARWIN_AFFINITY_SLOTS; i++) {
		if (darwin_affinity[i].port != MACH_PORT_NULL && darwin_affinity[i].tid == tid) {
			*set = darwin_affinity[i].set;
			break;
		}
	}
	pthread_mutex_unlock(&darwin_affinity_lock);
	if (i == DARWIN_AFFINITY_SLOTS) {
		/* EAL uses this mask for both lcore discovery and control threads. */
		CPU_ZERO(set);
		for (i = 0; i < CPU_SETSIZE && eal_cpu_detected(i) != 0; i++)
			CPU_SET(i, set);
		if (i == 0)
			ret = ENODEV;
	}
	return ret;
}
