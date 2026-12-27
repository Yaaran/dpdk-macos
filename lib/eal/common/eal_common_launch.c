/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright(c) 2010-2014 Intel Corporation
 */

#include <errno.h>

#include <eal_export.h>
#include <eal_trace_internal.h>
#include <rte_launch.h>
#include <rte_pause.h>
#include <rte_lcore.h>

#include "eal_private.h"
#include "eal_thread.h"

/*
 * Wait until a lcore finished its job.
 */
RTE_EXPORT_SYMBOL(rte_eal_wait_lcore)
int
rte_eal_wait_lcore(unsigned worker_id)
{
	while (rte_atomic_load_explicit(&lcore_config[worker_id].state,
			rte_memory_order_acquire) != WAIT)
		rte_pause();

	return lcore_config[worker_id].ret;
}

int
eal_thread_check_worker(unsigned int worker_id)
{
	struct lcore_config *lc = &lcore_config[worker_id];

	/* A failed read can leave an acknowledgment pending. Consume it and
	 * finish the cancellation before sending another command.
	 */
	if (lc->ack_pending) {
		if (eal_thread_wait_ack(worker_id) != 0)
			return -EPIPE;
		lc->ack_pending = false;
		rte_eal_wait_lcore(worker_id);
	}
	return rte_atomic_load_explicit(&lc->state, rte_memory_order_acquire) == WAIT ?
			0 : -EBUSY;
}

static void
publish_job(unsigned int worker_id, lcore_function_t *f, void *arg)
{
	struct lcore_config *lc = &lcore_config[worker_id];

	lc->arg = arg;
	lc->f = f;
	rte_atomic_store_explicit(&lc->job_ready, true, rte_memory_order_release);
}

static int
wake_worker(unsigned int worker_id)
{
	if (eal_thread_send_command(worker_id) != 0)
		return -EPIPE;
	if (eal_thread_wait_ack(worker_id) != 0) {
		/* The worker may still wake up after we return. */
		lcore_config[worker_id].ack_pending = true;
		publish_job(worker_id, NULL, NULL);
		return -EPIPE;
	}
	return 0;
}

/*
 * Send a message to a worker lcore identified by worker_id to call a
 * function f with argument arg. Once the execution is done, the
 * remote lcore switches to WAIT state.
 */
RTE_EXPORT_SYMBOL(rte_eal_remote_launch)
int
rte_eal_remote_launch(lcore_function_t *f, void *arg, unsigned int worker_id)
{
	int rc = f == NULL ? -EINVAL : eal_thread_check_worker(worker_id);

	if (rc == 0)
		rc = wake_worker(worker_id);
	if (rc == 0)
		publish_job(worker_id, f, arg);
	rte_eal_trace_thread_remote_launch(f, arg, worker_id, rc);
	return rc;
}

RTE_EXPORT_SYMBOL(rte_eal_mp_remote_launch)
int
rte_eal_mp_remote_launch(int (*f)(void *), void *arg,
			 enum rte_rmt_call_main_t call_main)
{
	unsigned int lcore_id, failed;
	unsigned int main_lcore = rte_get_main_lcore();
	int rc;

	if (f == NULL)
		return -EINVAL;

	RTE_LCORE_FOREACH_WORKER(lcore_id) {
		rc = eal_thread_check_worker(lcore_id);
		if (rc != 0)
			return rc;
	}

	/* A callback may wait for its peers. Do not start any callbacks
	 * until all workers have acknowledged their commands.
	 */
	RTE_LCORE_FOREACH_WORKER(lcore_id) {
		rc = wake_worker(lcore_id);
		if (rc != 0)
			goto cancel;
	}
	RTE_LCORE_FOREACH_WORKER(lcore_id) {
		publish_job(lcore_id, f, arg);
		rte_eal_trace_thread_remote_launch(f, arg, lcore_id, 0);
	}

	if (call_main == CALL_MAIN) {
		lcore_config[main_lcore].ret = f(arg);
		rte_atomic_store_explicit(&lcore_config[main_lcore].state, WAIT,
				rte_memory_order_release);
	}

	return 0;

cancel:
	failed = lcore_id;
	rte_eal_trace_thread_remote_launch(f, arg, failed, rc);
	RTE_LCORE_FOREACH_WORKER(lcore_id) {
		if (lcore_id == failed)
			break;
		publish_job(lcore_id, NULL, NULL);
		rte_eal_wait_lcore(lcore_id);
	}
	return rc;
}

/*
 * Return the state of the lcore identified by worker_id.
 */
RTE_EXPORT_SYMBOL(rte_eal_get_lcore_state)
enum rte_lcore_state_t
rte_eal_get_lcore_state(unsigned lcore_id)
{
	return rte_atomic_load_explicit(&lcore_config[lcore_id].state, rte_memory_order_acquire);
}

/*
 * Do a rte_eal_wait_lcore() for every lcore. The return values are
 * ignored.
 */
RTE_EXPORT_SYMBOL(rte_eal_mp_wait_lcore)
void
rte_eal_mp_wait_lcore(void)
{
	unsigned lcore_id;

	RTE_LCORE_FOREACH_WORKER(lcore_id) {
		rte_eal_wait_lcore(lcore_id);
	}
}
