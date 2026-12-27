/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright(c) 2017 Intel Corporation
 */

#include <stdio.h>
#include <inttypes.h>
#include <string.h>

#include <rte_service.h>
#include <rte_service_component.h>

#include <eal_export.h>
#include <eal_trace_internal.h>
#include <rte_lcore.h>
#include <rte_lcore_var.h>
#include <rte_bitops.h>
#include <rte_bitset.h>
#include <rte_branch_prediction.h>
#include <rte_common.h>
#include <rte_cycles.h>
#include <rte_atomic.h>
#include <rte_malloc.h>
#include <rte_spinlock.h>
#include <rte_trace_point.h>

#include "eal_private.h"
#include "eal_thread.h"

#define RTE_SERVICE_NUM_MAX 64

#define SERVICE_F_REGISTERED    (1 << 0)
#define SERVICE_F_STATS_ENABLED (1 << 1)
#define SERVICE_F_START_CHECK   (1 << 2)

/* Lcore runstates. */
#define RUNSTATE_STOPPED 0
#define RUNSTATE_RUNNING 1

/*
 * Keep the two runstates and outstanding references in one atomic word.
 * A worker holds one reference while polling. Each application iteration
 * contributes more than all workers combined, so it can also be counted as
 * a temporary mapping. The upper half distinguishes successive registrations.
 */
#define SERVICE_APP_ENABLED RTE_BIT64(0)
#define SERVICE_COMP_ENABLED RTE_BIT64(1)
#define SERVICE_ENABLED (SERVICE_APP_ENABLED | SERVICE_COMP_ENABLED)
#define SERVICE_WORKER_REF RTE_BIT64(2)
#define SERVICE_APP_REF (SERVICE_WORKER_REF * (RTE_MAX_LCORE + 1))
#define SERVICE_REFS RTE_GENMASK64(31, 2)
#define SERVICE_GENERATION RTE_GENMASK64(63, 32)

/* internal representation of a service */
struct __rte_cache_aligned rte_service_spec_impl {
	/* public part of the struct */
	struct rte_service_spec spec;

	/* spin lock that when set indicates a service core is currently
	 * running this service callback. When not set, a core may take the
	 * lock and then run the service callback.
	 */
	rte_spinlock_t execute_lock;

	/* API set/get-able variables */
	RTE_ATOMIC(uint64_t) state;
	RTE_ATOMIC(uint8_t) internal_flags;

	/* Permanent mappings only, independent of outstanding callbacks. */
	RTE_ATOMIC(uint32_t) num_mapped_cores;
};

struct service_stats {
	RTE_ATOMIC(uint64_t) calls;
	RTE_ATOMIC(uint64_t) idle_calls;
	RTE_ATOMIC(uint64_t) error_calls;
	RTE_ATOMIC(uint64_t) cycles;
};

static void
service_stats_reset(struct service_stats *stats)
{
	rte_atomic_store_explicit(&stats->calls, 0, rte_memory_order_relaxed);
	rte_atomic_store_explicit(&stats->idle_calls, 0, rte_memory_order_relaxed);
	rte_atomic_store_explicit(&stats->error_calls, 0, rte_memory_order_relaxed);
	rte_atomic_store_explicit(&stats->cycles, 0, rte_memory_order_relaxed);
}

/* the internal values of a service core */
struct __rte_cache_aligned core_state {
	/* map of services IDs are run on this core */
	RTE_BITSET_DECLARE(mapped_services, RTE_SERVICE_NUM_MAX);
	RTE_ATOMIC(uint8_t) runstate; /* running or stopped */
	RTE_ATOMIC(uint8_t) thread_active; /* indicates when thread is in service_run() */
	uint8_t is_service_core; /* set if core is currently a service core */
	RTE_ATOMIC(uint64_t) loops;
	RTE_ATOMIC(uint64_t) loops_at_reset;
	RTE_ATOMIC(uint64_t) cycles;
	struct service_stats service_stats[RTE_SERVICE_NUM_MAX];
};

static uint32_t rte_service_count;
static struct rte_service_spec_impl *rte_services;
static RTE_LCORE_VAR_HANDLE(struct core_state, lcore_states);
static uint32_t rte_service_library_initialized;

int32_t
rte_service_init(void)
{
	int ret;

	if (rte_service_library_initialized) {
		EAL_LOG(NOTICE,
			"service library init() called, init flag %d",
			rte_service_library_initialized);
		return -EALREADY;
	}

	rte_services = rte_calloc("rte_services", RTE_SERVICE_NUM_MAX,
			sizeof(struct rte_service_spec_impl),
			RTE_CACHE_LINE_SIZE);
	if (rte_services == NULL) {
		EAL_LOG(ERR, "error allocating rte services array");
		return -ENOMEM;
	}

	if (lcore_states == NULL)
		RTE_LCORE_VAR_ALLOC(lcore_states);

	for (unsigned int i = 0; i < RTE_MAX_LCORE; i++) {
		if (lcore_config[i].core_role != RTE_LCORE_ROLE_SERVICE)
			continue;
		ret = rte_service_lcore_add(i);
		if (ret != 0) {
			EAL_LOG(ERR, "Cannot add service lcore %u: %d", i, ret);
			rte_service_lcore_reset_all();
			rte_free(rte_services);
			rte_services = NULL;
			return ret;
		}
	}

	rte_service_library_initialized = 1;
	return 0;
}

RTE_EXPORT_SYMBOL(rte_service_finalize)
void
rte_service_finalize(void)
{
	if (!rte_service_library_initialized)
		return;

	rte_service_lcore_reset_all();
	rte_eal_mp_wait_lcore();

	rte_free(rte_services);

	rte_service_library_initialized = 0;
}

static inline bool
service_registered(uint32_t id)
{
	return (rte_atomic_load_explicit(&rte_services[id].internal_flags,
			rte_memory_order_acquire) & SERVICE_F_REGISTERED) != 0;
}

static inline bool
service_valid(uint32_t id)
{
	return id < RTE_SERVICE_NUM_MAX && service_registered(id);
}

static struct rte_service_spec_impl *
service_get(uint32_t id)
{
	return &rte_services[id];
}

/* validate ID and retrieve service pointer, or return error value */
#define SERVICE_VALID_GET_OR_ERR_RET(id, service, retval) do {          \
	if (!service_valid(id))                                         \
		return retval;                                          \
	service = &rte_services[id];                                    \
} while (0)

/* returns 1 if statistics should be collected for service
 * Returns 0 if statistics should not be collected for service
 */
static inline int
service_stats_enabled(struct rte_service_spec_impl *impl)
{
	return (rte_atomic_load_explicit(&impl->internal_flags, rte_memory_order_relaxed) &
			SERVICE_F_STATS_ENABLED) != 0;
}

static inline int
service_mt_safe(struct rte_service_spec_impl *s)
{
	return !!(s->spec.capabilities & RTE_SERVICE_CAP_MT_SAFE);
}

static void
service_set_flag(struct rte_service_spec_impl *s, uint8_t flag, bool enabled)
{
	if (enabled)
		rte_atomic_fetch_or_explicit(&s->internal_flags, flag, rte_memory_order_relaxed);
	else
		rte_atomic_fetch_and_explicit(&s->internal_flags, (uint8_t)~flag,
				rte_memory_order_relaxed);
}

RTE_EXPORT_SYMBOL(rte_service_set_stats_enable)
int32_t
rte_service_set_stats_enable(uint32_t id, int32_t enabled)
{
	struct rte_service_spec_impl *s;
	SERVICE_VALID_GET_OR_ERR_RET(id, s, -EINVAL);

	service_set_flag(s, SERVICE_F_STATS_ENABLED, enabled != 0);

	return 0;
}

RTE_EXPORT_SYMBOL(rte_service_set_runstate_mapped_check)
int32_t
rte_service_set_runstate_mapped_check(uint32_t id, int32_t enabled)
{
	struct rte_service_spec_impl *s;
	SERVICE_VALID_GET_OR_ERR_RET(id, s, -EINVAL);

	service_set_flag(s, SERVICE_F_START_CHECK, enabled != 0);

	return 0;
}

RTE_EXPORT_SYMBOL(rte_service_get_count)
uint32_t
rte_service_get_count(void)
{
	return rte_service_count;
}

RTE_EXPORT_SYMBOL(rte_service_get_by_name)
int32_t
rte_service_get_by_name(const char *name, uint32_t *service_id)
{
	if (!service_id)
		return -EINVAL;

	int i;
	for (i = 0; i < RTE_SERVICE_NUM_MAX; i++) {
		if (service_registered(i) &&
				strcmp(name, rte_services[i].spec.name) == 0) {
			*service_id = i;
			return 0;
		}
	}

	return -ENODEV;
}

RTE_EXPORT_SYMBOL(rte_service_get_name)
const char *
rte_service_get_name(uint32_t id)
{
	struct rte_service_spec_impl *s;
	SERVICE_VALID_GET_OR_ERR_RET(id, s, 0);
	return s->spec.name;
}

RTE_EXPORT_SYMBOL(rte_service_probe_capability)
int32_t
rte_service_probe_capability(uint32_t id, uint32_t capability)
{
	struct rte_service_spec_impl *s;
	SERVICE_VALID_GET_OR_ERR_RET(id, s, -EINVAL);
	return !!(s->spec.capabilities & capability);
}

RTE_EXPORT_SYMBOL(rte_service_component_register)
int32_t
rte_service_component_register(const struct rte_service_spec *spec,
			       uint32_t *id_ptr)
{
	uint32_t i;
	int32_t free_slot = -1;

	if (spec->callback == NULL || strlen(spec->name) == 0)
		return -EINVAL;

	for (i = 0; i < RTE_SERVICE_NUM_MAX; i++) {
		if (!service_registered(i)) {
			free_slot = i;
			break;
		}
	}

	if ((free_slot < 0) || (i == RTE_SERVICE_NUM_MAX))
		return -ENOSPC;

	struct rte_service_spec_impl *s = &rte_services[free_slot];
	s->spec = *spec;
	rte_atomic_store_explicit(&s->internal_flags, SERVICE_F_REGISTERED | SERVICE_F_START_CHECK,
			rte_memory_order_release);

	rte_service_count++;

	if (id_ptr)
		*id_ptr = free_slot;

	rte_eal_trace_service_component_register(free_slot, spec->name);

	return 0;
}

static inline bool
service_running(uint64_t state)
{
	return (state & SERVICE_ENABLED) == SERVICE_ENABLED;
}

RTE_EXPORT_SYMBOL(rte_service_component_unregister)
int32_t
rte_service_component_unregister(uint32_t id)
{
	struct rte_service_spec_impl *s;
	SERVICE_VALID_GET_OR_ERR_RET(id, s, -EINVAL);

	/*
	 * An application can start an iteration even without a mapped worker.
	 * After either runstate is stopped, the last callback may still be using
	 * the service specification and updating its statistics.
	 */
	uint64_t state = rte_atomic_load_explicit(&s->state, rte_memory_order_acquire);

	if (service_running(state) || (state & SERVICE_REFS) != 0)
		return -EBUSY;

	uint64_t next = (state & SERVICE_GENERATION) + RTE_BIT64(32);

	if (!rte_atomic_compare_exchange_strong_explicit(&s->state, &state, next,
			rte_memory_order_acq_rel, rte_memory_order_relaxed))
		return -EBUSY;

	rte_service_count--;

	rte_atomic_store_explicit(&s->internal_flags, 0, rte_memory_order_relaxed);

	unsigned int lcore_id;
	struct core_state *cs;
	/* A new service may reuse this ID on any lcore. */
	RTE_LCORE_VAR_FOREACH(lcore_id, cs, lcore_states) {
		rte_bitset_atomic_clear(cs->mapped_services, id, rte_memory_order_seq_cst);
		service_stats_reset(&cs->service_stats[id]);
	}

	rte_atomic_store_explicit(&s->num_mapped_cores, 0, rte_memory_order_relaxed);
	memset(&s->spec, 0, sizeof(s->spec));

	return 0;
}

static void
service_set_runstate(struct rte_service_spec_impl *s, uint64_t flag, uint32_t runstate)
{
	if (runstate != 0)
		rte_atomic_fetch_or_explicit(&s->state, flag, rte_memory_order_release);
	else
		rte_atomic_fetch_and_explicit(&s->state, ~flag, rte_memory_order_release);
}

RTE_EXPORT_SYMBOL(rte_service_component_runstate_set)
int32_t
rte_service_component_runstate_set(uint32_t id, uint32_t runstate)
{
	struct rte_service_spec_impl *s;
	SERVICE_VALID_GET_OR_ERR_RET(id, s, -EINVAL);

	service_set_runstate(s, SERVICE_COMP_ENABLED, runstate);

	return 0;
}

RTE_EXPORT_SYMBOL(rte_service_runstate_set)
int32_t
rte_service_runstate_set(uint32_t id, uint32_t runstate)
{
	struct rte_service_spec_impl *s;
	SERVICE_VALID_GET_OR_ERR_RET(id, s, -EINVAL);

	service_set_runstate(s, SERVICE_APP_ENABLED, runstate);

	rte_eal_trace_service_runstate_set(id, runstate);
	return 0;
}

RTE_EXPORT_SYMBOL(rte_service_runstate_get)
int32_t
rte_service_runstate_get(uint32_t id)
{
	struct rte_service_spec_impl *s;
	SERVICE_VALID_GET_OR_ERR_RET(id, s, -EINVAL);

	uint64_t state = rte_atomic_load_explicit(&s->state, rte_memory_order_acquire);

	if (!service_running(state))
		return 0;
	return (state & SERVICE_REFS) >= SERVICE_APP_REF ||
		rte_atomic_load_explicit(&s->num_mapped_cores, rte_memory_order_relaxed) != 0 ||
		(rte_atomic_load_explicit(&s->internal_flags, rte_memory_order_relaxed) &
			SERVICE_F_START_CHECK) == 0;
}

static void
service_counter_add(RTE_ATOMIC(uint64_t) *counter, uint64_t operand)
{
	/* A concurrent reset is also a writer. */
	rte_atomic_fetch_add_explicit(counter, operand, rte_memory_order_relaxed);
}

static inline void
service_runner_do_callback(struct rte_service_spec_impl *s,
			   struct core_state *cs, uint32_t service_idx)
{
	rte_eal_trace_service_run_begin(service_idx, rte_lcore_id());
	void *userdata = s->spec.callback_userdata;

	if (service_stats_enabled(s)) {
		uint64_t start = rte_rdtsc();
		int rc = s->spec.callback(userdata);

		struct service_stats *service_stats =
			&cs->service_stats[service_idx];

		service_counter_add(&service_stats->calls, 1);

		if (rc == -EAGAIN)
			service_counter_add(&service_stats->idle_calls, 1);
		else if (rc != 0)
			service_counter_add(&service_stats->error_calls, 1);

		if (likely(rc != -EAGAIN)) {
			uint64_t end = rte_rdtsc();
			uint64_t cycles = end - start;

			service_counter_add(&cs->cycles, cycles);
			service_counter_add(&service_stats->cycles, cycles);
		}
	} else {
		s->spec.callback(userdata);
	}
	rte_eal_trace_service_run_end(service_idx, rte_lcore_id());
}


/*
 * Order entry against both a stop and a concurrent unmap followed by a
 * quiescence check. A failed attempt may retry only for the same registration.
 */
static inline bool
service_enter(struct rte_service_spec_impl *s, uint64_t state, uint64_t ref)
{
	const uint64_t generation = state & SERVICE_GENERATION;

	while (service_running(state) && (state & SERVICE_GENERATION) == generation) {
		if (unlikely((state & SERVICE_REFS) > SERVICE_REFS - ref))
			return false;
		if (rte_atomic_compare_exchange_weak_explicit(&s->state, &state, state + ref,
				rte_memory_order_seq_cst, rte_memory_order_relaxed))
			return true;
	}
	return false;
}

static inline void
service_leave(struct rte_service_spec_impl *s, uint64_t ref)
{
	rte_atomic_fetch_sub_explicit(&s->state, ref, rte_memory_order_release);
}

/* Each polling lcore tracks its own references. Application calls use NULL. */
static int32_t
service_run(uint32_t i, struct core_state *cs, uint64_t *active,
	    struct rte_service_spec_impl *s, uint32_t serialize_mt_unsafe)
{
	if (active != NULL) {
		if (!rte_bitset_test(active, i)) {
			uint64_t state = rte_atomic_load_explicit(&s->state,
					rte_memory_order_relaxed);

			if (!service_enter(s, state, SERVICE_WORKER_REF))
				return -ENOEXEC;
			rte_bitset_set(active, i);
		}
		if (!rte_bitset_atomic_test(cs->mapped_services, i, rte_memory_order_seq_cst))
			goto inactive;
	}
	if (!service_running(rte_atomic_load_explicit(&s->state, rte_memory_order_acquire)))
		goto inactive;

	if ((service_mt_safe(s) == 0) && (serialize_mt_unsafe == 1)) {
		if (!rte_spinlock_trylock(&s->execute_lock))
			return -EBUSY;

		service_runner_do_callback(s, cs, i);
		rte_spinlock_unlock(&s->execute_lock);
	} else
		service_runner_do_callback(s, cs, i);

	return 0;

inactive:
	if (active != NULL) {
		rte_bitset_clear(active, i);
		service_leave(s, SERVICE_WORKER_REF);
	}
	return -ENOEXEC;
}

RTE_EXPORT_SYMBOL(rte_service_may_be_active)
int32_t
rte_service_may_be_active(uint32_t id)
{
	struct rte_service_spec_impl *s;

	SERVICE_VALID_GET_OR_ERR_RET(id, s, -EINVAL);

	return (rte_atomic_load_explicit(&s->state, rte_memory_order_seq_cst) & SERVICE_REFS) != 0;
}

RTE_EXPORT_SYMBOL(rte_service_run_iter_on_app_lcore)
int32_t
rte_service_run_iter_on_app_lcore(uint32_t id, uint32_t serialize_mt_unsafe)
{
	struct core_state *cs = RTE_LCORE_VAR(lcore_states);
	struct rte_service_spec_impl *s;
	uint64_t state;

	if (id >= RTE_SERVICE_NUM_MAX)
		return -EINVAL;
	s = service_get(id);
	/* Snapshot the generation before validating the ID. */
	state = rte_atomic_load_explicit(&s->state, rte_memory_order_relaxed);
	if (!service_registered(id))
		return -EINVAL;
	if (!service_enter(s, state, SERVICE_APP_REF))
		return -ENOEXEC;

	int ret = service_run(id, cs, NULL, s, serialize_mt_unsafe);

	service_leave(s, SERVICE_APP_REF);

	return ret;
}

/* Bitset iteration requires a private copy when mappings can change. */
static inline void
service_mappings_load(const struct core_state *cs, uint64_t *mapped)
{
	for (unsigned int i = 0; i < RTE_DIM(cs->mapped_services); i++) {
		const uint64_t __rte_atomic *word =
			(const uint64_t __rte_atomic *)&cs->mapped_services[i];

		mapped[i] = rte_atomic_load_explicit(word, rte_memory_order_acquire);
	}
}

static int32_t
service_runner_func(void *arg)
{
	RTE_SET_USED(arg);
	struct core_state *cs = RTE_LCORE_VAR(lcore_states);
	RTE_BITSET_DECLARE(active, RTE_SERVICE_NUM_MAX) = {0};
	uint64_t loops = rte_atomic_load_explicit(&cs->loops, rte_memory_order_relaxed);
	ssize_t id;

	rte_atomic_store_explicit(&cs->thread_active, 1, rte_memory_order_seq_cst);

	/* runstate act as the guard variable. Use load-acquire
	 * memory order here to synchronize with store-release
	 * in runstate update functions.
	 */
	while (rte_atomic_load_explicit(&cs->runstate, rte_memory_order_acquire) ==
			RUNSTATE_RUNNING) {
		RTE_BITSET_DECLARE(mapped, RTE_SERVICE_NUM_MAX);
		RTE_BITSET_DECLARE(pending, RTE_SERVICE_NUM_MAX);

		/* Visit a removed service once more to retire its activity bit. */
		service_mappings_load(cs, mapped);
		rte_bitset_or(pending, mapped, active, RTE_SERVICE_NUM_MAX);
		RTE_BITSET_FOREACH_SET(id, pending, RTE_SERVICE_NUM_MAX)
			service_run(id, cs, active, service_get(id), 1);

		/* Only this lcore advances the loop count, even during a reset. */
		loops++;
		rte_atomic_store_explicit(&cs->loops, loops, rte_memory_order_relaxed);
	}

	/* Retire even if the lcore was removed while its callback ran. */
	RTE_BITSET_FOREACH_SET(id, active, RTE_SERVICE_NUM_MAX)
		service_leave(service_get(id), SERVICE_WORKER_REF);

	/* Use SEQ CST memory ordering to avoid any re-ordering around
	 * this store, ensuring that once this store is visible, the service
	 * lcore thread really is done in service cores code.
	 */
	rte_atomic_store_explicit(&cs->thread_active, 0, rte_memory_order_seq_cst);
	return 0;
}

RTE_EXPORT_SYMBOL(rte_service_lcore_may_be_active)
int32_t
rte_service_lcore_may_be_active(uint32_t lcore)
{
	struct core_state *cs = RTE_LCORE_VAR_LCORE(lcore, lcore_states);

	if (lcore >= RTE_MAX_LCORE || !cs->is_service_core)
		return -EINVAL;

	/* Load thread_active using ACQUIRE to avoid instructions dependent on
	 * the result being re-ordered before this load completes.
	 */
	return rte_atomic_load_explicit(&cs->thread_active,
			       rte_memory_order_acquire);
}

RTE_EXPORT_SYMBOL(rte_service_lcore_count)
int32_t
rte_service_lcore_count(void)
{
	int32_t count = 0;

	unsigned int lcore_id;
	struct core_state *cs;
	RTE_LCORE_VAR_FOREACH(lcore_id, cs, lcore_states)
		count += cs->is_service_core;

	return count;
}

RTE_EXPORT_SYMBOL(rte_service_lcore_list)
int32_t
rte_service_lcore_list(uint32_t array[], uint32_t n)
{
	uint32_t count = rte_service_lcore_count();
	if (count > n)
		return -ENOMEM;

	if (!array)
		return -EINVAL;

	uint32_t i;
	uint32_t idx = 0;
	for (i = 0; i < RTE_MAX_LCORE; i++) {
		struct core_state *cs =
			RTE_LCORE_VAR_LCORE(i, lcore_states);
		if (cs->is_service_core) {
			array[idx] = i;
			idx++;
		}
	}

	return count;
}

RTE_EXPORT_SYMBOL(rte_service_lcore_count_services)
int32_t
rte_service_lcore_count_services(uint32_t lcore)
{
	if (lcore >= RTE_MAX_LCORE)
		return -EINVAL;

	struct core_state *cs = RTE_LCORE_VAR_LCORE(lcore, lcore_states);
	if (!cs->is_service_core)
		return -ENOTSUP;

	RTE_BITSET_DECLARE(mapped, RTE_SERVICE_NUM_MAX);

	service_mappings_load(cs, mapped);
	return rte_bitset_count_set(mapped, RTE_SERVICE_NUM_MAX);
}

static void
service_lcore_set_stopped(uint32_t lcore)
{
	struct core_state *cs = RTE_LCORE_VAR_LCORE(lcore, lcore_states);

	rte_atomic_store_explicit(&cs->runstate, RUNSTATE_STOPPED, rte_memory_order_release);
	rte_eal_trace_service_lcore_stop(lcore);
}

RTE_EXPORT_SYMBOL(rte_service_start_with_defaults)
int32_t
rte_service_start_with_defaults(void)
{
	/* create a default mapping from cores to services, then start the
	 * services to make them transparent to unaware applications.
	 */
	uint32_t i;
	int ret;

	int32_t lcore_iter = 0;
	uint32_t ids[RTE_MAX_LCORE] = {0};
	bool started[RTE_MAX_LCORE] = {false};
	int32_t lcore_count = rte_service_lcore_list(ids, RTE_MAX_LCORE);

	if (lcore_count < 0)
		return lcore_count;
	if (lcore_count == 0)
		return -ENOTSUP;

	for (i = 0; (int)i < lcore_count; i++) {
		ret = rte_service_lcore_start(ids[i]);
		if (ret == -EALREADY)
			continue;
		if (ret != 0)
			goto launch_failed;
		started[i] = true;
	}

	for (i = 0; i < RTE_SERVICE_NUM_MAX; i++) {
		if (!service_registered(i))
			continue;

		/* do 1:1 core mapping here, with each service getting
		 * assigned a single core by default. Adding multiple services
		 * should multiplex to a single core, or 1:1 if there are the
		 * same amount of services as service-cores
		 */
		ret = rte_service_map_lcore_set(i, ids[lcore_iter], 1);
		if (ret)
			return -ENODEV;

		lcore_iter++;
		if (lcore_iter >= lcore_count)
			lcore_iter = 0;

		ret = rte_service_runstate_set(i, 1);
		if (ret)
			return -ENOEXEC;
	}

	return 0;

launch_failed:
	/* No new mappings yet. Restore only the cores started by this call. */
	while (i != 0) {
		i--;
		if (started[i]) {
			service_lcore_set_stopped(ids[i]);
			rte_eal_wait_lcore(ids[i]);
		}
	}
	return ret;
}

static int32_t
service_update(uint32_t sid, uint32_t lcore, uint32_t *set, uint32_t *enabled)
{
	struct core_state *cs =	RTE_LCORE_VAR_LCORE(lcore, lcore_states);

	/* validate ID, or return error value */
	if (!service_valid(sid) || lcore >= RTE_MAX_LCORE ||
			!cs->is_service_core)
		return -EINVAL;

	if (set) {
		bool lcore_mapped = rte_bitset_atomic_test(cs->mapped_services, sid,
				rte_memory_order_relaxed);

		if (*set && !lcore_mapped) {
			rte_bitset_atomic_set(cs->mapped_services, sid, rte_memory_order_release);
			rte_atomic_fetch_add_explicit(&rte_services[sid].num_mapped_cores,
				1, rte_memory_order_relaxed);
		}
		if (!*set && lcore_mapped) {
			rte_bitset_atomic_clear(cs->mapped_services, sid, rte_memory_order_seq_cst);
			rte_atomic_fetch_sub_explicit(&rte_services[sid].num_mapped_cores,
				1, rte_memory_order_relaxed);
		}
	}

	if (enabled)
		*enabled = rte_bitset_atomic_test(cs->mapped_services, sid,
				rte_memory_order_relaxed);

	return 0;
}

RTE_EXPORT_SYMBOL(rte_service_map_lcore_set)
int32_t
rte_service_map_lcore_set(uint32_t id, uint32_t lcore, uint32_t enabled)
{
	uint32_t on = enabled > 0;
	rte_eal_trace_service_map_lcore(id, lcore, enabled);
	return service_update(id, lcore, &on, 0);
}

RTE_EXPORT_SYMBOL(rte_service_map_lcore_get)
int32_t
rte_service_map_lcore_get(uint32_t id, uint32_t lcore)
{
	uint32_t enabled;
	int ret = service_update(id, lcore, 0, &enabled);
	if (ret == 0)
		return enabled;
	return ret;
}

static void
set_lcore_state(uint32_t lcore, int32_t state)
{
	/* mark core state in hugepage backed config */
	struct rte_config *cfg = rte_eal_get_configuration();
	struct core_state *cs =	RTE_LCORE_VAR_LCORE(lcore, lcore_states);
	cfg->lcore_role[lcore] = state;

	/* mark state in process local lcore_config */
	lcore_config[lcore].core_role = state;

	/* update per-lcore optimized state tracking */
	cs->is_service_core = (state == RTE_LCORE_ROLE_SERVICE);

	rte_eal_trace_service_lcore_state_change(lcore, state);
}

static void
service_lcore_unmap_all(struct core_state *cs)
{
	RTE_BITSET_DECLARE(mapped, RTE_SERVICE_NUM_MAX);
	ssize_t id;

	/* Application lcores can hold temporary mappings during a reset. */
	service_mappings_load(cs, mapped);
	RTE_BITSET_FOREACH_SET(id, mapped, RTE_SERVICE_NUM_MAX) {
		rte_bitset_atomic_clear(cs->mapped_services, id, rte_memory_order_seq_cst);
		rte_atomic_fetch_sub_explicit(&rte_services[id].num_mapped_cores, 1,
				rte_memory_order_relaxed);
	}
}

RTE_EXPORT_SYMBOL(rte_service_lcore_reset_all)
int32_t
rte_service_lcore_reset_all(void)
{
	/* loop over cores, reset all mapped services */
	uint32_t i;
	for (i = 0; i < RTE_MAX_LCORE; i++) {
		struct core_state *cs =	RTE_LCORE_VAR_LCORE(i, lcore_states);

		if (cs->is_service_core) {
			service_lcore_unmap_all(cs);
			set_lcore_state(i, RTE_LCORE_ROLE_RTE);
			/* runstate act as guard variable Use
			 * store-release memory order here to synchronize
			 * with load-acquire in runstate read functions.
			 */
			rte_atomic_store_explicit(&cs->runstate,
				RUNSTATE_STOPPED, rte_memory_order_release);
		}
	}
	return 0;
}

RTE_EXPORT_SYMBOL(rte_service_lcore_add)
int32_t
rte_service_lcore_add(uint32_t lcore)
{
	if (lcore >= RTE_MAX_LCORE)
		return -EINVAL;

	struct core_state *cs =	RTE_LCORE_VAR_LCORE(lcore, lcore_states);
	if (cs->is_service_core)
		return -EALREADY;
	if (lcore == rte_get_main_lcore() || rte_lcore_is_enabled(lcore) == 0)
		return -EINVAL;
	if (rte_eal_get_lcore_state(lcore) != WAIT)
		return -EBUSY;

	set_lcore_state(lcore, RTE_LCORE_ROLE_SERVICE);

	/* ensure that after adding a core the mask and state are defaults */
	rte_bitset_clear_all(cs->mapped_services, RTE_SERVICE_NUM_MAX);
	/* Use store-release memory order here to synchronize with
	 * load-acquire in runstate read functions.
	 */
	rte_atomic_store_explicit(&cs->runstate, RUNSTATE_STOPPED,
		rte_memory_order_release);

	return 0;
}

RTE_EXPORT_SYMBOL(rte_service_lcore_del)
int32_t
rte_service_lcore_del(uint32_t lcore)
{
	if (lcore >= RTE_MAX_LCORE)
		return -EINVAL;

	struct core_state *cs =	RTE_LCORE_VAR_LCORE(lcore, lcore_states);
	if (!cs->is_service_core)
		return -EINVAL;

	/* runstate act as the guard variable. Use load-acquire
	 * memory order here to synchronize with store-release
	 * in runstate update functions.
	 */
	if (rte_atomic_load_explicit(&cs->runstate, rte_memory_order_acquire) !=
			RUNSTATE_STOPPED)
		return -EBUSY;

	service_lcore_unmap_all(cs);
	set_lcore_state(lcore, RTE_LCORE_ROLE_RTE);

	return 0;
}

RTE_EXPORT_SYMBOL(rte_service_lcore_start)
int32_t
rte_service_lcore_start(uint32_t lcore)
{
	int ret;

	if (lcore >= RTE_MAX_LCORE)
		return -EINVAL;

	struct core_state *cs =	RTE_LCORE_VAR_LCORE(lcore, lcore_states);
	if (!cs->is_service_core)
		return -EINVAL;

	/* runstate act as the guard variable. Use load-acquire
	 * memory order here to synchronize with store-release
	 * in runstate update functions.
	 */
	if (rte_atomic_load_explicit(&cs->runstate, rte_memory_order_acquire) ==
			RUNSTATE_RUNNING)
		return -EALREADY;

	/* A cancelled launch can still be awaiting its acknowledgment. */
	ret = eal_thread_check_worker(lcore);
	if (ret != 0)
		return ret;

	/* The poll loop must see RUNNING as soon as its callback starts. */
	rte_atomic_store_explicit(&cs->runstate, RUNSTATE_RUNNING, rte_memory_order_release);
	ret = rte_eal_remote_launch(service_runner_func, NULL, lcore);
	if (ret != 0)
		rte_atomic_store_explicit(&cs->runstate, RUNSTATE_STOPPED,
				rte_memory_order_release);
	else
		rte_eal_trace_service_lcore_start(lcore);
	return ret;
}

RTE_EXPORT_SYMBOL(rte_service_lcore_stop)
int32_t
rte_service_lcore_stop(uint32_t lcore)
{
	if (lcore >= RTE_MAX_LCORE)
		return -EINVAL;

	struct core_state *cs = RTE_LCORE_VAR_LCORE(lcore, lcore_states);

	/* runstate act as the guard variable. Use load-acquire
	 * memory order here to synchronize with store-release
	 * in runstate update functions.
	 */
	if (rte_atomic_load_explicit(&cs->runstate, rte_memory_order_acquire) ==
			RUNSTATE_STOPPED)
		return -EALREADY;

	uint32_t i;

	for (i = 0; i < RTE_SERVICE_NUM_MAX; i++) {
		bool enabled = rte_bitset_atomic_test(cs->mapped_services, i,
				rte_memory_order_relaxed);
		bool service_running = rte_service_runstate_get(i);
		bool only_core = (1 ==
			rte_atomic_load_explicit(&rte_services[i].num_mapped_cores,
				rte_memory_order_relaxed));

		/* if the core is mapped, and the service is running, and this
		 * is the only core that is mapped, the service would cease to
		 * run if this core stopped, so fail instead.
		 */
		if (enabled && service_running && only_core)
			return -EBUSY;
	}

	service_lcore_set_stopped(lcore);
	return 0;
}

static uint64_t
lcore_attr_get_loops(unsigned int lcore)
{
	struct core_state *cs =	RTE_LCORE_VAR_LCORE(lcore, lcore_states);
	uint64_t base = rte_atomic_load_explicit(&cs->loops_at_reset, rte_memory_order_acquire);

	return rte_atomic_load_explicit(&cs->loops, rte_memory_order_relaxed) - base;
}

static uint64_t
lcore_attr_get_cycles(unsigned int lcore)
{
	struct core_state *cs =	RTE_LCORE_VAR_LCORE(lcore, lcore_states);

	return rte_atomic_load_explicit(&cs->cycles, rte_memory_order_relaxed);
}

static uint64_t
lcore_attr_get_service_calls(uint32_t service_id, unsigned int lcore)
{
	struct core_state *cs =	RTE_LCORE_VAR_LCORE(lcore, lcore_states);

	return rte_atomic_load_explicit(&cs->service_stats[service_id].calls,
		rte_memory_order_relaxed);
}

static uint64_t
lcore_attr_get_service_idle_calls(uint32_t service_id, unsigned int lcore)
{
	struct core_state *cs =	RTE_LCORE_VAR_LCORE(lcore, lcore_states);

	return rte_atomic_load_explicit(&cs->service_stats[service_id].idle_calls,
		rte_memory_order_relaxed);
}

static uint64_t
lcore_attr_get_service_error_calls(uint32_t service_id, unsigned int lcore)
{
	struct core_state *cs =	RTE_LCORE_VAR_LCORE(lcore, lcore_states);

	return rte_atomic_load_explicit(&cs->service_stats[service_id].error_calls,
		rte_memory_order_relaxed);
}

static uint64_t
lcore_attr_get_service_cycles(uint32_t service_id, unsigned int lcore)
{
	struct core_state *cs =	RTE_LCORE_VAR_LCORE(lcore, lcore_states);

	return rte_atomic_load_explicit(&cs->service_stats[service_id].cycles,
		rte_memory_order_relaxed);
}

typedef uint64_t (*lcore_attr_get_fun)(uint32_t service_id,
				       unsigned int lcore);

static uint64_t
attr_get(uint32_t id, lcore_attr_get_fun lcore_attr_get)
{
	unsigned int lcore;
	uint64_t sum = 0;

	/* Application lcores and former service lcores also contribute. */
	for (lcore = 0; lcore < RTE_MAX_LCORE; lcore++)
		sum += lcore_attr_get(id, lcore);

	return sum;
}

static uint64_t
attr_get_service_calls(uint32_t service_id)
{
	return attr_get(service_id, lcore_attr_get_service_calls);
}

static uint64_t
attr_get_service_idle_calls(uint32_t service_id)
{
	return attr_get(service_id, lcore_attr_get_service_idle_calls);
}

static uint64_t
attr_get_service_error_calls(uint32_t service_id)
{
	return attr_get(service_id, lcore_attr_get_service_error_calls);
}

static uint64_t
attr_get_service_cycles(uint32_t service_id)
{
	return attr_get(service_id, lcore_attr_get_service_cycles);
}

RTE_EXPORT_SYMBOL(rte_service_attr_get)
int32_t
rte_service_attr_get(uint32_t id, uint32_t attr_id, uint64_t *attr_value)
{
	if (!service_valid(id))
		return -EINVAL;

	if (!attr_value)
		return -EINVAL;

	switch (attr_id) {
	case RTE_SERVICE_ATTR_CALL_COUNT:
		*attr_value = attr_get_service_calls(id);
		return 0;
	case RTE_SERVICE_ATTR_IDLE_CALL_COUNT:
		*attr_value = attr_get_service_idle_calls(id);
		return 0;
	case RTE_SERVICE_ATTR_ERROR_CALL_COUNT:
		*attr_value = attr_get_service_error_calls(id);
		return 0;
	case RTE_SERVICE_ATTR_CYCLES:
		*attr_value = attr_get_service_cycles(id);
		return 0;
	default:
		return -EINVAL;
	}
}

RTE_EXPORT_SYMBOL(rte_service_lcore_attr_get)
int32_t
rte_service_lcore_attr_get(uint32_t lcore, uint32_t attr_id,
			   uint64_t *attr_value)
{
	struct core_state *cs =	RTE_LCORE_VAR_LCORE(lcore, lcore_states);

	if (lcore >= RTE_MAX_LCORE || !attr_value)
		return -EINVAL;

	if (!cs->is_service_core)
		return -ENOTSUP;

	switch (attr_id) {
	case RTE_SERVICE_LCORE_ATTR_LOOPS:
		*attr_value = lcore_attr_get_loops(lcore);
		return 0;
	case RTE_SERVICE_LCORE_ATTR_CYCLES:
		*attr_value = lcore_attr_get_cycles(lcore);
		return 0;
	default:
		return -EINVAL;
	}
}

RTE_EXPORT_SYMBOL(rte_service_attr_reset_all)
int32_t
rte_service_attr_reset_all(uint32_t id)
{
	unsigned int lcore;

	if (!service_valid(id))
		return -EINVAL;

	for (lcore = 0; lcore < RTE_MAX_LCORE; lcore++) {
		struct core_state *cs =
			RTE_LCORE_VAR_LCORE(lcore, lcore_states);

		service_stats_reset(&cs->service_stats[id]);
	}

	return 0;
}

RTE_EXPORT_SYMBOL(rte_service_lcore_attr_reset_all)
int32_t
rte_service_lcore_attr_reset_all(uint32_t lcore)
{
	struct core_state *cs =	RTE_LCORE_VAR_LCORE(lcore, lcore_states);

	if (lcore >= RTE_MAX_LCORE)
		return -EINVAL;

	if (!cs->is_service_core)
		return -ENOTSUP;

	/* Publish a baseline so even an idle polling loop needs no atomic add. */
	uint64_t loops = rte_atomic_load_explicit(&cs->loops, rte_memory_order_relaxed);

	rte_atomic_store_explicit(&cs->loops_at_reset, loops, rte_memory_order_release);
	rte_atomic_store_explicit(&cs->cycles, 0, rte_memory_order_relaxed);

	return 0;
}

static void
service_dump_one(FILE *f, uint32_t id)
{
	struct rte_service_spec_impl *s;
	uint64_t service_calls;
	uint64_t service_cycles;

	service_calls = attr_get_service_calls(id);
	service_cycles = attr_get_service_cycles(id);

	s = service_get(id);

	fprintf(f, "  %s: stats %d\tcalls %"PRIu64"\tcycles %"
		PRIu64"\tavg: %"PRIu64"\n",
		s->spec.name, service_stats_enabled(s), service_calls,
		service_cycles, service_calls == 0 ? 0 : service_cycles / service_calls);
}

static void
service_dump_calls_per_lcore(FILE *f, uint32_t lcore)
{
	uint32_t i;

	fprintf(f, "%02d\t", lcore);
	for (i = 0; i < RTE_SERVICE_NUM_MAX; i++) {
		if (!service_registered(i))
			continue;
		fprintf(f, "%"PRIu64"\t", lcore_attr_get_service_calls(i, lcore));
	}
	fprintf(f, "\n");
}

RTE_EXPORT_SYMBOL(rte_service_dump)
int32_t
rte_service_dump(FILE *f, uint32_t id)
{
	uint32_t i;
	int print_one = (id != UINT32_MAX);

	/* print only the specified service */
	if (print_one) {
		struct rte_service_spec_impl *s;
		SERVICE_VALID_GET_OR_ERR_RET(id, s, -EINVAL);
		fprintf(f, "Service %s Summary\n", s->spec.name);
		service_dump_one(f, id);
		return 0;
	}

	/* print all services, as UINT32_MAX was passed as id */
	fprintf(f, "Services Summary\n");
	for (i = 0; i < RTE_SERVICE_NUM_MAX; i++) {
		if (!service_registered(i))
			continue;
		service_dump_one(f, i);
	}

	fprintf(f, "Service Cores Summary\n");
	for (i = 0; i < RTE_MAX_LCORE; i++) {
		if (lcore_config[i].core_role != RTE_LCORE_ROLE_SERVICE)
			continue;

		service_dump_calls_per_lcore(f, i);
	}

	return 0;
}
