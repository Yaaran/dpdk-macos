/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright(c) 2017 Intel Corporation
 */

#include <rte_common.h>
#include <rte_cycles.h>
#include <rte_hexdump.h>
#include <rte_malloc.h>
#include <rte_mbuf.h>
#include <rte_memcpy.h>
#include <rte_pause.h>
#include <rte_random.h>
#include <rte_stdatomic.h>

#include <rte_service.h>
#include <rte_service_component.h>

#include "test.h"

/* used as the service core ID */
static uint32_t slcore_id;
static unsigned int worker_count;
/* track service call count */
static RTE_ATOMIC(uint64_t) service_calls;
static RTE_ATOMIC(uint64_t) service_idle_calls;
static RTE_ATOMIC(uint64_t) service_error_calls;

#define SERVICE_DELAY 1
#define TIMEOUT_MS 1000

#define DUMMY_SERVICE_NAME "dummy_service"
#define MT_SAFE_SERVICE_NAME "mt_safe_service"

static int
testsuite_setup(void)
{
	unsigned int lcore;

	worker_count = 0;
	RTE_LCORE_FOREACH_WORKER(lcore)
		worker_count++;
	slcore_id = rte_get_next_lcore(/* start core */ -1,
				       /* skip main */ 1,
				       /* wrap */ 0);

	return TEST_SUCCESS;
}

static int32_t dummy_cb(void *args)
{
	RTE_SET_USED(args);
	int32_t rc;

	rte_atomic_fetch_add_explicit(&service_calls, 1, rte_memory_order_relaxed);

	switch (rte_rand_max(3)) {
	case 0:
		rc = 0;
		break;
	case 1:
		rte_atomic_fetch_add_explicit(&service_idle_calls, 1, rte_memory_order_relaxed);
		rc = -EAGAIN;
		break;
	default:
		rte_atomic_fetch_add_explicit(&service_error_calls, 1, rte_memory_order_relaxed);
		rc = -ENOENT;
		break;
	}

	rte_delay_ms(SERVICE_DELAY);

	return rc;
}

struct service_test_params {
	RTE_ATOMIC(uint32_t) lock;
	RTE_ATOMIC(bool) passed;
};

static int32_t dummy_mt_unsafe_cb(void *args)
{
	/* Before running the test, the initialization has set passed to true.
	 * If the CAS in service-cores is working correctly, the code here
	 * should never fail to take the lock. If the lock *is* taken, fail the
	 * test, because two threads are concurrently in a non-MT safe callback.
	 */
	struct service_test_params *params = args;
	uint32_t exp = 0;
	bool lock_taken = rte_atomic_compare_exchange_strong_explicit(&params->lock, &exp, 1,
					rte_memory_order_relaxed, rte_memory_order_relaxed);
	if (lock_taken) {
		/* delay with the lock held */
		rte_delay_ms(250);
		rte_atomic_store_explicit(&params->lock, 0, rte_memory_order_relaxed);
	} else {
		/* 2nd thread will fail to take lock, so clear pass flag */
		rte_atomic_store_explicit(&params->passed, false, rte_memory_order_relaxed);
	}

	return 0;
}


static int32_t dummy_mt_safe_cb(void *args)
{
	/* Atomic checks to ensure MT safe services allow > 1 thread to
	 * concurrently run the callback. The concept is as follows;
	 * 1) if lock is available, take the lock then delay
	 * 2) if first lock is taken, and a thread arrives in the CB, we know
	 *    that 2 threads are running the callback at the same time: MT safe
	 */
	struct service_test_params *params = args;
	uint32_t exp = 0;
	bool lock_taken = rte_atomic_compare_exchange_strong_explicit(&params->lock, &exp, 1,
					rte_memory_order_relaxed, rte_memory_order_relaxed);
	if (lock_taken) {
		/* delay with the lock held */
		rte_delay_ms(250);
		rte_atomic_store_explicit(&params->lock, 0, rte_memory_order_relaxed);
	} else {
		/* 2nd thread will fail to take lock, so set pass flag */
		rte_atomic_store_explicit(&params->passed, true, rte_memory_order_relaxed);
	}

	return 0;
}

/* unregister all services */
static int
unregister_all(void)
{
	uint32_t i;

	TEST_ASSERT_EQUAL(-EINVAL, rte_service_component_unregister(1000),
			"Unregistered invalid service id");

	rte_service_lcore_reset_all();
	rte_eal_mp_wait_lcore();

	uint32_t c = rte_service_get_count();
	for (i = 0; i < c; i++) {
		TEST_ASSERT_SUCCESS(rte_service_runstate_set(i, 0), "Cannot stop service");
		TEST_ASSERT_EQUAL(0, rte_service_component_unregister(i),
				"Error unregistering a valid service");
	}

	rte_atomic_store_explicit(&service_calls, 0, rte_memory_order_relaxed);
	rte_atomic_store_explicit(&service_idle_calls, 0, rte_memory_order_relaxed);
	rte_atomic_store_explicit(&service_error_calls, 0, rte_memory_order_relaxed);

	return TEST_SUCCESS;
}

static void
testsuite_teardown(void)
{
	unregister_all();
}

/* Wait until service lcore not active, or for TIMEOUT_MS */
static void
wait_slcore_inactive(uint32_t slcore_id)
{
	int i;

	for (i = 0; rte_service_lcore_may_be_active(slcore_id) == 1 &&
			i < TIMEOUT_MS; i++)
		rte_delay_ms(1);
}

/* register a single dummy service */
static int
dummy_register(void)
{
	/* make sure there are no remains from previous tests */
	unregister_all();

	struct rte_service_spec service;
	memset(&service, 0, sizeof(struct rte_service_spec));

	TEST_ASSERT_EQUAL(-EINVAL,
			rte_service_component_register(&service, NULL),
			"Invalid callback");
	service.callback = dummy_cb;

	TEST_ASSERT_EQUAL(-EINVAL,
			rte_service_component_register(&service, NULL),
			"Invalid name");
	snprintf(service.name, sizeof(service.name), DUMMY_SERVICE_NAME);

	uint32_t id;
	TEST_ASSERT_EQUAL(0, rte_service_component_register(&service, &id),
			"Failed to register valid service");

	rte_service_component_runstate_set(id, 1);

	return TEST_SUCCESS;
}

static int
dummy_register_worker(void)
{
	if (worker_count == 0)
		return TEST_SKIPPED;
	return dummy_register();
}

/* verify get_by_name() service lookup */
static int
service_get_by_name(void)
{
	unregister_all();

	uint32_t sid;
	TEST_ASSERT_EQUAL(-ENODEV,
			rte_service_get_by_name(DUMMY_SERVICE_NAME, &sid),
			"get by name with invalid name should return -ENODEV");
	TEST_ASSERT_EQUAL(-EINVAL,
			rte_service_get_by_name(DUMMY_SERVICE_NAME, 0x0),
			"get by name with NULL ptr should return -ENODEV");

	/* register service */
	struct rte_service_spec service;
	memset(&service, 0, sizeof(struct rte_service_spec));
	TEST_ASSERT_EQUAL(-EINVAL,
			rte_service_component_register(&service, NULL),
			"Invalid callback");
	service.callback = dummy_cb;
	TEST_ASSERT_EQUAL(-EINVAL,
			rte_service_component_register(&service, NULL),
			"Invalid name");
	snprintf(service.name, sizeof(service.name), DUMMY_SERVICE_NAME);
	TEST_ASSERT_EQUAL(0, rte_service_component_register(&service, NULL),
			"Failed to register valid service");

	/* we unregistered all service, now registering 1, should be id 0 */
	uint32_t service_id_as_expected = 0;
	TEST_ASSERT_EQUAL(0, rte_service_get_by_name(DUMMY_SERVICE_NAME, &sid),
			"Service get_by_name should return 0 on valid inputs");
	TEST_ASSERT_EQUAL(service_id_as_expected, sid,
			"Service get_by_name should equal expected id");

	unregister_all();

	/* ensure after unregister, get_by_name returns NULL */
	TEST_ASSERT_EQUAL(-ENODEV,
			rte_service_get_by_name(DUMMY_SERVICE_NAME, &sid),
			"get by name should return -ENODEV after unregister");

	return TEST_SUCCESS;
}

/* verify probe of capabilities */
static int
service_probe_capability(void)
{
	unregister_all();

	struct rte_service_spec service;
	memset(&service, 0, sizeof(struct rte_service_spec));
	service.callback = dummy_cb;
	snprintf(service.name, sizeof(service.name), DUMMY_SERVICE_NAME);
	service.capabilities |= RTE_SERVICE_CAP_MT_SAFE;
	TEST_ASSERT_EQUAL(0, rte_service_component_register(&service, NULL),
			"Register of MT SAFE service failed");

	/* verify flag is enabled */
	const uint32_t sid = 0;
	int32_t mt = rte_service_probe_capability(sid, RTE_SERVICE_CAP_MT_SAFE);
	TEST_ASSERT_EQUAL(1, mt, "MT SAFE capability flag not set.");


	unregister_all();

	memset(&service, 0, sizeof(struct rte_service_spec));
	service.callback = dummy_cb;
	snprintf(service.name, sizeof(service.name), DUMMY_SERVICE_NAME);
	TEST_ASSERT_EQUAL(0, rte_service_component_register(&service, NULL),
			"Register of non-MT safe service failed");

	/* verify flag is enabled */
	mt = rte_service_probe_capability(sid, RTE_SERVICE_CAP_MT_SAFE);
	TEST_ASSERT_EQUAL(0, mt, "MT SAFE cap flag set on non MT SAFE service");

	return unregister_all();
}

/* verify the service name */
static int
service_name(void)
{
	const char *name = rte_service_get_name(0);
	int equal = strcmp(name, DUMMY_SERVICE_NAME);
	TEST_ASSERT_EQUAL(0, equal, "Error: Service name not correct");

	return unregister_all();
}

/* verify service attr get */
static int
service_attr_get(void)
{
	/* ensure all services unregistered so cycle counts are zero */
	unregister_all();

	struct rte_service_spec service;
	memset(&service, 0, sizeof(struct rte_service_spec));
	service.callback = dummy_cb;
	snprintf(service.name, sizeof(service.name), DUMMY_SERVICE_NAME);
	service.capabilities |= RTE_SERVICE_CAP_MT_SAFE;
	uint32_t id;
	TEST_ASSERT_EQUAL(0, rte_service_component_register(&service, &id),
			"Register of  service failed");
	rte_service_component_runstate_set(id, 1);
	TEST_ASSERT_EQUAL(0, rte_service_runstate_set(id, 1),
			"Error: Service start returned non-zero");
	rte_service_set_stats_enable(id, 1);

	uint32_t attr_id = UINT32_MAX;
	uint64_t attr_value = 0xdead;
	/* check error return values */
	TEST_ASSERT_EQUAL(-EINVAL, rte_service_attr_get(id, attr_id,
							&attr_value),
			"Invalid attr_id didn't return -EINVAL");

	attr_id = RTE_SERVICE_ATTR_CYCLES;
	TEST_ASSERT_EQUAL(-EINVAL, rte_service_attr_get(UINT32_MAX, attr_id,
							&attr_value),
			"Invalid service id didn't return -EINVAL");

	TEST_ASSERT_EQUAL(-EINVAL, rte_service_attr_get(id, attr_id, NULL),
			"Invalid attr_value pointer id didn't return -EINVAL");

	/* check correct (zero) return value and correct value (zero) */
	TEST_ASSERT_EQUAL(0, rte_service_attr_get(id, attr_id, &attr_value),
			"Valid attr_get() call didn't return success");
	TEST_ASSERT_EQUAL(0, attr_value,
			"attr_get() call didn't set correct cycles (zero)");
	/* check correct call counts */
	const int attr_calls = RTE_SERVICE_ATTR_CALL_COUNT;
	TEST_ASSERT_EQUAL(0, rte_service_attr_get(id, attr_calls, &attr_value),
			"Valid attr_get() call didn't return success");
	TEST_ASSERT_EQUAL(0, attr_value, "Call count was not zero");
	const int attr_idle_calls = RTE_SERVICE_ATTR_IDLE_CALL_COUNT;
	TEST_ASSERT_EQUAL(0, rte_service_attr_get(id, attr_idle_calls, &attr_value),
			"Valid attr_get() call didn't return success");
	TEST_ASSERT_EQUAL(0, attr_value, "Idle call count was not zero");
	const int attr_error_calls = RTE_SERVICE_ATTR_ERROR_CALL_COUNT;
	TEST_ASSERT_EQUAL(0, rte_service_attr_get(id, attr_error_calls, &attr_value),
			"Valid attr_get() call didn't return success");
	TEST_ASSERT_EQUAL(0, attr_value, "Error call count was not zero");

	/* Call service to increment cycle count */
	TEST_ASSERT_EQUAL(0, rte_service_lcore_add(slcore_id),
			"Service core add did not return zero");
	TEST_ASSERT_EQUAL(0, rte_service_map_lcore_set(id, slcore_id, 1),
			"Enabling valid service and core failed");
	TEST_ASSERT_EQUAL(0, rte_service_lcore_start(slcore_id),
			"Starting service core failed");

	/* wait for the service lcore to run */
	rte_delay_ms(200);

	TEST_ASSERT_EQUAL(0, rte_service_attr_get(id, attr_id, &attr_value),
			"Valid attr_get() call didn't return success");
	int cycles_gt_zero = attr_value > 0;
	TEST_ASSERT_EQUAL(1, cycles_gt_zero,
			"attr_get() failed to get cycles (expected > zero)");

	TEST_ASSERT_EQUAL(0, rte_service_map_lcore_set(id, slcore_id, 0),
			"Disabling valid service and core failed");
	TEST_ASSERT_EQUAL(0, rte_service_lcore_stop(slcore_id),
			"Failed to stop service lcore");

	wait_slcore_inactive(slcore_id);

	TEST_ASSERT_EQUAL(0, rte_service_lcore_may_be_active(slcore_id),
			  "Service lcore not stopped after waiting.");

	TEST_ASSERT_EQUAL(0, rte_service_attr_get(id, attr_calls, &attr_value),
			"Valid attr_get() call didn't return success");
	TEST_ASSERT_EQUAL(rte_atomic_load_explicit(&service_calls, rte_memory_order_relaxed),
			attr_value, "Unexpected call count");
	TEST_ASSERT_EQUAL(0, rte_service_attr_get(id, attr_idle_calls, &attr_value),
			"Valid attr_get() call didn't return success");
	TEST_ASSERT_EQUAL(rte_atomic_load_explicit(&service_idle_calls, rte_memory_order_relaxed),
			attr_value, "Unexpected idle call count");
	TEST_ASSERT_EQUAL(0, rte_service_attr_get(id, attr_error_calls, &attr_value),
			"Valid attr_get() call didn't return success");
	TEST_ASSERT_EQUAL(rte_atomic_load_explicit(&service_error_calls, rte_memory_order_relaxed),
			attr_value, "Unexpected error call count");

	TEST_ASSERT_EQUAL(0, rte_service_attr_reset_all(id),
			"Valid attr_reset_all() return success");

	TEST_ASSERT_EQUAL(0, rte_service_attr_get(id, attr_id, &attr_value),
			"Valid attr_get() call didn't return success");
	TEST_ASSERT_EQUAL(0, attr_value,
			"attr_get() call didn't set correct cycles (zero)");
	/* ensure call counts are zero */
	TEST_ASSERT_EQUAL(0, rte_service_attr_get(id, attr_calls, &attr_value),
			"Valid attr_get() call didn't return success");
	TEST_ASSERT_EQUAL(0, attr_value, "Call count was not reset");
	TEST_ASSERT_EQUAL(0, rte_service_attr_get(id, attr_idle_calls, &attr_value),
			"Valid attr_get() call didn't return success");
	TEST_ASSERT_EQUAL(0, attr_value, "Idle call count was not reset");
	TEST_ASSERT_EQUAL(0, rte_service_attr_get(id, attr_error_calls, &attr_value),
			"Valid attr_get() call didn't return success");
	TEST_ASSERT_EQUAL(0, attr_value, "Error call count was not reset");

	return unregister_all();
}

/* verify service lcore attr get */
static int
service_lcore_attr_get(void)
{
	/* ensure all services unregistered so cycle counts are zero */
	unregister_all();

	struct rte_service_spec service;
	memset(&service, 0, sizeof(struct rte_service_spec));
	service.callback = dummy_cb;
	snprintf(service.name, sizeof(service.name), DUMMY_SERVICE_NAME);
	service.capabilities |= RTE_SERVICE_CAP_MT_SAFE;
	uint32_t id;
	TEST_ASSERT_EQUAL(0, rte_service_component_register(&service, &id),
			"Register of  service failed");
	rte_service_component_runstate_set(id, 1);
	TEST_ASSERT_EQUAL(0, rte_service_runstate_set(id, 1),
			"Error: Service start returned non-zero");
	rte_service_set_stats_enable(id, 1);

	uint64_t lcore_attr_value = 0xdead;
	uint32_t lcore_attr_id = UINT32_MAX;

	/* check error return values */
	TEST_ASSERT_EQUAL(-EINVAL, rte_service_lcore_attr_get(UINT32_MAX,
			lcore_attr_id, &lcore_attr_value),
			"Invalid lcore_id didn't return -EINVAL");
	TEST_ASSERT_EQUAL(-ENOTSUP, rte_service_lcore_attr_get(rte_lcore_id(),
			lcore_attr_id, &lcore_attr_value),
			"Non-service core didn't return -ENOTSUP");

	/* Start service core to increment loop count */
	TEST_ASSERT_EQUAL(0, rte_service_lcore_add(slcore_id),
			"Service core add did not return zero");
	TEST_ASSERT_EQUAL(0, rte_service_map_lcore_set(id, slcore_id, 1),
			"Enabling valid service and core failed");
	/* Ensure service is not active before starting */
	TEST_ASSERT_EQUAL(0, rte_service_lcore_may_be_active(slcore_id),
			"Not-active service core reported as active");
	TEST_ASSERT_EQUAL(0, rte_service_lcore_start(slcore_id),
			"Starting service core failed");

	/* wait for the service lcore to run */
	rte_delay_ms(200);

	lcore_attr_id = RTE_SERVICE_LCORE_ATTR_LOOPS;
	TEST_ASSERT_EQUAL(0, rte_service_lcore_attr_get(slcore_id,
			lcore_attr_id, &lcore_attr_value),
			"Valid lcore_attr_get() call didn't return success");
	int loops_gt_zero = lcore_attr_value > 0;
	TEST_ASSERT_EQUAL(1, loops_gt_zero,
			"lcore_attr_get() failed to get loops "
			"(expected > zero)");

	lcore_attr_id = 42; /* invalid lcore attr id */
	TEST_ASSERT_EQUAL(-EINVAL, rte_service_lcore_attr_get(slcore_id,
			lcore_attr_id, &lcore_attr_value),
			"Invalid lcore attr didn't return -EINVAL");

	/* Ensure service is active */
	TEST_ASSERT_EQUAL(1, rte_service_lcore_may_be_active(slcore_id),
			"Active service core reported as not-active");

	TEST_ASSERT_EQUAL(0, rte_service_map_lcore_set(id, slcore_id, 0),
			"Disabling valid service and core failed");
	TEST_ASSERT_EQUAL(0, rte_service_lcore_stop(slcore_id),
			"Failed to stop service lcore");

	wait_slcore_inactive(slcore_id);

	TEST_ASSERT_EQUAL(0, rte_service_lcore_may_be_active(slcore_id),
			  "Service lcore not stopped after waiting.");

	TEST_ASSERT_SUCCESS(rte_service_lcore_attr_get(slcore_id, RTE_SERVICE_LCORE_ATTR_CYCLES,
			&lcore_attr_value), "Cannot read service lcore cycles");
	TEST_ASSERT(lcore_attr_value > 0, "Expected service lcore cycles before reset");
	TEST_ASSERT_EQUAL(0, rte_service_lcore_attr_reset_all(slcore_id),
			  "Valid lcore_attr_reset_all() didn't return success");
	TEST_ASSERT_SUCCESS(rte_service_lcore_attr_get(slcore_id, RTE_SERVICE_LCORE_ATTR_CYCLES,
			&lcore_attr_value), "Cannot read service lcore cycles after reset");
	TEST_ASSERT_EQUAL(lcore_attr_value, 0, "Service lcore cycles were not reset");

	lcore_attr_id = RTE_SERVICE_LCORE_ATTR_LOOPS;
	TEST_ASSERT_EQUAL(0, rte_service_lcore_attr_get(slcore_id,
			lcore_attr_id, &lcore_attr_value),
			"Valid lcore_attr_get() call didn't return success");
	TEST_ASSERT_EQUAL(0, lcore_attr_value,
			"lcore_attr_get() didn't get correct loop count "
			"(zero)");

	/* Restart an empty polling loop and reset its counter while running. */
	rte_eal_wait_lcore(slcore_id);
	TEST_ASSERT_SUCCESS(rte_service_lcore_start(slcore_id), "Cannot restart service lcore");
	TEST_ASSERT_SUCCESS(rte_service_lcore_attr_reset_all(slcore_id), "Cannot reset live lcore");
	for (int i = 0; i < TIMEOUT_MS; i++) {
		TEST_ASSERT_SUCCESS(rte_service_lcore_attr_get(slcore_id, lcore_attr_id,
				&lcore_attr_value), "Cannot read loop count");
		if (lcore_attr_value != 0)
			break;
		rte_delay_ms(1);
	}
	TEST_ASSERT_SUCCESS(rte_service_lcore_stop(slcore_id), "Cannot stop service lcore");
	rte_eal_wait_lcore(slcore_id);
	TEST_ASSERT(lcore_attr_value != 0, "Loop count did not advance after reset");

	const uint32_t attrs[] = {
		RTE_SERVICE_ATTR_CALL_COUNT, RTE_SERVICE_ATTR_IDLE_CALL_COUNT,
		RTE_SERVICE_ATTR_ERROR_CALL_COUNT, RTE_SERVICE_ATTR_CYCLES,
	};
	uint32_t replacement;

	TEST_ASSERT_SUCCESS(rte_service_attr_get(id, RTE_SERVICE_ATTR_CALL_COUNT,
			&lcore_attr_value), "Cannot read call count");
	TEST_ASSERT(lcore_attr_value > 0, "Expected service calls before unregister");
	uint64_t calls = lcore_attr_value;

	TEST_ASSERT_SUCCESS(rte_service_lcore_del(slcore_id), "Cannot remove service lcore");
	TEST_ASSERT_SUCCESS(rte_service_attr_get(id, RTE_SERVICE_ATTR_CALL_COUNT,
			&lcore_attr_value), "Cannot read calls after removing lcore");
	TEST_ASSERT_EQUAL(lcore_attr_value, calls, "Removing lcore changed service statistics");
	TEST_ASSERT_SUCCESS(rte_service_runstate_set(id, 0), "Cannot stop service");
	TEST_ASSERT_SUCCESS(rte_service_component_unregister(id), "Cannot unregister service");
	TEST_ASSERT_SUCCESS(rte_service_component_register(&service, &replacement),
			"Cannot register replacement");
	TEST_ASSERT_EQUAL(replacement, id, "Did not reuse service ID");
	for (unsigned int i = 0; i < RTE_DIM(attrs); i++) {
		TEST_ASSERT_SUCCESS(rte_service_attr_get(replacement, attrs[i], &lcore_attr_value),
				"Cannot read replacement attribute %u", attrs[i]);
		TEST_ASSERT_EQUAL(lcore_attr_value, 0, "Inherited attribute %u", attrs[i]);
	}

	return unregister_all();
}

static int
service_invalid_id(void)
{
	const uint32_t ids[] = {0, UINT32_MAX};

	TEST_ASSERT_SUCCESS(rte_service_component_unregister(0), "Cannot unregister service");
	for (unsigned int i = 0; i < RTE_DIM(ids); i++) {
		TEST_ASSERT_EQUAL(rte_service_set_stats_enable(ids[i], 1), -EINVAL,
				"Enabled statistics for invalid service %u", ids[i]);
		TEST_ASSERT_EQUAL(rte_service_set_runstate_mapped_check(ids[i], 0), -EINVAL,
				"Disabled mapping check for invalid service %u", ids[i]);
	}
	return TEST_SUCCESS;
}

/* verify service dump */
static int
service_dump(void)
{
	const uint32_t sid = 0;
	rte_service_set_stats_enable(sid, 1);
	rte_service_dump(stdout, 0);
	rte_service_set_stats_enable(sid, 0);
	rte_service_dump(stdout, 0);
	return unregister_all();
}

/* start and stop a service */
static int
service_start_stop(void)
{
	const uint32_t sid = 0;

	/* runstate_get() returns if service is running and slcore is mapped */
	TEST_ASSERT_EQUAL(0, rte_service_lcore_add(slcore_id),
			"Service core add did not return zero");
	int ret = rte_service_map_lcore_set(sid, slcore_id, 1);
	TEST_ASSERT_EQUAL(0, ret,
			"Enabling service core, expected 0 got %d", ret);

	TEST_ASSERT_EQUAL(0, rte_service_runstate_get(sid),
			"Error: Service should be stopped");

	TEST_ASSERT_EQUAL(0, rte_service_runstate_set(sid, 0),
			"Error: Service stopped returned non-zero");

	TEST_ASSERT_EQUAL(0, rte_service_runstate_get(sid),
			"Error: Service is running - should be stopped");

	TEST_ASSERT_EQUAL(0, rte_service_runstate_set(sid, 1),
			"Error: Service start returned non-zero");

	TEST_ASSERT_EQUAL(1, rte_service_runstate_get(sid),
			"Error: Service is not running");

	TEST_ASSERT_SUCCESS(rte_service_lcore_del(slcore_id), "Cannot delete mapped lcore");
	TEST_ASSERT_EQUAL(rte_service_runstate_get(sid), 0, "Deleted lcore still counted");
	TEST_ASSERT_SUCCESS(rte_service_lcore_add(slcore_id), "Cannot restore service lcore");
	TEST_ASSERT_EQUAL(rte_service_map_lcore_get(sid, slcore_id), 0, "Mapping survived delete");
	TEST_ASSERT_SUCCESS(rte_service_map_lcore_set(sid, slcore_id, 1), "Cannot remap service");
	TEST_ASSERT_EQUAL(rte_service_runstate_get(sid), 1, "Lost service runstate");
	TEST_ASSERT_SUCCESS(rte_service_lcore_reset_all(), "Cannot reset service lcores");
	TEST_ASSERT_EQUAL(rte_service_runstate_get(sid), 0, "Reset lcore still counted");

	return unregister_all();
}

#define DEFAULT_SERVICE_COUNT 4

static int
service_defaults_sparse(void)
{
	struct rte_service_spec spec = {.callback = dummy_cb};
	uint32_t ids[DEFAULT_SERVICE_COUNT], second;

	if (worker_count < 2)
		return TEST_SKIPPED;
	second = rte_get_next_lcore(slcore_id, 1, 0);

	for (unsigned int i = 0; i < RTE_DIM(ids); i++) {
		snprintf(spec.name, sizeof(spec.name), "service%u", i);
		TEST_ASSERT_SUCCESS(rte_service_component_register(&spec, &ids[i]),
				"Cannot register service %u", i);
	}
	TEST_ASSERT_SUCCESS(rte_service_component_unregister(ids[1]), "Cannot remove service");
	TEST_ASSERT_SUCCESS(rte_service_lcore_add(slcore_id), "Cannot add first lcore");
	TEST_ASSERT_SUCCESS(rte_service_lcore_add(second), "Cannot add second lcore");

	/* Keep components stopped while checking their default assignments. */
	TEST_ASSERT_SUCCESS(rte_service_start_with_defaults(),
			"Cannot start services with non-contiguous IDs");
	for (unsigned int i = 0; i < RTE_DIM(ids); i++) {
		uint32_t core = i == 2 ? second : slcore_id;

		if (i == 1)
			continue;
		TEST_ASSERT_EQUAL(rte_service_map_lcore_get(ids[i], core), 1,
				"Service %u not mapped to lcore %u", ids[i], core);
	}
	TEST_ASSERT_EQUAL(rte_service_lcore_count_services(slcore_id), 2, "First lcore count");
	TEST_ASSERT_EQUAL(rte_service_lcore_count_services(second), 1, "Second lcore count");
	return TEST_SUCCESS;
}

static void
service_defaults_teardown(void)
{
	rte_service_lcore_reset_all();
	rte_eal_mp_wait_lcore();
	for (uint32_t id = 0; id < DEFAULT_SERVICE_COUNT; id++)
		if (rte_service_get_name(id) != NULL)
			rte_service_component_unregister(id);
}

static int
service_remote_launch_func(void *arg)
{
	__rte_atomic bool *stop = arg;
	uint64_t start = rte_get_timer_cycles();

	/* Bound the wait in case adding a busy worker blocks. */
	while (!rte_atomic_load_explicit(stop, rte_memory_order_relaxed)) {
		if (rte_get_timer_cycles() - start >= rte_get_timer_hz())
			return -ETIMEDOUT;
		rte_pause();
	}
	return -EAGAIN;
}

/* enable and disable a lcore for a service */
static int
service_lcore_en_dis_able(void)
{
	const uint32_t sid = 0;

	/* expected failure cases */
	TEST_ASSERT_EQUAL(-EINVAL, rte_service_map_lcore_set(sid, 100000, 1),
			"Enable on invalid core did not fail");
	TEST_ASSERT_EQUAL(-EINVAL, rte_service_map_lcore_set(sid, 100000, 0),
			"Disable on invalid core did not fail");

	TEST_ASSERT_EQUAL(rte_service_lcore_add(rte_get_main_lcore()), -EINVAL,
			"Added main lcore to service cores");
	TEST_ASSERT_EQUAL(rte_service_lcore_add(RTE_MAX_LCORE), -EINVAL,
			"Added out-of-range service lcore");
	for (unsigned int i = 0; i < RTE_MAX_LCORE; i++) {
		if (rte_lcore_has_role(i, RTE_LCORE_ROLE_OFF) == 0)
			continue;
		TEST_ASSERT_EQUAL(rte_service_lcore_add(i), -EINVAL, "Added disabled lcore");
		TEST_ASSERT(rte_lcore_has_role(i, RTE_LCORE_ROLE_OFF), "Changed disabled role");
		break;
	}

	/* add service core to allow enabling */
	TEST_ASSERT_EQUAL(0, rte_service_lcore_add(slcore_id),
			"Add service core failed when not in use before");

	/* valid enable */
	TEST_ASSERT_EQUAL(0, rte_service_map_lcore_set(sid, slcore_id, 1),
			"Enabling valid service and core failed");
	TEST_ASSERT_EQUAL(1, rte_service_map_lcore_get(sid, slcore_id),
			"Enabled core returned not-enabled");

	/* valid disable */
	TEST_ASSERT_EQUAL(0, rte_service_map_lcore_set(sid, slcore_id, 0),
			"Disabling valid service and lcore failed");
	TEST_ASSERT_EQUAL(0, rte_service_map_lcore_get(sid, slcore_id),
			"Disabled core returned enabled");

	/* Run an application callback on the former service lcore. */
	RTE_ATOMIC(bool) stop = false;
	int ret;

	TEST_ASSERT_SUCCESS(rte_service_lcore_del(slcore_id), "Cannot remove service lcore");
	TEST_ASSERT_SUCCESS(rte_eal_remote_launch(service_remote_launch_func, &stop, slcore_id),
			"Ex-service core remote launch failed");
	ret = rte_service_lcore_add(slcore_id);
	rte_atomic_store_explicit(&stop, true, rte_memory_order_relaxed);
	TEST_ASSERT_EQUAL(rte_eal_wait_lcore(slcore_id), -EAGAIN, "Wrong callback result");
	TEST_ASSERT_EQUAL(ret, -EBUSY, "Added a busy lcore");
	TEST_ASSERT_EQUAL(rte_service_lcore_count(), 0, "Busy lcore changed role");
	TEST_ASSERT_SUCCESS(rte_service_lcore_add(slcore_id),
			"Idle lcore retained the previous callback error");

	/* A failed start must leave the service core available for retry. */
	uint32_t busy = rte_get_next_lcore(-1, 1, 0);
	int default_ret;

	if (busy == RTE_MAX_LCORE)
		busy = slcore_id;
	else
		TEST_ASSERT_SUCCESS(rte_service_lcore_add(busy), "Cannot add second service lcore");
	rte_atomic_store_explicit(&stop, false, rte_memory_order_relaxed);
	TEST_ASSERT_SUCCESS(rte_eal_remote_launch(service_remote_launch_func, &stop, busy),
			"Cannot occupy service lcore");
	ret = rte_service_lcore_start(busy);
	default_ret = rte_service_start_with_defaults();
	rte_atomic_store_explicit(&stop, true, rte_memory_order_relaxed);
	TEST_ASSERT_EQUAL(rte_eal_wait_lcore(busy), -EAGAIN, "Wrong callback result");
	TEST_ASSERT_EQUAL(ret, -EBUSY, "Started a busy service lcore");
	TEST_ASSERT_EQUAL(default_ret, -EBUSY, "Default setup ignored a busy lcore");
	TEST_ASSERT_EQUAL(rte_service_lcore_stop(busy), -EALREADY,
			"Failed start left core running");
	TEST_ASSERT_EQUAL(rte_eal_get_lcore_state(slcore_id), WAIT, "Incomplete rollback");
	TEST_ASSERT_EQUAL(rte_service_map_lcore_get(sid, slcore_id), 0, "Unexpected mapping");
	TEST_ASSERT_SUCCESS(rte_service_lcore_start(busy), "Cannot retry service launch");
	TEST_ASSERT_SUCCESS(rte_service_lcore_stop(busy), "Cannot stop service lcore");
	rte_eal_wait_lcore(busy);

	return unregister_all();
}

static int
service_lcore_running_check(void)
{
	uint64_t calls = rte_atomic_load_explicit(&service_calls, rte_memory_order_relaxed);

	rte_delay_ms(SERVICE_DELAY * 100);
	return calls != rte_atomic_load_explicit(&service_calls, rte_memory_order_relaxed);
}

static int
service_lcore_add_del(void)
{
	if (worker_count < 3)
		return TEST_SKIPPED;

	/* check initial count */
	TEST_ASSERT_EQUAL(0, rte_service_lcore_count(),
			"Service lcore count has value before adding a lcore");

	/* check service lcore add */
	TEST_ASSERT_EQUAL(0, rte_service_lcore_add(slcore_id),
			"Add service core failed when not in use before");
	TEST_ASSERT_EQUAL(-EALREADY, rte_service_lcore_add(slcore_id),
			"Add service core failed to refuse in-use lcore");

	/* check count */
	TEST_ASSERT_EQUAL(1, rte_service_lcore_count(),
			"Service core count not equal to one");

	/* retrieve core list, checking lcore ids */
	uint32_t service_core_ids[4];
	int32_t n = rte_service_lcore_list(service_core_ids, RTE_DIM(service_core_ids));
	TEST_ASSERT_EQUAL(1, n, "Service core list return should equal 1");
	TEST_ASSERT_EQUAL(slcore_id, service_core_ids[0],
				"Service core list lcore must equal slcore_id");

	/* recheck count, add more cores, and check count */
	TEST_ASSERT_EQUAL(1, rte_service_lcore_count(),
			"Service core count not equal to one");
	uint32_t slcore_1 = rte_get_next_lcore(/* start core */ -1,
					       /* skip main */ 1,
					       /* wrap */ 0);
	TEST_ASSERT_EQUAL(0, rte_service_lcore_add(slcore_1),
			"Service core add did not return zero");
	uint32_t slcore_2 = rte_get_next_lcore(/* start core */ slcore_1,
					       /* skip main */ 1,
					       /* wrap */ 0);
	TEST_ASSERT_EQUAL(0, rte_service_lcore_add(slcore_2),
			"Service core add did not return zero");

	uint32_t count = rte_service_lcore_count();
	const uint32_t cores_at_this_point = 3;
	TEST_ASSERT_EQUAL(cores_at_this_point, count,
			"Service core count %d, expected %d", count,
			cores_at_this_point);

	/* check longer service core list */
	n = rte_service_lcore_list(service_core_ids, RTE_DIM(service_core_ids));
	TEST_ASSERT_EQUAL(3, n, "Service core list return should equal 3");
	TEST_ASSERT_EQUAL(slcore_id, service_core_ids[0],
				"Service core list[0] lcore must equal 1");
	TEST_ASSERT_EQUAL(slcore_1, service_core_ids[1],
				"Service core list[1] lcore must equal 2");
	TEST_ASSERT_EQUAL(slcore_2, service_core_ids[2],
				"Service core list[2] lcore must equal 3");

	/* recheck count, remove lcores, check remaining lcore_id is correct */
	TEST_ASSERT_EQUAL(3, rte_service_lcore_count(),
			"Service core count not equal to three");
	TEST_ASSERT_EQUAL(0, rte_service_lcore_del(slcore_1),
			"Service core add did not return zero");
	TEST_ASSERT_EQUAL(0, rte_service_lcore_del(slcore_2),
			"Service core add did not return zero");
	TEST_ASSERT_EQUAL(1, rte_service_lcore_count(),
			"Service core count not equal to one");
	n = rte_service_lcore_list(service_core_ids, RTE_DIM(service_core_ids));
	TEST_ASSERT_EQUAL(1, n, "Service core list return should equal one");
	TEST_ASSERT_EQUAL(slcore_id, service_core_ids[0],
				"Service core list[0] lcore must equal %d",
				slcore_id);

	return unregister_all();
}

static int
service_threaded_test(int mt_safe)
{
	unregister_all();

	/* add next 2 cores */
	uint32_t slcore_1 = rte_get_next_lcore(/* start core */ -1,
					       /* skip main */ 1,
					       /* wrap */ 0);
	TEST_ASSERT_EQUAL(0, rte_service_lcore_add(slcore_1),
			"mt safe lcore add fail");
	uint32_t slcore_2 = rte_get_next_lcore(/* start core */ slcore_1,
					       /* skip main */ 1,
					       /* wrap */ 0);
	TEST_ASSERT_EQUAL(0, rte_service_lcore_add(slcore_2),
			"mt safe lcore add fail");

	/* Use locks to verify that two threads are in the same function
	 * at the same time. These are passed to the unit tests through
	 * the callback userdata parameter.
	 */
	struct service_test_params params = {0};

	/* register MT safe service. */
	struct rte_service_spec service;
	memset(&service, 0, sizeof(struct rte_service_spec));
	service.callback_userdata = &params;
	snprintf(service.name, sizeof(service.name), MT_SAFE_SERVICE_NAME);

	if (mt_safe) {
		service.callback = dummy_mt_safe_cb;
		service.capabilities |= RTE_SERVICE_CAP_MT_SAFE;
	} else
		service.callback = dummy_mt_unsafe_cb;

	uint32_t id;
	TEST_ASSERT_EQUAL(0, rte_service_component_register(&service, &id),
			"Register of MT SAFE service failed");

	const uint32_t sid = 0;
	TEST_ASSERT_EQUAL(0, rte_service_runstate_set(sid, 1),
			"Starting valid service failed");
	TEST_ASSERT_EQUAL(0, rte_service_map_lcore_set(sid, slcore_1, 1),
			"Failed to enable lcore 1 on mt safe service");
	TEST_ASSERT_EQUAL(0, rte_service_map_lcore_set(sid, slcore_2, 1),
			"Failed to enable lcore 2 on mt safe service");
	rte_service_lcore_start(slcore_1);
	rte_service_lcore_start(slcore_2);

	/* wait for the worker threads to run */
	rte_delay_ms(500);
	rte_service_lcore_stop(slcore_1);
	rte_service_lcore_stop(slcore_2);

	rte_eal_wait_lcore(slcore_1);
	rte_eal_wait_lcore(slcore_2);
	TEST_ASSERT(!rte_atomic_load_explicit(&params.passed, rte_memory_order_relaxed),
			"Service run with component runstate = 0");

	/* enable backend runstate: the service should run after this */
	rte_service_component_runstate_set(id, 1);

	/* initialize to pass, see callback comment for details */
	if (mt_safe == 0)
		rte_atomic_store_explicit(&params.passed, true, rte_memory_order_relaxed);

	rte_service_lcore_start(slcore_1);
	rte_service_lcore_start(slcore_2);

	/* wait for the worker threads to run */
	rte_delay_ms(500);
	rte_service_lcore_stop(slcore_1);
	rte_service_lcore_stop(slcore_2);

	rte_eal_wait_lcore(slcore_1);
	rte_eal_wait_lcore(slcore_2);
	TEST_ASSERT_EQUAL(0, rte_service_runstate_set(sid, 0),
			"Failed to stop MT Safe service");
	unregister_all();

	return rte_atomic_load_explicit(&params.passed, rte_memory_order_relaxed);
}

/* tests an MT SAFE service with two cores. The callback function ensures that
 * two threads access the callback concurrently.
 */
static int
service_mt_safe_poll(void)
{
	int mt_safe = 1;

	if (worker_count < 2)
		return TEST_SKIPPED;

	TEST_ASSERT_EQUAL(1, service_threaded_test(mt_safe),
			"Error: MT Safe service not run by two cores concurrently");
	return TEST_SUCCESS;
}

/* tests a NON mt safe service with two cores, the callback is serialized
 * using the CAS.
 */
static int
service_mt_unsafe_poll(void)
{
	int mt_safe = 0;

	if (worker_count < 2)
		return TEST_SKIPPED;

	TEST_ASSERT_EQUAL(1, service_threaded_test(mt_safe),
			"Error: NON MT Safe service run by two cores concurrently");
	return TEST_SUCCESS;
}

struct app_lcore_params {
	RTE_ATOMIC(bool) entered;
	RTE_ATOMIC(bool) done;
	RTE_ATOMIC(bool) timed_out;
	bool ran_on_main;
};

static bool
wait_for_flag(const __rte_atomic bool *flag)
{
	uint64_t start = rte_get_timer_cycles();

	while (!rte_atomic_load_explicit(flag, rte_memory_order_acquire)) {
		if (rte_get_timer_cycles() - start >= rte_get_timer_hz())
			return false;
		rte_pause();
	}
	return true;
}

static int32_t
delay_as_a_service(void *args)
{
	struct app_lcore_params *params = args;

	/* Subsequent invocations measure the cost of a service iteration. */
	if (rte_atomic_load_explicit(&params->done, rte_memory_order_relaxed))
		return 0;

	/* Keep the first call open until the main lcore attempts the second. */
	if (rte_lcore_id() == rte_get_main_lcore()) {
		params->ran_on_main = true;
		return 0;
	}
	rte_atomic_store_explicit(&params->entered, true, rte_memory_order_release);
	if (!wait_for_flag(&params->done))
		rte_atomic_store_explicit(&params->timed_out, true, rte_memory_order_relaxed);
	return 0;
}

static int
service_run_on_app_core_func(void *arg)
{
	uint32_t *delay_service_id = (uint32_t *)arg;
	return rte_service_run_iter_on_app_lcore(*delay_service_id, 1);
}

static int
service_unregister_busy(void)
{
	struct app_lcore_params params = {0};
	struct rte_service_spec spec = {
		.name = "unregister",
		.callback = delay_as_a_service,
		.callback_userdata = &params,
	};
	uint32_t id;
	uint64_t calls;

	if (worker_count == 0)
		return TEST_SKIPPED;
	TEST_ASSERT_SUCCESS(rte_service_component_register(&spec, &id), "Cannot register");
	TEST_ASSERT_SUCCESS(rte_service_set_stats_enable(id, 1), "Cannot enable statistics");
	TEST_ASSERT_SUCCESS(rte_service_component_runstate_set(id, 1), "Cannot enable component");
	TEST_ASSERT_SUCCESS(rte_service_runstate_set(id, 1), "Cannot start service");
	TEST_ASSERT_EQUAL(rte_service_component_unregister(id), -EBUSY, "Enabled without worker");
	TEST_ASSERT_SUCCESS(rte_service_lcore_add(slcore_id), "Cannot add worker");
	TEST_ASSERT_SUCCESS(rte_service_map_lcore_set(id, slcore_id, 1), "Cannot map worker");
	TEST_ASSERT_EQUAL(rte_service_component_unregister(id), -EBUSY, "Enabled with worker");
	TEST_ASSERT_EQUAL(rte_service_get_count(), 1U, "Lost registration");
	TEST_ASSERT_EQUAL(rte_service_map_lcore_get(id, slcore_id), 1, "Lost mapping");
	TEST_ASSERT_EQUAL(rte_service_runstate_get(id), 1, "Lost runstate");
	TEST_ASSERT_SUCCESS(rte_service_lcore_start(slcore_id), "Cannot start worker");

	/* Always release and join the worker before returning from this scope. */
	bool entered = wait_for_flag(&params.entered);
	int unmap = rte_service_map_lcore_set(id, slcore_id, 0);
	int mapped = rte_service_runstate_get(id);
	int active = rte_service_may_be_active(id);
	int stop = rte_service_component_runstate_set(id, 0);
	int busy = rte_service_component_unregister(id);

	rte_atomic_store_explicit(&params.done, true, rte_memory_order_release);
	rte_service_lcore_reset_all();
	rte_eal_wait_lcore(slcore_id);
	TEST_ASSERT(entered && !rte_atomic_load_explicit(&params.timed_out,
			rte_memory_order_relaxed), "Callback timed out");
	TEST_ASSERT_SUCCESS(unmap, "Cannot unmap worker");
	TEST_ASSERT_EQUAL(mapped, 0, "Outstanding worker counted as an application mapping");
	TEST_ASSERT_EQUAL(active, 1, "Lost outstanding worker after unmap");
	TEST_ASSERT_SUCCESS(stop, "Cannot stop component");
	TEST_ASSERT_EQUAL(busy, -EBUSY, "Unregistered during callback");
	TEST_ASSERT_SUCCESS(rte_service_attr_get(id, RTE_SERVICE_ATTR_CALL_COUNT, &calls),
			"Cannot read statistics");
	TEST_ASSERT_EQUAL(calls, 1, "Lost callback statistics");
	TEST_ASSERT_SUCCESS(rte_service_component_unregister(id), "Cannot unregister after stop");

	uint32_t replacement;

	TEST_ASSERT_SUCCESS(rte_service_component_register(&spec, &replacement), "Cannot reuse ID");
	TEST_ASSERT_EQUAL(replacement, id, "Expected same service ID");
	TEST_ASSERT_EQUAL(rte_service_may_be_active(id), 0, "Replacement inherited activity");
	TEST_ASSERT_SUCCESS(rte_service_component_runstate_set(id, 1), "Cannot enable replacement");
	TEST_ASSERT_EQUAL(rte_service_run_iter_on_app_lcore(id, 1), -ENOEXEC,
			"Replacement inherited application runstate");
	TEST_ASSERT_SUCCESS(rte_service_runstate_set(id, 1), "Cannot start replacement");
	TEST_ASSERT_SUCCESS(rte_service_run_iter_on_app_lcore(id, 1), "Cannot run replacement");
	TEST_ASSERT_EQUAL(rte_service_may_be_active(id), 0, "Replacement stayed active");
	TEST_ASSERT_SUCCESS(rte_service_runstate_set(id, 0), "Cannot stop replacement");
	TEST_ASSERT_SUCCESS(rte_service_component_unregister(id), "Cannot remove replacement");
	return TEST_SUCCESS;
}

#define SERVICE_PERF_ITERS (1U << 12)

static float
service_app_lcore_perf_measure(uint32_t id)
{
	/* Performance test: call in a loop, and measure tsc() */
	uint64_t start = rte_rdtsc();
	uint32_t i;
	for (i = 0; i < SERVICE_PERF_ITERS; i++) {
		int err = service_run_on_app_core_func(&id);
		TEST_ASSERT_EQUAL(0, err, "perf test: returned run failure");
	}
	uint64_t end = rte_rdtsc();

	return (end - start) / (float)SERVICE_PERF_ITERS;
}

static int
service_app_lcore_poll_impl(const int mt_safe)
{
	struct app_lcore_params params = {0};

	struct rte_service_spec service;
	memset(&service, 0, sizeof(struct rte_service_spec));
	snprintf(service.name, sizeof(service.name), MT_SAFE_SERVICE_NAME);
	service.callback = delay_as_a_service;
	service.callback_userdata = &params;
	if (mt_safe != 0)
		service.capabilities |= RTE_SERVICE_CAP_MT_SAFE;

	uint32_t id;
	TEST_ASSERT_EQUAL(0, rte_service_component_register(&service, &id),
			"Register of app lcore delay service failed");

	rte_service_component_runstate_set(id, 1);
	rte_service_runstate_set(id, 1);

	TEST_ASSERT_SUCCESS(rte_eal_remote_launch(service_run_on_app_core_func, &id, slcore_id),
			"Cannot launch application lcore");

	bool entered = wait_for_flag(&params.entered);
	int app_core1_ret = entered ? service_run_on_app_core_func(&id) : -ETIMEDOUT;

	/* The other thread still holds a temporary mapping for the unsafe service. */
	if (mt_safe == 0)
		rte_service_lcore_reset_all();
	int active = rte_service_may_be_active(id);
	int stop = rte_service_runstate_set(id, 0);
	int busy = rte_service_component_unregister(id);

	/* flag done, then wait for the spawned 2nd core to return */
	rte_atomic_store_explicit(&params.done, true, rte_memory_order_release);
	int app_core2_ret = rte_eal_wait_lcore(slcore_id);

	TEST_ASSERT(entered && !rte_atomic_load_explicit(&params.timed_out,
			rte_memory_order_relaxed), "Application callback timed out");
	TEST_ASSERT_EQUAL(0, app_core2_ret,
			"App core2 : run service didn't return zero");
	TEST_ASSERT_EQUAL(params.ran_on_main, mt_safe != 0, "Unexpected callback on main lcore");
	TEST_ASSERT_EQUAL(active, 1, "Application callback was not reported active");
	TEST_ASSERT_EQUAL(rte_service_may_be_active(id), 0, "Application callback stayed active");
	TEST_ASSERT_SUCCESS(stop, "Cannot stop application callback");
	TEST_ASSERT_EQUAL(busy, -EBUSY, "Unregistered during application callback");
	TEST_ASSERT_SUCCESS(rte_service_runstate_set(id, 1), "Cannot restart application callback");

	if (mt_safe) {
		/* mt safe should have both cores return 0 for success */
		TEST_ASSERT_EQUAL(0, app_core1_ret,
				"MT Safe: App core1 didn't return 0");
	} else {
		/* core one attempts to run later - should be blocked */
		TEST_ASSERT_EQUAL(-EBUSY, app_core1_ret,
				"MT Unsafe: App core1 didn't return -EBUSY");
		TEST_ASSERT_EQUAL(rte_service_runstate_get(id), 0,
				"Temporary mapping count underflowed after reset");
	}

	/* Measure performance of no-stats and with-stats. */
	float cyc_no_stats = service_app_lcore_perf_measure(id);

	TEST_ASSERT_EQUAL(0, rte_service_set_stats_enable(id, 1),
			"failed to enable stats for service.");
	float cyc_with_stats = service_app_lcore_perf_measure(id);
	uint64_t calls;

	TEST_ASSERT_SUCCESS(rte_service_attr_get(id, RTE_SERVICE_ATTR_CALL_COUNT, &calls),
			"Cannot read application lcore statistics");
	TEST_ASSERT_EQUAL(calls, SERVICE_PERF_ITERS, "Wrong application lcore call count");

	printf("perf test for %s, no stats: %0.1f, with stats %0.1f cycles/call\n",
		mt_safe ? "MT Safe" : "MT Unsafe", cyc_no_stats, cyc_with_stats);

	unregister_all();
	return TEST_SUCCESS;
}

static int
service_app_lcore_mt_safe(void)
{
	const int mt_safe = 1;
	return service_app_lcore_poll_impl(mt_safe);
}

static int
service_app_lcore_mt_unsafe(void)
{
	const int mt_safe = 0;
	return service_app_lcore_poll_impl(mt_safe);
}

/* start and stop a service core - ensuring it goes back to sleep */
static int
service_lcore_start_stop(void)
{
	/* start service core and service, create mapping so tick() runs */
	const uint32_t sid = 0;
	TEST_ASSERT_EQUAL(0, rte_service_runstate_set(sid, 1),
			"Starting valid service failed");
	TEST_ASSERT_EQUAL(-EINVAL, rte_service_map_lcore_set(sid, slcore_id, 1),
			"Enabling valid service on non-service core must fail");

	/* core start */
	TEST_ASSERT_EQUAL(-EINVAL, rte_service_lcore_start(slcore_id),
			"Service core start without add should return EINVAL");
	TEST_ASSERT_EQUAL(0, rte_service_lcore_add(slcore_id),
			"Service core add did not return zero");
	TEST_ASSERT_EQUAL(0, rte_service_map_lcore_set(sid, slcore_id, 1),
			"Enabling valid service on valid core failed");
	TEST_ASSERT_EQUAL(0, rte_service_lcore_start(slcore_id),
			"Service core start after add failed");
	TEST_ASSERT_EQUAL(-EALREADY, rte_service_lcore_start(slcore_id),
			"Service core expected as running but was stopped");

	/* ensures core really is running the service function */
	TEST_ASSERT_EQUAL(1, service_lcore_running_check(),
			"Service core expected to poll service but it didn't");

	/* core stop */
	TEST_ASSERT_EQUAL(-EBUSY, rte_service_lcore_stop(slcore_id),
			"Service core running a service should return -EBUSY");
	TEST_ASSERT_EQUAL(0, rte_service_runstate_set(sid, 0),
			"Stopping valid service failed");
	TEST_ASSERT_EQUAL(-EINVAL, rte_service_lcore_stop(100000),
			"Invalid Service core stop should return -EINVAL");
	TEST_ASSERT_EQUAL(0, rte_service_lcore_stop(slcore_id),
			"Service core stop expected to return 0");
	TEST_ASSERT_EQUAL(-EALREADY, rte_service_lcore_stop(slcore_id),
			"Already stopped service core should return -EALREADY");

	/* ensure service is not longer running */
	TEST_ASSERT_EQUAL(0, service_lcore_running_check(),
			"Service core expected to poll service but it didn't");

	TEST_ASSERT_EQUAL(0, rte_service_lcore_del(slcore_id),
			"Service core del did not return zero");

	return unregister_all();
}

static int
service_ensure_stopped_with_timeout(uint32_t sid)
{
	/* give the service time to stop running */
	int i;
	for (i = 0; i < TIMEOUT_MS; i++) {
		if (!rte_service_may_be_active(sid))
			break;
		rte_delay_ms(1);
	}

	return rte_service_may_be_active(sid);
}

/* stop a service and wait for it to become inactive */
static int
service_may_be_active(void)
{
	const uint32_t sid = 0;

	/* expected failure cases */
	TEST_ASSERT_EQUAL(-EINVAL, rte_service_may_be_active(10000),
			"Invalid service may be active check did not fail");

	/* start the service */
	TEST_ASSERT_EQUAL(0, rte_service_runstate_set(sid, 1),
			"Starting valid service failed");
	TEST_ASSERT_EQUAL(0, rte_service_lcore_add(slcore_id),
			"Add service core failed when not in use before");
	TEST_ASSERT_EQUAL(0, rte_service_map_lcore_set(sid, slcore_id, 1),
			"Enabling valid service on valid core failed");
	TEST_ASSERT_EQUAL(0, rte_service_lcore_start(slcore_id),
			"Service core start after add failed");

	/* ensures core really is running the service function */
	TEST_ASSERT_EQUAL(1, service_lcore_running_check(),
			"Service core expected to poll service but it didn't");

	/* Unmapping the last service must not strand its activity bit. */
	TEST_ASSERT_SUCCESS(rte_service_map_lcore_set(sid, slcore_id, 0), "Cannot unmap service");
	TEST_ASSERT_EQUAL(service_ensure_stopped_with_timeout(sid), 0,
			"Unmapped service remained active");
	TEST_ASSERT_SUCCESS(rte_service_map_lcore_set(sid, slcore_id, 1), "Cannot remap service");
	TEST_ASSERT_EQUAL(service_lcore_running_check(), 1, "Remapped service did not run");
	for (unsigned int i = 0; i < 32; i++) {
		TEST_ASSERT_SUCCESS(rte_service_set_stats_enable(sid, i % 2),
				"Cannot change statistics collection");
		TEST_ASSERT_SUCCESS(rte_service_set_runstate_mapped_check(sid, i % 2),
				"Cannot change mapping check");
	}
	TEST_ASSERT_EQUAL(rte_service_runstate_get(sid), 1, "Lost service runstate");

	/* stop the service, and wait for not-active with timeout */
	TEST_ASSERT_EQUAL(0, rte_service_runstate_set(sid, 0),
			"Error: Service stop returned non-zero");
	TEST_ASSERT_EQUAL(0, service_ensure_stopped_with_timeout(sid),
			  "Error: Service not stopped after timeout period.");

	return unregister_all();
}

/* check service may be active when service is running on a second lcore */
static int
service_active_two_cores(void)
{
	if (worker_count < 2)
		return TEST_SKIPPED;

	const uint32_t sid = 0;

	uint32_t lcore = rte_get_next_lcore(/* start core */ -1,
					    /* skip main */ 1,
					    /* wrap */ 0);
	uint32_t slcore = rte_get_next_lcore(/* start core */ lcore,
					     /* skip main */ 1,
					     /* wrap */ 0);

	/* start the service on the second available lcore */
	TEST_ASSERT_EQUAL(0, rte_service_runstate_set(sid, 1),
			"Starting valid service failed");
	TEST_ASSERT_EQUAL(0, rte_service_lcore_add(slcore),
			"Add service core failed when not in use before");
	TEST_ASSERT_EQUAL(0, rte_service_map_lcore_set(sid, slcore, 1),
			"Enabling valid service on valid core failed");
	TEST_ASSERT_EQUAL(0, rte_service_lcore_start(slcore),
			"Service core start after add failed");

	/* ensures core really is running the service function */
	TEST_ASSERT_EQUAL(1, service_lcore_running_check(),
			"Service core expected to poll service but it didn't");

	/* ensures that service may be active reports running state */
	TEST_ASSERT_EQUAL(1, rte_service_may_be_active(sid),
			"Service may be active did not report running state");

	/* stop the service */
	TEST_ASSERT_EQUAL(0, rte_service_runstate_set(sid, 0),
			"Error: Service stop returned non-zero");
	TEST_ASSERT_EQUAL(0, service_ensure_stopped_with_timeout(sid),
			  "Error: Service not stopped after timeout period.");

	return unregister_all();
}

static struct unit_test_suite service_tests  = {
	.suite_name = "service core test suite",
	.setup = testsuite_setup,
	.teardown = testsuite_teardown,
	.unit_test_cases = {
		TEST_CASE_ST(dummy_register, NULL, unregister_all),
		TEST_CASE_ST(dummy_register, NULL, service_name),
		TEST_CASE_ST(dummy_register, NULL, service_get_by_name),
		TEST_CASE_ST(dummy_register, NULL, service_invalid_id),
		TEST_CASE_ST(dummy_register, NULL, service_dump),
		TEST_CASE_ST(dummy_register, NULL, service_probe_capability),
		TEST_CASE_ST(dummy_register_worker, NULL, service_start_stop),
		TEST_CASE_ST(unregister_all, testsuite_teardown, service_unregister_busy),
		TEST_CASE_ST(unregister_all, service_defaults_teardown, service_defaults_sparse),
		TEST_CASE_ST(dummy_register, NULL, service_lcore_add_del),
		TEST_CASE_ST(dummy_register_worker, NULL, service_lcore_en_dis_able),
		TEST_CASE_ST(dummy_register, NULL, service_mt_unsafe_poll),
		TEST_CASE_ST(dummy_register, NULL, service_mt_safe_poll),
		TEST_CASE_ST(dummy_register_worker, NULL, service_may_be_active),
		TEST_CASE_ST(dummy_register, NULL, service_active_two_cores),
		TEST_CASES_END() /**< NULL terminate unit test array */
	}
};

static int
test_service_common(void)
{
	return unit_test_suite_runner(&service_tests);
}

REGISTER_FAST_TEST(service_autotest, NOHUGE_OK, ASAN_OK, test_service_common);

static struct unit_test_suite service_perf_tests  = {
	.suite_name = "service core performance test suite",
	.setup = testsuite_setup,
	.teardown = testsuite_teardown,
	.unit_test_cases = {
		TEST_CASE_ST(dummy_register_worker, NULL, service_attr_get),
		TEST_CASE_ST(dummy_register_worker, NULL, service_lcore_attr_get),
		TEST_CASE_ST(dummy_register_worker, NULL, service_lcore_start_stop),
		TEST_CASE_ST(dummy_register_worker, NULL, service_app_lcore_mt_safe),
		TEST_CASE_ST(dummy_register_worker, NULL, service_app_lcore_mt_unsafe),
		TEST_CASES_END() /**< NULL terminate unit test array */
	}
};

static int
test_service_perf(void)
{
	return unit_test_suite_runner(&service_perf_tests);
}

REGISTER_PERF_TEST(service_perf_autotest, test_service_perf);
