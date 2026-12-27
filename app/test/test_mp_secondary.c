/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright(c) 2010-2014 Intel Corporation
 */

#include <stdio.h>

#include "test.h"

#include <stdint.h>
#include <stdlib.h>
#include <stdarg.h>
#include <inttypes.h>
#include <sys/queue.h>
#include <errno.h>
#include <string.h>
#include <unistd.h>

#if !defined(RTE_EXEC_ENV_LINUX) && !defined(RTE_EXEC_ENV_DARWIN)
int
test_mp_secondary(void)
{
	printf("Multiprocess test unsupported on this platform\n");
	return TEST_SKIPPED;
}
#else

#include <sys/wait.h>
#include <libgen.h>
#include <dirent.h>
#include <limits.h>

#include <rte_common.h>
#include <rte_memory.h>
#include <rte_memzone.h>
#include <rte_eal.h>
#include <rte_launch.h>
#include <rte_per_lcore.h>
#include <rte_lcore.h>
#include <rte_errno.h>
#include <rte_branch_prediction.h>
#include <rte_ring.h>
#include <rte_debug.h>
#include <rte_log.h>
#include <rte_mempool.h>

#ifdef RTE_LIB_HASH
#include <rte_hash.h>
#include <rte_fbk_hash.h>
#endif /* RTE_LIB_HASH */

#ifdef RTE_LIB_LPM
#include <rte_lpm.h>
#endif /* RTE_LIB_LPM */

#include <rte_string_fns.h>

#include "process.h"

#define launch_proc(ARGV) process_dup(ARGV, RTE_DIM(ARGV), __func__)
#define PRIMARY_ZONE "test_mp_primary"

/*
 * This function is called in the primary i.e. main test, to spawn off secondary
 * processes to run actual mp tests. Uses fork() and exec pair
 */
static int
run_secondary_instances(void)
{
	int ret = 0;
	const struct rte_memzone *mz;
	char core_str[32];
	char missing[64];
	const char *prefix;

	prefix = file_prefix_arg();
	if (prefix == NULL)
		return -1;

	/* good case, using secondary */
	const char *argv1[] = {
			prgname, "--lcores", core_str, "--proc-type=secondary",
			prefix
	};
	/* good case, using auto */
	const char *argv2[] = {
			prgname, "--lcores", core_str, "--proc-type=auto",
			prefix
	};
	/* bad case, using invalid type */
	const char *argv3[] = {
			prgname, "--lcores", core_str, "--proc-type=ERROR",
			prefix
	};
	/* bad case, no primary with this prefix */
	const char *argv4[]  = {
			prgname, "--lcores", core_str, "--proc-type=secondary",
			missing
	};

	TEST_ASSERT_SUCCESS(process_lcore_arg(rte_get_main_lcore(), core_str, sizeof(core_str)),
			"No CPU for the main lcore");
	snprintf(missing, sizeof(missing), "--file-prefix=test-missing-%d", (int)getpid());
	TEST_ASSERT_NOT_EQUAL(strcmp(prefix, missing), 0, "Expected a different prefix");

	mz = rte_memzone_reserve(PRIMARY_ZONE, sizeof(pid_t), SOCKET_ID_ANY, 0);
	TEST_ASSERT_NOT_NULL(mz, "Cannot publish the primary process ID");
	*(pid_t *)mz->addr = getpid();
	ret |= launch_proc(argv1);
	printf("### Testing rte_mp_disable() reject:\n");
	if (rte_mp_disable()) {
		printf("Error: rte_mp_disable() has been accepted\n");
		ret |= -1;
	} else {
		printf("# Checked rte_mp_disable() is refused\n");
	}
	ret |= launch_proc(argv2);

	int status = launch_proc(argv3);

	if (status < 0 || !WIFEXITED(status) || WEXITSTATUS(status) == 0)
		ret = TEST_FAILED;
	status = launch_proc(argv4);
	if (status < 0 || !WIFEXITED(status) || WEXITSTATUS(status) == 0)
		ret = TEST_FAILED;

	if (rte_memzone_free(mz) != 0)
		ret = TEST_FAILED;
	return ret == 0 ? TEST_SUCCESS : TEST_FAILED;
}

/* Each secondary must create its own objects and release their names for the next one. */
static int
run_object_creation_tests(void)
{
	const unsigned size = 1024;
	const int socket_id = rte_socket_id();
	const struct rte_memzone *mz;
	struct rte_ring *ring;
	struct rte_mempool *pool;
	bool found;

	mz = rte_memzone_reserve("test_mz", size, socket_id, 0);
	TEST_ASSERT_NOT_NULL(mz, "Cannot reserve memzone: %s", rte_strerror(rte_errno));
	found = rte_memzone_lookup("test_mz") == mz;
	TEST_ASSERT_SUCCESS(rte_memzone_free(mz), "Cannot free memzone");
	TEST_ASSERT(found, "Memzone lookup failed");

	ring = rte_ring_create("test_ring", size, socket_id, 0);
	TEST_ASSERT_NOT_NULL(ring, "Cannot create ring: %s", rte_strerror(rte_errno));
	found = rte_ring_lookup("test_ring") == ring;
	rte_ring_free(ring);
	TEST_ASSERT(found, "Ring lookup failed");

	pool = rte_mempool_create("test_mp", size, 64, 64, 32, NULL, NULL, NULL, NULL,
			socket_id, 0);
	TEST_ASSERT_NOT_NULL(pool, "Cannot create mempool: %s", rte_strerror(rte_errno));
	found = rte_mempool_lookup("test_mp") == pool;
	rte_mempool_free(pool);
	TEST_ASSERT(found, "Mempool lookup failed");

#ifdef RTE_LIB_HASH
	const struct rte_hash_parameters hash_params = {
		.name = "test_mp_hash",
		.entries = size,
		.key_len = sizeof(uint32_t),
		.socket_id = socket_id,
	};
	const struct rte_fbk_hash_params fbk_params = {
		.name = "test_fbk_mp_hash",
		.entries = size,
		.entries_per_bucket = 4,
		.socket_id = socket_id,
	};
	struct rte_hash *hash;
	struct rte_fbk_hash_table *fbk;

	hash = rte_hash_create(&hash_params);
	TEST_ASSERT_NOT_NULL(hash, "Cannot create hash table: %s", rte_strerror(rte_errno));
	found = rte_hash_find_existing(hash_params.name) == hash;
	rte_hash_free(hash);
	TEST_ASSERT(found, "Hash table lookup failed");

	fbk = rte_fbk_hash_create(&fbk_params);
	TEST_ASSERT_NOT_NULL(fbk, "Cannot create FBK hash table: %s", rte_strerror(rte_errno));
	found = rte_fbk_hash_find_existing(fbk_params.name) == fbk;
	rte_fbk_hash_free(fbk);
	TEST_ASSERT(found, "FBK hash table lookup failed");
#endif

#ifdef RTE_LIB_LPM
	const struct rte_lpm_config config = {
		.max_rules = size,
		.number_tbl8s = 256,
	};
	struct rte_lpm *lpm;

	lpm = rte_lpm_create("test_lpm", socket_id, &config);
	TEST_ASSERT_NOT_NULL(lpm, "Cannot create LPM table: %s", rte_strerror(rte_errno));
	found = rte_lpm_find_existing("test_lpm") == lpm;
	rte_lpm_free(lpm);
	TEST_ASSERT(found, "LPM table lookup failed");
#endif

	return TEST_SUCCESS;
}

/* if called in a primary process, just spawns off a secondary process to
 * run validation tests - which brings us right back here again...
 * if called in a secondary process, this runs a series of API tests to check
 * how things run in a secondary instance.
 */
int
test_mp_secondary(void)
{
	const struct rte_memzone *mz;
	int ret;

	if (rte_eal_process_type() == RTE_PROC_PRIMARY) {
		TEST_ASSERT_NULL(getenv(RECURSIVE_ENV_VAR), "Child started as another primary");
		ret = check_mp_support();
		if (ret != TEST_SUCCESS)
			return ret;
		return run_secondary_instances();
	}

	printf("IN SECONDARY PROCESS\n");
	mz = rte_memzone_lookup(PRIMARY_ZONE);
	TEST_ASSERT_NOT_NULL(mz, "Cannot find the primary process ID");
	TEST_ASSERT_EQUAL(*(const pid_t *)mz->addr, getppid(), "Mapped another primary's memory");
	return run_object_creation_tests();
}

#endif

REGISTER_FAST_TEST(multiprocess_autotest, NOHUGE_SKIP, ASAN_SKIP, test_mp_secondary);
