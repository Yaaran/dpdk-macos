/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright(c) 2026 Michael David
 */

#include <stdio.h>
#include <unistd.h>
#include <fcntl.h>

#include <rte_common.h>
#include <rte_epoll.h>

#include "test.h"

/*
 * The wait calls a worker sleeps in: a descriptor added with an
 * edge-triggered event wakes the waiter once when it becomes readable, the
 * waiter gets the data the event was added with, a second add is refused,
 * and nothing wakes it after the descriptor is removed.
 */
#if defined(RTE_EXEC_ENV_LINUX) || defined(RTE_EXEC_ENV_DARWIN)

#ifdef RTE_EXEC_ENV_LINUX
#include <sys/epoll.h>
#define TEST_EVENTS (EPOLLIN | EPOLLET)
#define TEST_ADD EPOLL_CTL_ADD
#define TEST_DEL EPOLL_CTL_DEL
#else
#define TEST_EVENTS (0x001u | (1u << 31))
#define TEST_ADD 1
#define TEST_DEL 2
#endif

static int
test_epoll(void)
{
	struct rte_epoll_event watched[2], woken[4];
	int first[2], second[2], data[2] = { 11, 22 };
	char byte = 'x';
	int ret, i;

	if (pipe(first) < 0 || pipe(second) < 0) {
		printf("cannot create pipes\n");
		return TEST_FAILED;
	}
	fcntl(first[0], F_SETFL, O_NONBLOCK);
	fcntl(second[0], F_SETFL, O_NONBLOCK);
	memset(watched, 0, sizeof(watched));
	for (i = 0; i < 2; i++) {
		watched[i].epdata.event = TEST_EVENTS;
		watched[i].epdata.data = &data[i];
	}
	ret = rte_epoll_ctl(RTE_EPOLL_PER_THREAD, TEST_ADD, first[0], &watched[0]);
	TEST_ASSERT_EQUAL(ret, 0, "add of the first descriptor failed: %d", ret);
	ret = rte_epoll_ctl(RTE_EPOLL_PER_THREAD, TEST_ADD, second[0], &watched[1]);
	TEST_ASSERT_EQUAL(ret, 0, "add of the second descriptor failed: %d", ret);
	ret = rte_epoll_ctl(RTE_EPOLL_PER_THREAD, TEST_ADD, first[0], &watched[0]);
	TEST_ASSERT_EQUAL(ret, -EEXIST, "a second add was not refused: %d", ret);

	ret = rte_epoll_wait(RTE_EPOLL_PER_THREAD, woken, RTE_DIM(woken), 0);
	TEST_ASSERT_EQUAL(ret, 0, "woken with nothing readable: %d", ret);

	TEST_ASSERT_EQUAL(write(second[1], &byte, 1), 1, "write failed");
	ret = rte_epoll_wait(RTE_EPOLL_PER_THREAD, woken, RTE_DIM(woken), 1000);
	TEST_ASSERT_EQUAL(ret, 1, "not woken by the readable descriptor: %d", ret);
	TEST_ASSERT(woken[0].fd == second[0] && woken[0].epdata.data == &data[1],
		    "woken with the wrong descriptor or data");
	/* Edge-triggered: the byte is still unread, and it does not wake again. */
	ret = rte_epoll_wait(RTE_EPOLL_PER_THREAD, woken, RTE_DIM(woken), 50);
	TEST_ASSERT_EQUAL(ret, 0, "woken twice for one edge: %d", ret);

	TEST_ASSERT_EQUAL(write(first[1], &byte, 1), 1, "write failed");
	TEST_ASSERT_EQUAL(write(second[1], &byte, 1), 1, "write failed");
	ret = rte_epoll_wait(RTE_EPOLL_PER_THREAD, woken, RTE_DIM(woken), 1000);
	TEST_ASSERT_EQUAL(ret, 2, "two readable descriptors gave %d", ret);

	ret = rte_epoll_ctl(RTE_EPOLL_PER_THREAD, TEST_DEL, first[0], &watched[0]);
	TEST_ASSERT_EQUAL(ret, 0, "removal failed: %d", ret);
	TEST_ASSERT_EQUAL(write(first[1], &byte, 1), 1, "write failed");
	ret = rte_epoll_wait(RTE_EPOLL_PER_THREAD, woken, RTE_DIM(woken), 50);
	TEST_ASSERT_EQUAL(ret, 0, "woken by a removed descriptor: %d", ret);
	ret = rte_epoll_ctl(RTE_EPOLL_PER_THREAD, TEST_DEL, second[0], &watched[1]);
	TEST_ASSERT_EQUAL(ret, 0, "removal failed: %d", ret);

	close(first[0]); close(first[1]); close(second[0]); close(second[1]);
	return TEST_SUCCESS;
}

#else

static int
test_epoll(void)
{
	printf("epoll wait not supported on this platform, skipping test\n");
	return TEST_SKIPPED;
}

#endif

REGISTER_FAST_TEST(epoll_autotest, NOHUGE_OK, ASAN_OK, test_epoll);
