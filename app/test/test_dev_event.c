/* SPDX-License-Identifier: BSD-3-Clause */

#include <errno.h>

#include <rte_dev.h>

#include "test.h"

struct event_state {
	unsigned int calls;
	int unregister_ret;
};

/* Nest dispatch to reproduce two overlapping notifications without timing
 * dependencies. Returning from the inner callback must leave the outer one
 * protected until the dispatcher reacquires its lock.
 */
static void
device_event(const char *name, enum rte_dev_event_type event, void *arg)
{
	struct event_state *state = arg;

	state->calls++;
	if (event == RTE_DEV_EVENT_ADD) {
		rte_dev_event_callback_process(name, RTE_DEV_EVENT_REMOVE);
		state->unregister_ret = rte_dev_event_callback_unregister(name, device_event, arg);
	}
}

static int
test_dev_event(void)
{
	const char *name = "dev_event_test";
	struct event_state state = { 0 };
	int ret;

	ret = rte_dev_event_callback_register(name, device_event, &state);
	TEST_ASSERT_SUCCESS(ret, "callback registration returned %d", ret);
	rte_dev_event_callback_process(name, RTE_DEV_EVENT_ADD);
	ret = rte_dev_event_callback_unregister(name, device_event, &state);
	TEST_ASSERT_EQUAL(state.calls, 2U, "expected two notifications");
	TEST_ASSERT_EQUAL(state.unregister_ret, -EAGAIN, "active callback unregister returned %d",
			state.unregister_ret);
	TEST_ASSERT_EQUAL(ret, 1, "final unregister returned %d", ret);
	return TEST_SUCCESS;
}

REGISTER_FAST_TEST(dev_event_autotest, NOHUGE_OK, ASAN_OK, test_dev_event);
