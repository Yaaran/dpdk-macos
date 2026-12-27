/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright(c) 2010-2014 Intel Corporation
 */

#ifndef _PROCESS_H_
#define _PROCESS_H_

#include <stddef.h>
#include <stdint.h>

/*
 * launches a second copy of the test process using the given argv parameters,
 * which should include argv[0] as the process name. To identify in the
 * subprocess the source of the call, the env_value parameter is set in the
 * environment as $RTE_TEST
 */
int process_dup(const char *const argv[], int numargs, const char *env_value);

/* Return TEST_SKIPPED when the primary cannot share memory with a secondary. */
int check_mp_support(void);

/* Format one --lcores mapping using a CPU assigned to this lcore. */
int process_lcore_arg(unsigned int lcore, char *buf, size_t len);

/*
 * Return a --file-prefix=XXXX argument
 * Return an empty string on systems without file prefixes.
 */
const char *file_prefix_arg(void);

#if defined(RTE_EXEC_ENV_LINUX) || defined(RTE_EXEC_ENV_DARWIN)
/* Get current hugepage file prefix */
char *get_current_prefix(char *prefix, int size);
#endif

#endif /* _PROCESS_H_ */
