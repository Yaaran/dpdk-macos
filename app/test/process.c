/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright(c) 2010-2014 Intel Corporation
 */

#define ALLOW_INTERNAL_API

#include <errno.h>  /* errno */
#include <limits.h> /* PATH_MAX */
#ifndef RTE_EXEC_ENV_WINDOWS
#include <sys/wait.h>
#endif
#include <stdlib.h> /* NULL */
#include <string.h> /* strerror */
#include <unistd.h>
#include <dirent.h>

#include <rte_string_fns.h> /* strlcpy */
#include <rte_devargs.h>
#include <rte_eal.h>
#include <rte_errno.h>
#include <rte_lcore.h>

#include "test.h"
#include "process.h"

#define PREFIX_ALLOW "--allow="
#define PREFIX_DRIVER_PATH "--driver-path="

static int
mp_probe(const struct rte_mp_msg *msg __rte_unused, const void *peer __rte_unused)
{
	return 0;
}

int
check_mp_support(void)
{
	if (rte_eal_has_hugepages() == 0)
		return TEST_SKIPPED;
	/* A secondary cannot join a primary using --no-shconf or --in-memory. */
	if (rte_mp_action_register("test_mp_probe", mp_probe) != 0)
		return rte_errno == ENOTSUP ? TEST_SKIPPED : TEST_FAILED;
	rte_mp_action_unregister("test_mp_probe");
	return TEST_SUCCESS;
}

int
process_lcore_arg(unsigned int lcore, char *buf, size_t len)
{
	rte_cpuset_t cpus = rte_lcore_cpuset(lcore);
	unsigned int cpu;
	int ret;

	/* A remapped lcore ID need not be a valid CPU number. */
	for (cpu = 0; cpu < CPU_SETSIZE; cpu++)
		if (CPU_ISSET(cpu, &cpus))
			break;
	if (cpu == CPU_SETSIZE)
		return TEST_FAILED;
	ret = snprintf(buf, len, "%u@%u", lcore, cpu);
	return ret < 0 || (size_t)ret >= len ? TEST_FAILED : TEST_SUCCESS;
}

static int
add_parameter_allow(char **argv, int max_capacity)
{
	struct rte_devargs *devargs;
	int count = 0;

	RTE_EAL_DEVARGS_FOREACH(NULL, devargs) {
		if (devargs->type != RTE_DEVTYPE_ALLOWED || devargs->name[0] == '\0')
			continue;

		if (devargs->data == NULL || strlen(devargs->data) == 0) {
			if (asprintf(&argv[count], PREFIX_ALLOW"%s", devargs->name) < 0)
				break;
		} else {
			if (asprintf(&argv[count], PREFIX_ALLOW"%s,%s",
					 devargs->name, devargs->data) < 0)
				break;
		}

		if (++count == max_capacity)
			break;
	}

	return count;
}

static int
add_parameter_driver_path(char **argv, int max_capacity)
{
	const char *driver_path;
	int count = 0;

	RTE_EAL_DRIVER_PATH_FOREACH(driver_path, true) {
		if (asprintf(&argv[count], PREFIX_DRIVER_PATH"%s", driver_path) < 0)
			break;

		if (++count == max_capacity)
			break;
	}

	return count;
}

int
process_dup(const char *const argv[], int numargs, const char *env_value)
{
	int num;
	char **argv_cpy;
	char no_pci_arg[] = "--no-pci";
	bool no_pci = false;
	pid_t pid;
	int allow_num;
	int driver_path_num;
	int argv_num;
	int i, status;

#ifdef RTE_EXEC_ENV_DARWIN
	/* A test run without PCI must not probe PCIPass devices in a child. */
	no_pci = rte_eal_has_pci() == 0;
	for (i = 0; i < numargs && no_pci; i++)
		if (strcmp(argv[i], no_pci_arg) == 0)
			no_pci = false;
#endif
	fflush(stdout);
	pid = fork();
	if (pid < 0)
		return -1;
	else if (pid == 0) {
		allow_num = rte_devargs_type_count(RTE_DEVTYPE_ALLOWED);
		driver_path_num = rte_eal_driver_path_count(true);
		argv_num = numargs + allow_num + driver_path_num + no_pci + 1;
		argv_cpy = calloc(argv_num, sizeof(char *));
		if (!argv_cpy)
			rte_panic("Memory allocation failed\n");

		/* make a copy of the arguments to be passed to exec */
		for (i = 0; i < numargs; i++) {
			argv_cpy[i] = strdup(argv[i]);
			if (argv_cpy[i] == NULL)
				rte_panic("Error dup args\n");
		}
		num = numargs;
		if (no_pci)
			argv_cpy[num++] = no_pci_arg;
		if (allow_num > 0)
			num += add_parameter_allow(&argv_cpy[num], allow_num);

		if (driver_path_num > 0) {
			int added = add_parameter_driver_path(&argv_cpy[num], driver_path_num);
			num += added;
		}

#ifdef RTE_EXEC_ENV_LINUX
		{
			const char *procdir = "/proc/self/fd/";
			struct dirent *dirent;
			char *endptr;
			int fd, fdir;
			DIR *dir;

			/* close all open file descriptors, check /proc/self/fd
			 * to only call close on open fds. Exclude fds 0, 1 and
			 * 2
			 */
			dir = opendir(procdir);
			if (dir == NULL) {
				rte_panic("Error opening %s: %s\n", procdir,
						strerror(errno));
			}

			fdir = dirfd(dir);
			if (fdir < 0) {
				status = errno;
				closedir(dir);
				rte_panic("Error %d obtaining fd for dir %s: %s\n",
						fdir, procdir,
						strerror(status));
			}

			while ((dirent = readdir(dir)) != NULL) {

				if (strcmp(dirent->d_name, ".") == 0 ||
					strcmp(dirent->d_name, "..") == 0)
					continue;

				errno = 0;
				fd = strtol(dirent->d_name, &endptr, 10);
				if (errno != 0 || endptr[0] != '\0') {
					printf("Error converting name fd %d %s:\n",
						fd, dirent->d_name);
					continue;
				}

				if (fd == fdir || fd <= 2)
					continue;

				close(fd);
			}
			closedir(dir);
		}
#endif
		printf("Running binary with argv[]:");
		for (i = 0; i < num; i++)
			printf("'%s' ", argv_cpy[i]);
		printf("\n");
		fflush(stdout);

		/* set the environment variable */
		if (setenv(RECURSIVE_ENV_VAR, env_value, 1) != 0)
			rte_panic("Cannot export environment variable\n");
		if (execv(argv_cpy[0], argv_cpy) < 0)
			rte_panic("Cannot exec: %s\n", strerror(errno));
	}
	while (waitpid(pid, &status, 0) < 0) {
		if (errno != EINTR) {
			status = -1;
			break;
		}
	}
	return status;
}

#if !defined(RTE_EXEC_ENV_LINUX) && !defined(RTE_EXEC_ENV_DARWIN)
const char *
file_prefix_arg(void)
{
	return "";
}
#else
char *
get_current_prefix(char *prefix, int size)
{
	rte_basename(rte_eal_get_runtime_dir(), prefix, size);
	return prefix;
}

/* Return a --file-prefix=XXXX argument */
const char *
file_prefix_arg(void)
{
	static char prefix[NAME_MAX + sizeof("--file-prefix=")];
	char tmp[NAME_MAX];

	snprintf(prefix, sizeof(prefix), "--file-prefix=%s",
			get_current_prefix(tmp, sizeof(tmp)));
	return prefix;
}
#endif
