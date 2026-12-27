/* SPDX-License-Identifier: BSD-3-Clause */

#ifndef _RTE_OS_H_
#define _RTE_OS_H_

/**
 * This header should contain any definition
 * which is not supported natively or named differently in macOS.
 */

#include <stdlib.h>            /* Declares alloca() */
#include <sys/queue.h>

#include <rte_config.h>

/* These macros are compatible with system's sys/queue.h. */
#define RTE_TAILQ_HEAD(name, type) TAILQ_HEAD(name, type)
#define RTE_TAILQ_ENTRY(type) TAILQ_ENTRY(type)
#define RTE_TAILQ_FOREACH(var, head, field) TAILQ_FOREACH(var, head, field)
#define RTE_TAILQ_FIRST(head) TAILQ_FIRST(head)
#define RTE_TAILQ_NEXT(elem, field) TAILQ_NEXT(elem, field)
#define RTE_STAILQ_HEAD(name, type) STAILQ_HEAD(name, type)
#define RTE_STAILQ_ENTRY(type) STAILQ_ENTRY(type)

/*
 * macOS has no CPU sets and no way to bind a thread to a CPU. The set is
 * kept as a record of what was asked for; see lib/eal/darwin/eal_thread.c.
 */
#ifndef CPU_SETSIZE
#define CPU_SETSIZE RTE_MAX_LCORE
#endif

#define _RTE_CPU_BITS_PER_SET (sizeof(long long) * 8)
#define _RTE_CPU_NUM_SETS (((CPU_SETSIZE) + _RTE_CPU_BITS_PER_SET - 1) / _RTE_CPU_BITS_PER_SET)
#define _RTE_CPU_WHICH_SET(b) ((b) / _RTE_CPU_BITS_PER_SET)
#define _RTE_CPU_WHICH_BIT(b) ((b) & (_RTE_CPU_BITS_PER_SET - 1))

typedef struct _rte_cpuset_s {
	long long _bits[_RTE_CPU_NUM_SETS];
} rte_cpuset_t;
#define RTE_HAS_CPUSET

/* Code written for other systems names the type this way. */
typedef rte_cpuset_t cpu_set_t;

#define _RTE_CPU_MASK(b) (1ULL << _RTE_CPU_WHICH_BIT(b))
#define CPU_SET(b, s) ((s)->_bits[_RTE_CPU_WHICH_SET(b)] |= _RTE_CPU_MASK(b))
#define CPU_CLR(b, s) ((s)->_bits[_RTE_CPU_WHICH_SET(b)] &= ~_RTE_CPU_MASK(b))
#define CPU_ISSET(b, s) (((s)->_bits[_RTE_CPU_WHICH_SET(b)] & _RTE_CPU_MASK(b)) != 0)

#define CPU_ZERO(s) \
do { \
	unsigned int _i; \
	for (_i = 0; _i < _RTE_CPU_NUM_SETS; _i++) \
		(s)->_bits[_i] = 0LL; \
} while (0)

static inline int
rte_cpuset_count(const rte_cpuset_t *s)
{
	unsigned int _i;
	int count = 0;

	for (_i = 0; _i < CPU_SETSIZE; _i++)
		if (CPU_ISSET(_i, s))
			count++;
	return count;
}
#define CPU_COUNT(s) rte_cpuset_count(s)

static inline int
rte_cpuset_equal(const rte_cpuset_t *a, const rte_cpuset_t *b)
{
	unsigned int _i;

	for (_i = 0; _i < _RTE_CPU_NUM_SETS; _i++)
		if (a->_bits[_i] != b->_bits[_i])
			return 0;
	return 1;
}
#define CPU_EQUAL(a, b) rte_cpuset_equal(a, b)

#define CPU_AND(dst, src1, src2) \
do { \
	unsigned int _i; \
	for (_i = 0; _i < _RTE_CPU_NUM_SETS; _i++) \
		(dst)->_bits[_i] = (src1)->_bits[_i] & (src2)->_bits[_i]; \
} while (0)

#define CPU_OR(dst, src1, src2) \
do { \
	unsigned int _i; \
	for (_i = 0; _i < _RTE_CPU_NUM_SETS; _i++) \
		(dst)->_bits[_i] = (src1)->_bits[_i] | (src2)->_bits[_i]; \
} while (0)

#define CPU_FILL(s) \
do { \
	unsigned int _i; \
	for (_i = 0; _i < _RTE_CPU_NUM_SETS; _i++) \
		(s)->_bits[_i] = -1LL; \
} while (0)

#define CPU_NOT(dst, src) \
do { \
	unsigned int _i; \
	for (_i = 0; _i < _RTE_CPU_NUM_SETS; _i++) \
		(dst)->_bits[_i] = (src)->_bits[_i] ^ -1LL; \
} while (0)

#define RTE_CPU_AND(dst, src1, src2) CPU_AND(dst, src1, src2)
#define RTE_CPU_OR(dst, src1, src2) CPU_OR(dst, src1, src2)
#define RTE_CPU_FILL(set) CPU_FILL(set)
#define RTE_CPU_NOT(dst, src) CPU_NOT(dst, src)

/*
 * Thread affinity records the requested CPUs. Unassigned threads report the
 * detected CPUs. Setting one's own affinity also requests interactive QoS.
 */
#include <pthread.h>
#include <string.h>

#ifdef __cplusplus
extern "C" {
#endif

int rte_darwin_thread_setaffinity(pthread_t thread, size_t size, const rte_cpuset_t *set);
int rte_darwin_thread_getaffinity(pthread_t thread, size_t size, rte_cpuset_t *set);

#ifdef __cplusplus
}
#endif

#define pthread_setaffinity_np(thread, size, set) rte_darwin_thread_setaffinity(thread, size, set)
#define pthread_getaffinity_np(thread, size, set) rte_darwin_thread_getaffinity(thread, size, set)

/* Zeroing the compiler may not remove. */
static inline void
rte_darwin_explicit_bzero(void *buf, size_t len)
{
	void *(*volatile zero)(void *, int, size_t) = memset;

	zero(buf, 0, len);
}
#define explicit_bzero(buf, len) rte_darwin_explicit_bzero(buf, len)

#endif /* _RTE_OS_H_ */
