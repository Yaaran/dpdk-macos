/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright (c) 2026 Michael David
 */

#ifndef RTE_EAL_DARWIN_H
#define RTE_EAL_DARWIN_H

/**
 * @file
 * What only the macOS environment has.
 */

#include <stddef.h>

#include <rte_common.h>
#include <rte_compat.h>

#ifdef __cplusplus
extern "C" {
#endif

/**
 * Make memory reachable by a device and say where the device finds it:
 * one segment, or several that follow one another, which then are at I/O
 * addresses that follow one another too.
 * macOS chooses the address: it is not the virtual address.
 */
typedef int (*rte_eal_darwin_dma_map_t)(void *addr, size_t len, rte_iova_t *iova, void *arg);
/**
 * Take memory away from the device again. Called for one segment at a time,
 * also for segments that were mapped together.
 */
typedef void (*rte_eal_darwin_dma_unmap_t)(void *addr, size_t len, void *arg);

/**
 * Have every memory segment, those that exist and those to come, mapped for
 * a device. The I/O address of a segment becomes what the map function returns.
 * One mapper at a time. Both callbacks are required. If a mapping fails,
 * the previous mappings from this attempt are undone, the segment addresses
 * are unchanged and another registration may be attempted.
 *
 * @return
 *   0 on success, negative errno otherwise: -ENOTSUP in a secondary process,
 *   -EINVAL for a missing callback, -EBUSY if a mapper is already registered,
 *   -ENOMEM if bookkeeping allocation fails, or the map function's error.
 */
__rte_internal
int rte_eal_darwin_dma_register(rte_eal_darwin_dma_map_t map,
		rte_eal_darwin_dma_unmap_t unmap, void *arg);

/**
 * The NUMA socket whose memory, and no other, is mapped for devices
 * (socket 0 with the EAL option --nodma-socket), or SOCKET_ID_ANY when all memory is mapped.
 * A device that needs its memory mapped sits on this socket.
 */
__rte_internal
int rte_eal_darwin_dma_socket(void);

#ifdef __cplusplus
}
#endif

#endif /* RTE_EAL_DARWIN_H */
