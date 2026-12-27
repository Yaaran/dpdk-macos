/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright(c) 2026 Michael David
 */

#ifndef RTE_PMD_HOSTIF_H
#define RTE_PMD_HOSTIF_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/**
 * What the user chose in macOS for the link of the interface, since the last
 * call. The port only tells: the application does it to the card it bridges.
 *
 * @param port_id
 *   A net_hostif port, started.
 * @param speed
 *   The speed in Mb/s, 0 for automatic.
 * @param full_duplex
 *   1 for full duplex, 0 for half.
 * @return
 *   1 when there is a new choice, 0 when not, negative when the port is not one.
 */
int rte_pmd_hostif_wanted(uint16_t port_id, uint32_t *speed, uint32_t *full_duplex);

#ifdef __cplusplus
}
#endif

#endif
