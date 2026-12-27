/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright (c) 2026 Michael David
 */

#ifndef RTE_PCI_DARWIN_H
#define RTE_PCI_DARWIN_H

/**
 * @file
 * PCI devices of the PCIPass driver extension on macOS: memory of the
 * application's own.
 *
 * Such a device reaches memory only where it was mapped for it, at an I/O
 * address the system chooses. Memory of EAL is mapped as it is allocated,
 * and its I/O addresses are those rte_mem_virt2iova() gives. Memory from
 * elsewhere must be mapped with the functions below before any address in
 * it reaches the device: a device that reads an address nothing is mapped
 * at can be left unable to transmit until it is unplugged.
 */

#include <stddef.h>

#include <rte_common.h>
#include <rte_compat.h>

#ifdef __cplusplus
extern "C" {
#endif

struct rte_device;

/** Defined where rte_pci_darwin_dma_map() and rte_pci_darwin_dma_unmap() exist. */
#define RTE_PCI_DARWIN_DMA_MAP 1

/**
 * @warning
 * @b EXPERIMENTAL: this API may change without prior notice.
 *
 * Map memory for a device of the PCIPass extension.
 *
 * The range is one piece for the device: byte n of it is at I/O address
 * iova + n. The memory must stay allocated until it is unmapped. A device
 * reaches about 2 GiB in all, memory of EAL included.
 *
 * @param dev
 *   The device, probed: the one rte_eth_dev_info_get() gives for its port,
 *   or the device member of a struct rte_pci_device.
 * @param addr
 *   Start of the range, on a page boundary.
 * @param len
 *   Its length, a multiple of the page size.
 * @param iova
 *   Where the I/O address of the start is put.
 * @return
 *   0 on success. -ENOTSUP if the device is not a PCI device of the extension
 *   or is not mapped, -EINVAL for a range that is not made of whole pages or
 *   that overlaps one mapped already, -ENOMEM if the device cannot reach
 *   that much more or the system cannot map it in one piece.
 */
__rte_experimental
int rte_pci_darwin_dma_map(const struct rte_device *dev, void *addr, size_t len,
		rte_iova_t *iova);

/**
 * @warning
 * @b EXPERIMENTAL: this API may change without prior notice.
 *
 * Undo rte_pci_darwin_dma_map(). The device must no longer use the range.
 *
 * @param dev
 *   The device.
 * @param addr
 *   Start of the range, as it was mapped.
 * @param len
 *   Its length, as it was mapped.
 * @return
 *   0 on success, -ENOTSUP as for mapping, -ENOENT if there is no matching
 *   application mapping, -EIO if the extension failed to release it.
 *   On -EIO the range remains reserved and the caller can retry.
 */
__rte_experimental
int rte_pci_darwin_dma_unmap(const struct rte_device *dev, void *addr, size_t len);

#ifdef __cplusplus
}
#endif

#endif /* RTE_PCI_DARWIN_H */
