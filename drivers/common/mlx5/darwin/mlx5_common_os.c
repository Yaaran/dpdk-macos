/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright 2020 Mellanox Technologies, Ltd
 */

#include <unistd.h>
#include <string.h>
#include <stdio.h>

#include <eal_export.h>
#include <rte_mempool.h>
#include <bus_pci_driver.h>
#include <rte_malloc.h>
#include <rte_errno.h>

#include "mlx5_devx_cmds.h"
#include "../mlx5_common_log.h"
#include "mlx5_common.h"
#include "mlx5_common_os.h"
#include "mlx5_malloc.h"

/**
 * Initialization routine for run-time dependency on external lib.
 */
void
mlx5_glue_constructor(void)
{
}

/**
 * Validate user arguments for remote PD and CTX.
 *
 * @param config
 *   Pointer to device configuration structure.
 *
 * @return
 *   0 on success, a negative errno value otherwise and rte_errno is set.
 */
int
mlx5_os_remote_pd_and_ctx_validate(struct mlx5_common_dev_config *config)
{
	int device_fd = config->device_fd;
	int pd_handle = config->pd_handle;

	if (pd_handle != MLX5_ARG_UNSET || device_fd != MLX5_ARG_UNSET) {
		DRV_LOG(ERR, "Remote PD and CTX is not supported on macOS.");
		rte_errno = ENOTSUP;
		return -rte_errno;
	}
	return 0;
}

/**
 * Release PD. Releases a given mlx5_pd object
 *
 * @param[in] cdev
 *   Pointer to the mlx5 device.
 *
 * @return
 *   Zero if pd is released successfully, negative number otherwise.
 */
int
mlx5_os_pd_release(struct mlx5_common_device *cdev)
{
	struct mlx5_pd *pd = cdev->pd;

	if (!pd)
		return -EINVAL;
	mlx5_devx_cmd_destroy(pd->obj);
	mlx5_free(pd);
	return 0;
}

/**
 * Allocate Protection Domain object and extract its pdn using DV API.
 *
 * @param[out] cdev
 *   Pointer to the mlx5 device.
 *
 * @return
 *   0 on success, a negative value otherwise.
 */
int
mlx5_os_pd_prepare(struct mlx5_common_device *cdev)
{
	struct mlx5_pd *pd;

	pd = mlx5_malloc(MLX5_MEM_ZERO, sizeof(*pd), 0, SOCKET_ID_ANY);
	if (!pd)
		return -1;
	struct mlx5_devx_obj *obj = mlx5_devx_cmd_alloc_pd(cdev->ctx);
	if (!obj) {
		mlx5_free(pd);
		return -1;
	}
	pd->obj = obj;
	pd->pdn = obj->id;
	pd->devx_ctx = cdev->ctx;
	cdev->pd = pd;
	cdev->pdn = pd->pdn;
	return 0;
}

/**
 * Look for DevX device that match to given rte_device.
 *
 * @param dev
 *   Pointer to the generic device.
 * @param devx_list
 *   Pointer to head of DevX devices list.
 * @param n
 *   Number of devices in given DevX devices list.
 *
 * @return
 *   A device match on success, NULL otherwise and rte_errno is set.
 */
static struct devx_device_bdf *
mlx5_os_get_devx_device(struct rte_device *dev,
			struct devx_device_bdf *devx_list, int n)
{
	struct rte_pci_device *pci_dev = RTE_BUS_DEVICE(dev, *pci_dev);
	const struct rte_pci_addr *addr = &pci_dev->addr;
	int i;

	/*
	 * IOKit already supplies the full PCI address. Querying a different
	 * function would open it just to return the same address as raw_bdf.
	 */
	for (i = 0; i < n; i++) {
		struct devx_device_bdf *bdf = &devx_list[i];

		if (addr->domain == (bdf->bus_id >> 8) &&
		    addr->bus == (bdf->bus_id & 0xff) &&
		    addr->devid == bdf->dev_id && addr->function == bdf->fn_id)
			return bdf;
	}
	DRV_LOG(WARNING, "No DevX device matches PCI device " PCI_PRI_FMT,
		addr->domain, addr->bus, addr->devid, addr->function);
	rte_errno = ENOENT;
	return NULL;
}

/* Use the connection we opened or attached to, including in a secondary. */
static int
mlx5_os_query_port(mlx5_context_st *ctx, const struct devx_device_bdf *bdf)
{
	int ret = rmx_query_port(ctx->devx_ctx, &ctx->mlx5_dev);

	if (ret != 0) {
		DRV_LOG(ERR, "Failed to query port %s: %s.", bdf->ifname, strerror(-ret));
		rte_errno = -ret;
		return ret;
	}
	ctx->mlx5_dev.raw_bdf = *bdf;
	return 0;
}

/**
 * Open the selected DevX device on macOS.
 *
 * @param cdev
 *   Pointer to mlx5 device structure.
 * @param classes
 *   Chosen classes come from user device arguments.
 *
 * @return
 *   0 on success, a negative errno value otherwise and rte_errno is set.
 */
int
mlx5_os_open_device(struct mlx5_common_device *cdev, uint32_t classes)
{
	struct devx_device_bdf *devx_bdf_dev = NULL;
	struct devx_device_bdf *devx_list;
	struct mlx5_context *mlx5_ctx = NULL;
	int n;

	if (classes != MLX5_CLASS_ETH && classes != MLX5_CLASS_CRYPTO) {
		DRV_LOG(ERR,
			"The chosen classes are not supported on macOS.");
		rte_errno = ENOTSUP;
		return -rte_errno;
	}
	errno = 0;
	devx_list = mlx5_glue->get_device_list(&n);
	if (devx_list == NULL) {
		rte_errno = errno ? errno : ENOSYS;
		DRV_LOG(ERR, "Cannot list devices, is DevX enabled?");
		return -rte_errno;
	}
	devx_bdf_dev = mlx5_os_get_devx_device(cdev->dev, devx_list, n);
	if (devx_bdf_dev == NULL)
		goto error;
	/* Try to open DevX device with DV. */
	mlx5_ctx = mlx5_glue->open_device(devx_bdf_dev);
	if (mlx5_ctx == NULL) {
		rte_errno = errno;
		DRV_LOG(ERR, "Failed to open DevX device.");
		goto error;
	}
	if (mlx5_os_query_port(mlx5_ctx, devx_bdf_dev) != 0)
		goto error;
	if (cdev->config.share_port) {
		int ret = rmx_set_port_mode(mlx5_ctx->devx_ctx, RMX_PORT_AHEAD);

		if (ret != 0) {
			DRV_LOG(ERR, "Cannot share the port with macOS: %s.",
				strerror(-ret));
			rte_errno = -ret;
			goto error;
		}
		DRV_LOG(INFO, "Port shared with macOS: flow rules are met first, the rest stays with macOS.");
	}
	cdev->config.devx = 1;
	cdev->ctx = mlx5_ctx;
	mlx5_glue->free_device_list(devx_list);
	return 0;
error:
	if (mlx5_ctx != NULL)
		claim_zero(mlx5_glue->close_device(mlx5_ctx));
	mlx5_glue->free_device_list(devx_list);
	return -rte_errno;
}

/**
 * The name a secondary process attaches to this device's channel by.
 *
 * @param ctx
 *   The primary's device context.
 * @param[out] name
 *   The name.
 *
 * @return
 *   0 on success, a negative errno value otherwise.
 */
RTE_EXPORT_INTERNAL_SYMBOL(mlx5_os_share_device)
int
mlx5_os_share_device(void *ctx, uint64_t *name)
{
	if (ctx == NULL)
		return -EINVAL;
	return rmx_share(((mlx5_context_st *)ctx)->devx_ctx, name);
}

/**
 * A secondary process's own connection to the channel the primary opened.
 *
 * It reaches the objects the primary made, and nothing the primary holds
 * needs to be read from the primary's own memory. Closed with
 * mlx5_os_detach_device(); what the primary made stays.
 *
 * @param dev
 *   The device, as this process found it.
 * @param name
 *   The channel's name, from the primary.
 *
 * @return
 *   A device context, NULL otherwise and rte_errno is set.
 */
RTE_EXPORT_INTERNAL_SYMBOL(mlx5_os_attach_device)
void *
mlx5_os_attach_device(struct rte_device *dev, uint64_t name)
{
	struct devx_device_bdf *devx_bdf_dev;
	struct devx_device_bdf *devx_list;
	mlx5_context_st *mlx5_ctx = NULL;
	int n, ret;

	errno = 0;
	devx_list = mlx5_glue->get_device_list(&n);
	if (devx_list == NULL) {
		rte_errno = errno ? errno : ENOSYS;
		return NULL;
	}
	devx_bdf_dev = mlx5_os_get_devx_device(dev, devx_list, n);
	if (devx_bdf_dev == NULL)
		goto error;
	mlx5_ctx = calloc(1, sizeof(*mlx5_ctx));
	if (mlx5_ctx == NULL) {
		rte_errno = ENOMEM;
		goto error;
	}
	mlx5_ctx->devx_ctx = rmx_attach_device(devx_bdf_dev, name);
	if (mlx5_ctx->devx_ctx == NULL) {
		rte_errno = errno;
		DRV_LOG(ERR, "Cannot attach to the primary's device: %s.",
			strerror(rte_errno));
		goto error;
	}
	if (mlx5_os_query_port(mlx5_ctx, devx_bdf_dev) != 0)
		goto error;
	/* The common close path takes the send queue lock on detach. */
	ret = pthread_mutex_init(&mlx5_ctx->sq_lock, NULL);
	if (ret != 0) {
		rte_errno = ret;
		goto error;
	}
	mlx5_glue->free_device_list(devx_list);
	return mlx5_ctx;
error:
	if (mlx5_ctx != NULL && mlx5_ctx->devx_ctx != NULL)
		rmx_close_device(mlx5_ctx->devx_ctx);
	free(mlx5_ctx);
	mlx5_glue->free_device_list(devx_list);
	return NULL;
}

RTE_EXPORT_INTERNAL_SYMBOL(mlx5_os_detach_device)
void
mlx5_os_detach_device(void *ctx)
{
	if (ctx != NULL)
		claim_zero(mlx5_glue->close_device(ctx));
}

/**
 * API function to obtain a new MLX5 context for a given common device.
 *
 * This function provides a port-agnostic context for a physical device, enabling the
 * device to create and manage resources that can be initialized when a port starts and
 * released when another port stops.
 *
 * For Windows, it creates a new context for the device regardless to existing context.
 *
 * @param cdev
 *   Pointer to the mlx5 device structure.
 *
 * @return
 *   Pointer to an `ibv_context` on success, or NULL on failure, with `rte_errno` set.
 */
RTE_EXPORT_INTERNAL_SYMBOL(mlx5_os_get_physical_device_ctx)
void *
mlx5_os_get_physical_device_ctx(struct mlx5_common_device *cdev)
{
	struct mlx5_common_device temp = {
		.dev = cdev->dev,
	};

	if (mlx5_os_open_device(&temp, MLX5_CLASS_ETH) < 0) {
		DRV_LOG(ERR, "Failed to duplicate DevX device \"%s\": %s",
			mlx5_os_get_ctx_device_name(cdev->ctx),
			rte_strerror(rte_errno));
		return NULL;
	}
	return (void *)temp.ctx;
}

/**
 * Register umem.
 *
 * @param[in] ctx
 *   Pointer to context.
 * @param[in] addr
 *   Pointer to memory start address.
 * @param[in] size
 *   Size of the memory to register.
 * @param[out] access
 *   UMEM access type
 *
 * @return
 *   umem on successful registration, NULL and errno otherwise
 */
RTE_EXPORT_INTERNAL_SYMBOL(mlx5_os_umem_reg)
void *
mlx5_os_umem_reg(void *ctx, void *addr, size_t size, uint32_t access)
{
	struct mlx5_devx_umem *umem;

	umem = mlx5_malloc(MLX5_MEM_ZERO,
		(sizeof(*umem)), 0, SOCKET_ID_ANY);
	if (!umem) {
		errno = ENOMEM;
		return NULL;
	}
	umem->umem_hdl = mlx5_glue->devx_umem_reg(ctx, addr, size, access,
		&umem->umem_id);
	if (!umem->umem_hdl) {
		mlx5_free(umem);
		return NULL;
	}
	umem->addr = addr;
	return umem;
}

/**
 * Deregister umem.
 *
 * @param[in] pumem
 *   Pointer to umem.
 *
 * @return
 *   0 on successful release, negative number otherwise
 */
RTE_EXPORT_INTERNAL_SYMBOL(mlx5_os_umem_dereg)
int
mlx5_os_umem_dereg(void *pumem)
{
	struct mlx5_devx_umem *umem;
	int err = 0;

	if (!pumem)
		return err;
	umem = pumem;
	if (umem->umem_hdl)
		err = mlx5_glue->devx_umem_dereg(umem->umem_hdl);
	mlx5_free(umem);
	return err;
}

/**
 * Register mr. Given protection domain pointer, pointer to addr and length
 * register the memory region.
 *
 * @param[in] pd
 *   Pointer to protection domain context (type mlx5_pd).
 * @param[in] addr
 *   Pointer to memory start address (type devx_device_ctx).
 * @param[in] length
 *   Length of the memory to register.
 * @param[out] pmd_mr
 *   pmd_mr struct set with lkey, address, length, pointer to mr object, mkey
 *
 * @return
 *   0 on successful registration, -1 otherwise
 */
RTE_EXPORT_INTERNAL_SYMBOL(mlx5_os_reg_mr)
int
mlx5_os_reg_mr(void *pd,
	       void *addr, size_t length, struct mlx5_pmd_mr *pmd_mr)
{
	struct mlx5_devx_mkey_attr mkey_attr;
	struct mlx5_pd *mlx5_pd = (struct mlx5_pd *)pd;
	struct mlx5_hca_attr attr = { 0 };
	struct mlx5_devx_obj *mkey;
	void *obj;

	if (!pd || !addr) {
		rte_errno = EINVAL;
		return -1;
	}
	if (mlx5_devx_cmd_query_hca_attr(mlx5_pd->devx_ctx, &attr))
		return -1;
	obj = mlx5_os_umem_reg(mlx5_pd->devx_ctx, addr, length,
			       IBV_ACCESS_LOCAL_WRITE);
	if (!obj)
		return -1;
	memset(&mkey_attr, 0, sizeof(mkey_attr));
	mkey_attr.addr = (uintptr_t)addr;
	mkey_attr.size = length;
	mkey_attr.umem_id = ((struct mlx5_devx_umem *)(obj))->umem_id;
	mkey_attr.pd = mlx5_pd->pdn;
	if (!mlx5_haswell_broadwell_cpu) {
		mkey_attr.relaxed_ordering_write = attr.relaxed_ordering_write;
		mkey_attr.relaxed_ordering_read =
			attr.relaxed_ordering_read || attr.pci_relaxed_ordered_read;
		if (attr.mkc_order_write_after_write_ro_only)
			mlx5_devx_mkey_attr_set_ordering(&mkey_attr, &attr);
	}
	mkey = mlx5_devx_cmd_mkey_create(mlx5_pd->devx_ctx, &mkey_attr);
	if (!mkey) {
		claim_zero(mlx5_os_umem_dereg(obj));
		return -1;
	}
	pmd_mr->addr = addr;
	pmd_mr->len = length;
	pmd_mr->obj = obj;
	pmd_mr->mkey = mkey;
	pmd_mr->lkey = pmd_mr->mkey->id;
	return 0;
}

/**
 * De-register mr.
 *
 * @param[in] pmd_mr
 *  Pointer to PMD mr object
 */
RTE_EXPORT_INTERNAL_SYMBOL(mlx5_os_dereg_mr)
void
mlx5_os_dereg_mr(struct mlx5_pmd_mr *pmd_mr)
{
	if (!pmd_mr)
		return;
	if (pmd_mr->mkey)
		claim_zero(mlx5_devx_cmd_destroy(pmd_mr->mkey));
	if (pmd_mr->obj)
		claim_zero(mlx5_os_umem_dereg(pmd_mr->obj));
	memset(pmd_mr, 0, sizeof(*pmd_mr));
}

RTE_EXPORT_INTERNAL_SYMBOL(mlx5_os_alloc_null_mr)
struct mlx5_pmd_mr *
mlx5_os_alloc_null_mr(struct rte_device *dev, void *pd)
{
	RTE_SET_USED(dev);
	RTE_SET_USED(pd);
	return NULL;
}

RTE_EXPORT_INTERNAL_SYMBOL(mlx5_os_free_null_mr)
void
mlx5_os_free_null_mr(struct mlx5_pmd_mr *null_mr)
{
	RTE_SET_USED(null_mr);
}

/*
 * In Windows, no need to wrap the MR, no known issue for it in kernel.
 * Use the regular function to create direct MR.
 */
RTE_EXPORT_INTERNAL_SYMBOL(mlx5_os_wrapped_mkey_create)
int
mlx5_os_wrapped_mkey_create(void *ctx, void *pd, uint32_t pdn, void *addr,
			    size_t length, struct mlx5_pmd_wrapped_mr *wpmd_mr)
{
	struct mlx5_pmd_mr pmd_mr = {0};
	int ret = mlx5_os_reg_mr(pd, addr, length, &pmd_mr);

	(void)pdn;
	(void)ctx;
	if (ret != 0)
		return -1;
	wpmd_mr->addr = addr;
	wpmd_mr->len = length;
	wpmd_mr->obj = pmd_mr.obj;
	wpmd_mr->imkey = pmd_mr.mkey;
	wpmd_mr->lkey = pmd_mr.mkey->id;
	return 0;
}

RTE_EXPORT_INTERNAL_SYMBOL(mlx5_os_wrapped_mkey_destroy)
void
mlx5_os_wrapped_mkey_destroy(struct mlx5_pmd_wrapped_mr *wpmd_mr)
{
	struct mlx5_pmd_mr pmd_mr;

	if (!wpmd_mr)
		return;
	pmd_mr.addr = wpmd_mr->addr;
	pmd_mr.len = wpmd_mr->len;
	pmd_mr.obj = wpmd_mr->obj;
	pmd_mr.mkey = wpmd_mr->imkey;
	pmd_mr.lkey = wpmd_mr->lkey;
	mlx5_os_dereg_mr(&pmd_mr);
	memset(wpmd_mr, 0, sizeof(*wpmd_mr));
}
