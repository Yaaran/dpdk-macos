/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright 2020 Mellanox Technologies, Ltd
 */

#include <stdio.h>
#include <time.h>
#include <unistd.h>

#include <rte_eal.h>
#include <ethdev_driver.h>
#include <rte_string_fns.h>

#include <mlx5_common_mp.h>
#include <mlx5_common_mr.h>
#include <mlx5_malloc.h>

#include "mlx5.h"
#include "mlx5_rxtx.h"
#include "mlx5_rx.h"
#include "mlx5_tx.h"
#include "mlx5_utils.h"

/*
 * The messages between a primary process and its secondaries, as on Linux,
 * from which this comes. One thing differs: Linux hands a secondary the
 * device's file descriptor, here the primary answers with the name of its
 * driver channel and the secondary opens a connection of its own to it.
 */

/**
 * Handle a port-agnostic message.
 *
 * @return
 *   0 on success, 1 when message is not port-agnostic, (-1) on error.
 */
static int
mlx5_mp_os_handle_port_agnostic(const struct rte_mp_msg *mp_msg,
				const void *peer)
{
	struct rte_mp_msg mp_res;
	struct mlx5_mp_param *res = (struct mlx5_mp_param *)mp_res.param;
	const struct mlx5_mp_param *param =
		(const struct mlx5_mp_param *)mp_msg->param;
	const struct mlx5_mp_arg_mr_manage *mng = &param->args.mr_manage;
	struct mr_cache_entry entry;
	uint32_t lkey;

	switch (param->type) {
	case MLX5_MP_REQ_CREATE_MR:
		mp_init_port_agnostic_msg(&mp_res, param->type);
		lkey = mlx5_mr_create(mng->cdev, &mng->cdev->mr_scache, &entry,
				      mng->addr);
		if (lkey == UINT32_MAX)
			res->result = -rte_errno;
		return rte_mp_reply(&mp_res, peer);
	case MLX5_MP_REQ_MEMPOOL_REGISTER:
		mp_init_port_agnostic_msg(&mp_res, param->type);
		res->result = mlx5_mr_mempool_register(mng->cdev, mng->mempool,
						       mng->is_extmem);
		return rte_mp_reply(&mp_res, peer);
	case MLX5_MP_REQ_MEMPOOL_UNREGISTER:
		mp_init_port_agnostic_msg(&mp_res, param->type);
		res->result = mlx5_mr_mempool_unregister(mng->cdev,
							 mng->mempool);
		return rte_mp_reply(&mp_res, peer);
	default:
		return 1;
	}
	return -1;
}

int
mlx5_mp_os_primary_handle(const struct rte_mp_msg *mp_msg, const void *peer)
{
	struct rte_mp_msg mp_res;
	struct mlx5_mp_param *res = (struct mlx5_mp_param *)mp_res.param;
	const struct mlx5_mp_param *param =
		(const struct mlx5_mp_param *)mp_msg->param;
	struct rte_eth_dev *dev;
	struct mlx5_priv *priv;
	struct mlx5_common_device *cdev;
	uint64_t name = 0;
	int ret;

	MLX5_ASSERT(rte_eal_process_type() == RTE_PROC_PRIMARY);
	/* Port-agnostic messages. */
	ret = mlx5_mp_os_handle_port_agnostic(mp_msg, peer);
	if (ret <= 0)
		return ret;
	/* Port-specific messages. */
	if (!rte_eth_dev_is_valid_port(param->port_id)) {
		rte_errno = ENODEV;
		DRV_LOG(ERR, "port %u invalid port ID", param->port_id);
		return -rte_errno;
	}
	dev = &rte_eth_devices[param->port_id];
	priv = dev->data->dev_private;
	cdev = priv->sh->cdev;
	switch (param->type) {
	case MLX5_MP_REQ_VERBS_CMD_FD:
		mp_init_msg(&priv->mp_id, &mp_res, param->type);
		res->result = mlx5_os_share_device(cdev->ctx, &name);
		res->args.channel = name;
		ret = rte_mp_reply(&mp_res, peer);
		break;
	case MLX5_MP_REQ_QUEUE_STATE_MODIFY:
		mp_init_msg(&priv->mp_id, &mp_res, param->type);
		res->result = mlx5_queue_state_modify_primary
					(dev, &param->args.state_modify);
		ret = rte_mp_reply(&mp_res, peer);
		break;
	case MLX5_MP_REQ_QUEUE_RX_STOP:
		mp_init_msg(&priv->mp_id, &mp_res, param->type);
		res->result = mlx5_rx_queue_stop_primary
					(dev, param->args.queue_id.queue_id);
		ret = rte_mp_reply(&mp_res, peer);
		break;
	case MLX5_MP_REQ_QUEUE_RX_START:
		mp_init_msg(&priv->mp_id, &mp_res, param->type);
		res->result = mlx5_rx_queue_start_primary
					(dev, param->args.queue_id.queue_id);
		ret = rte_mp_reply(&mp_res, peer);
		break;
	case MLX5_MP_REQ_QUEUE_TX_STOP:
		mp_init_msg(&priv->mp_id, &mp_res, param->type);
		res->result = mlx5_tx_queue_stop_primary
					(dev, param->args.queue_id.queue_id);
		ret = rte_mp_reply(&mp_res, peer);
		break;
	case MLX5_MP_REQ_QUEUE_TX_START:
		mp_init_msg(&priv->mp_id, &mp_res, param->type);
		res->result = mlx5_tx_queue_start_primary
					(dev, param->args.queue_id.queue_id);
		ret = rte_mp_reply(&mp_res, peer);
		break;
	default:
		rte_errno = EINVAL;
		DRV_LOG(ERR, "port %u invalid mp request type",
			dev->data->port_id);
		return -rte_errno;
	}
	return ret;
}

int
mlx5_mp_os_secondary_handle(const struct rte_mp_msg *mp_msg, const void *peer)
{
	struct rte_mp_msg mp_res;
	struct mlx5_mp_param *res = (struct mlx5_mp_param *)mp_res.param;
	const struct mlx5_mp_param *param =
		(const struct mlx5_mp_param *)mp_msg->param;
	struct rte_eth_dev *dev;
	struct mlx5_proc_priv *ppriv;
	struct mlx5_priv *priv;
	int ret;

	MLX5_ASSERT(rte_eal_process_type() == RTE_PROC_SECONDARY);
	if (!rte_eth_dev_is_valid_port(param->port_id)) {
		rte_errno = ENODEV;
		DRV_LOG(ERR, "port %u invalid port ID", param->port_id);
		return -rte_errno;
	}
	dev = &rte_eth_devices[param->port_id];
	priv = dev->data->dev_private;
	switch (param->type) {
	case MLX5_MP_REQ_START_RXTX:
		DRV_LOG(INFO, "port %u starting datapath", dev->data->port_id);
		ret = 0;
		ppriv = dev->process_private;
		if (ppriv == NULL || ppriv->uar_table_sz != priv->txqs_n)
			ret = mlx5_proc_priv_init(dev);
		else
			mlx5_tx_uar_uninit_secondary(dev);
		/*
		 * The queue count can be unchanged since attaching to a
		 * stopped port. Refresh the entries on each start, reusing
		 * the port's mapping if the handle is unchanged.
		 */
		if (ret == 0) {
			ret = mlx5_tx_uar_init_secondary(dev, -1);
			if (ret != 0)
				mlx5_proc_priv_uninit(dev);
		}
		rte_eth_fp_ops[param->port_id].rxq.data = dev->data->rx_queues;
		rte_eth_fp_ops[param->port_id].txq.data = dev->data->tx_queues;
		break;
	case MLX5_MP_REQ_STOP_RXTX:
		DRV_LOG(INFO, "port %u stopping datapath", dev->data->port_id);
		ret = 0;
		break;
	default:
		rte_errno = EINVAL;
		DRV_LOG(ERR, "port %u invalid mp request type",
			dev->data->port_id);
		return -rte_errno;
	}
	if (param->type == MLX5_MP_REQ_START_RXTX && ret == 0) {
		dev->rx_pkt_burst = mlx5_select_rx_function(dev);
		dev->tx_pkt_burst = mlx5_select_tx_function(dev);
	} else {
		dev->rx_pkt_burst = rte_eth_pkt_burst_dummy;
		dev->tx_pkt_burst = rte_eth_pkt_burst_dummy;
	}
	rte_eth_fp_ops[param->port_id].rx_pkt_burst = dev->rx_pkt_burst;
	rte_eth_fp_ops[param->port_id].tx_pkt_burst = dev->tx_pkt_burst;
	rte_mb();
	mp_init_msg(&priv->mp_id, &mp_res, param->type);
	res->result = ret;
	return rte_mp_reply(&mp_res, peer);
}

/**
 * Ask the primary process for the name of a port's driver channel.
 *
 * @param[in] mp_id
 *   ID of the MP process.
 * @param[out] name
 *   The name.
 *
 * @return
 *   0 on success, a negative errno value otherwise and rte_errno is set.
 */
int
mlx5_mp_os_req_channel(struct mlx5_mp_id *mp_id, uint64_t *name)
{
	struct rte_mp_msg mp_req;
	struct rte_mp_msg *mp_res;
	struct rte_mp_reply mp_rep;
	struct mlx5_mp_param *res;
	struct timespec ts = {.tv_sec = MLX5_MP_REQ_TIMEOUT_SEC, .tv_nsec = 0};
	int ret;

	MLX5_ASSERT(rte_eal_process_type() == RTE_PROC_SECONDARY);
	mp_init_msg(mp_id, &mp_req, MLX5_MP_REQ_VERBS_CMD_FD);
	ret = rte_mp_request_sync(&mp_req, &mp_rep, &ts);
	if (ret) {
		DRV_LOG(ERR, "port %u request to primary process failed",
			mp_id->port_id);
		return -rte_errno;
	}
	if (mp_rep.nb_received != 1) {
		rte_errno = EPROTO;
		ret = -rte_errno;
		goto exit;
	}
	mp_res = &mp_rep.msgs[0];
	res = (struct mlx5_mp_param *)mp_res->param;
	if (res->result) {
		rte_errno = -res->result;
		DRV_LOG(ERR,
			"port %u failed to get the channel from primary process",
			mp_id->port_id);
		ret = -rte_errno;
		goto exit;
	}
	*name = res->args.channel;
exit:
	mlx5_free(mp_rep.msgs);
	return ret;
}

/**
 * Broadcast request of stopping/starting data-path to secondary processes.
 *
 * @param[in] dev
 *   Pointer to Ethernet structure.
 * @param[in] type
 *   Request type.
 */
static void
mp_req_on_rxtx(struct rte_eth_dev *dev, enum mlx5_mp_req_type type)
{
	struct rte_mp_msg mp_req;
	struct rte_mp_msg *mp_res;
	struct rte_mp_reply mp_rep;
	struct mlx5_mp_param *res;
	struct timespec ts = {.tv_sec = MLX5_MP_REQ_TIMEOUT_SEC, .tv_nsec = 0};
	struct mlx5_priv *priv = dev->data->dev_private;
	int ret;
	int i;

	MLX5_ASSERT(rte_eal_process_type() == RTE_PROC_PRIMARY);
	if (!mlx5_shared_data->secondary_cnt)
		return;
	mp_init_msg(&priv->mp_id, &mp_req, type);
	ret = rte_mp_request_sync(&mp_req, &mp_rep, &ts);
	if (ret) {
		if (rte_errno != ENOTSUP)
			DRV_LOG(ERR, "port %u failed to request stop/start Rx/Tx (%d)",
				dev->data->port_id, type);
		goto exit;
	}
	if (mp_rep.nb_sent != mp_rep.nb_received) {
		DRV_LOG(ERR,
			"port %u not all secondaries responded (req_type %d)",
			dev->data->port_id, type);
		goto exit;
	}
	for (i = 0; i < mp_rep.nb_received; i++) {
		mp_res = &mp_rep.msgs[i];
		res = (struct mlx5_mp_param *)mp_res->param;
		if (res->result) {
			DRV_LOG(ERR, "port %u request failed on secondary #%d",
				dev->data->port_id, i);
			goto exit;
		}
	}
exit:
	mlx5_free(mp_rep.msgs);
}

void
mlx5_mp_os_req_start_rxtx(struct rte_eth_dev *dev)
{
	mp_req_on_rxtx(dev, MLX5_MP_REQ_START_RXTX);
}

void
mlx5_mp_os_req_stop_rxtx(struct rte_eth_dev *dev)
{
	mp_req_on_rxtx(dev, MLX5_MP_REQ_STOP_RXTX);
}

/**
 * Request Rx/Tx queue stop or start to the primary process.
 *
 * @return
 *   0 on success, a negative errno value otherwise and rte_errno is set.
 */
int
mlx5_mp_os_req_queue_control(struct rte_eth_dev *dev, uint16_t queue_id,
			  enum mlx5_mp_req_type req_type)
{
	struct rte_mp_msg mp_req;
	struct rte_mp_msg *mp_res;
	struct rte_mp_reply mp_rep;
	struct mlx5_mp_param *req = (struct mlx5_mp_param *)mp_req.param;
	struct mlx5_mp_param *res;
	struct timespec ts = {.tv_sec = MLX5_MP_REQ_TIMEOUT_SEC, .tv_nsec = 0};
	struct mlx5_priv *priv;
	int ret;

	MLX5_ASSERT(rte_eal_process_type() == RTE_PROC_SECONDARY);
	priv = dev->data->dev_private;
	mp_init_msg(&priv->mp_id, &mp_req, req_type);
	req->args.queue_id.queue_id = queue_id;
	ret = rte_mp_request_sync(&mp_req, &mp_rep, &ts);
	if (ret) {
		DRV_LOG(ERR, "port %u request to primary process failed",
			dev->data->port_id);
		return -rte_errno;
	}
	MLX5_ASSERT(mp_rep.nb_received == 1);
	mp_res = &mp_rep.msgs[0];
	res = (struct mlx5_mp_param *)mp_res->param;
	ret = res->result;
	mlx5_free(mp_rep.msgs);
	return ret;
}
