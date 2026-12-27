/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright 2020 Mellanox Technologies, Ltd
 */
#include <stdio.h>

#include <rte_errno.h>
#include <rte_ether.h>
#include <ethdev_driver.h>
#include <rte_interrupts.h>

#include <mlx5_glue.h>
#include <mlx5_devx_cmds.h>
#include <mlx5_common.h>
#include <mlx5_darwin_ext.h>
#include <mlx5_malloc.h>
#include <mlx5.h>
#include <mlx5_utils.h>

/**
 * Get MAC address by querying netdevice.
 *
 * @param[in] dev
 *   Pointer to Ethernet device.
 * @param[out] mac
 *   MAC address output buffer.
 *
 * @return
 *   0 on success, a negative errno value otherwise and rte_errno is set.
 */
int
mlx5_get_mac(struct rte_eth_dev *dev, uint8_t (*mac)[RTE_ETHER_ADDR_LEN])
{
	struct mlx5_priv *priv;
	mlx5_context_st *context_obj;

	if (!dev) {
		rte_errno = EINVAL;
		return -rte_errno;
	}
	priv = dev->data->dev_private;
	context_obj = mlx5_os_local_ctx(priv);
	memcpy(mac, context_obj->mlx5_dev.eth_mac, RTE_ETHER_ADDR_LEN);
	return 0;
}

/**
 * Get interface name from private structure.
 *
 *
 * @param[in] dev
 *   Pointer to Ethernet device.
 * @param[out] ifname
 *   Interface name output buffer.
 *
 * @return
 *   0 on success, a negative errno value otherwise and rte_errno is set.
 */
int
mlx5_get_ifname(const struct rte_eth_dev *dev, char ifname[MLX5_NAMESIZE])
{
	struct mlx5_priv *priv;
	mlx5_context_st *context_obj;

	if (!dev) {
		rte_errno = EINVAL;
		return -rte_errno;
	}
	priv = dev->data->dev_private;
	context_obj = mlx5_os_local_ctx(priv);
	strlcpy(ifname, context_obj->mlx5_dev.name, MLX5_NAMESIZE);
	return 0;
}

/**
 * Get device minimum and maximum allowed MTU.
 *
 * Windows API does not expose minimum and maximum allowed MTU.
 * In this case, this just returns (-ENOTSUP) to allow platform-independent code
 * to fallback to default values.
 *
 * @param dev
 *   Pointer to Ethernet device.
 * @param[out] min_mtu
 *   Minimum MTU value output buffer.
 * @param[out] max_mtu
 *   Maximum MTU value output buffer.
 *
 * @return
 *   (-ENOTSUP) - not supported on Windows
 */
int
mlx5_os_get_mtu_bounds(struct rte_eth_dev *dev, uint16_t *min_mtu, uint16_t *max_mtu)
{
	RTE_SET_USED(dev);
	RTE_SET_USED(min_mtu);
	RTE_SET_USED(max_mtu);

	rte_errno = ENOTSUP;
	return -rte_errno;
}

/**
 * Get device MTU.
 *
 * @param dev
 *   Pointer to Ethernet device.
 * @param[out] mtu
 *   MTU value output buffer.
 *
 * @return
 *   0 on success, a negative errno value otherwise and rte_errno is set.
 */
int
mlx5_get_mtu(struct rte_eth_dev *dev, uint16_t *mtu)
{
	int err;
	uint32_t curr_mtu;
	struct mlx5_priv *priv;
	mlx5_context_st *context_obj;

	if (!dev) {
		rte_errno = EINVAL;
		return -rte_errno;
	}
	priv = dev->data->dev_private;
	context_obj = mlx5_os_local_ctx(priv);

	err = mlx5_glue->devx_get_mtu(context_obj, &curr_mtu);
	if (err != 0) {
		DRV_LOG(WARNING, "Could not get the MTU: %s", strerror(err));
		rte_errno = err;
		return -err;
	}
	*mtu = (uint16_t)curr_mtu;

	return 0;
}

/**
 * Set device MTU.
 *
 * @param dev
 *   Pointer to Ethernet device.
 * @param mtu
 *   MTU value to set.
 *
 * @return
 *   0 on success, a negative errno value otherwise and rte_errno is set.
 */
int
mlx5_set_mtu(struct rte_eth_dev *dev, uint16_t mtu)
{
	int err;
	uint16_t now;
	struct mlx5_priv *priv;
	mlx5_context_st *context_obj;

	/*
	 * The MTU is the macOS interface's, which macOS and other processes
	 * use too. An interface that already carries frames this large is
	 * left alone; it is changed only where it is too small, never on a
	 * port shared with macOS, and that needs root.
	 */
	err = mlx5_get_mtu(dev, &now);
	if (err != 0)
		return err;
	if (now >= mtu)
		return 0;
	priv = dev->data->dev_private;
	if (priv->sh->cdev->config.share_port) {
		DRV_LOG(ERR,
			"port %u is shared with macOS and its MTU is %u: set the interface's MTU for %u.",
			dev->data->port_id, now, mtu);
		rte_errno = ENOTSUP;
		return -rte_errno;
	}
	context_obj = mlx5_os_local_ctx(priv);
	err = mlx5_glue->devx_set_mtu(context_obj, mtu);
	if (err != 0) {
		DRV_LOG(WARNING, "Could not change the MTU from %u to %u: %s",
			now, mtu, strerror(err));
		rte_errno = err;
		return -err;
	}
	return 0;
}

/**
 * DPDK callback to get flow control status.
 *
 * @param dev
 *   Pointer to Ethernet device structure.
 * @param[out] fc_conf
 *   Flow control output buffer.
 *
 * @return
 *   0 on success, a negative errno value otherwise and rte_errno is set.
 */
int
mlx5_dev_get_flow_ctrl(struct rte_eth_dev *dev, struct rte_eth_fc_conf *fc_conf)
{
	struct mlx5_priv *priv = dev->data->dev_private;
	mlx5_context_st *context_obj = mlx5_os_local_ctx(priv);
	int rx = 0;
	int tx = 0;
	int ret = rmx_pause_state(context_obj->devx_ctx, &rx, &tx);

	if (ret != 0) {
		rte_errno = -ret;
		return ret;
	}
	/*
	 * Each direction as it operates on the link. An older driver says
	 * only whether both are on, and one alone then reads as none.
	 */
	fc_conf->autoneg = 0;
	if (rx && tx)
		fc_conf->mode = RTE_ETH_FC_FULL;
	else if (rx)
		fc_conf->mode = RTE_ETH_FC_RX_PAUSE;
	else if (tx)
		fc_conf->mode = RTE_ETH_FC_TX_PAUSE;
	else
		fc_conf->mode = RTE_ETH_FC_NONE;
	return 0;
}

/**
 * DPDK callback to modify flow control parameters.
 *
 * @param dev
 *   Pointer to Ethernet device structure.
 * @param[in] fc_conf
 *   Flow control parameters.
 *
 * @return
 *   0 on success, a negative errno value otherwise and rte_errno is set.
 */
int
mlx5_dev_set_flow_ctrl(struct rte_eth_dev *dev, struct rte_eth_fc_conf *fc_conf)
{
	struct mlx5_priv *priv = dev->data->dev_private;
	mlx5_context_st *context_obj = mlx5_os_local_ctx(priv);
	int rx = fc_conf->mode == RTE_ETH_FC_FULL ||
		 fc_conf->mode == RTE_ETH_FC_RX_PAUSE;
	int tx = fc_conf->mode == RTE_ETH_FC_FULL ||
		 fc_conf->mode == RTE_ETH_FC_TX_PAUSE;
	int ret;

	/*
	 * This is the port's setting: macOS's own traffic and RDMA on the
	 * port get it too, and it stays as set when the application ends.
	 */
	ret = rmx_pause_set(context_obj->devx_ctx, rx, tx);
	if (ret != 0) {
		DRV_LOG(WARNING, "port %u cannot set pause frames: %s",
			dev->data->port_id, strerror(-ret));
		rte_errno = -ret;
		return ret;
	}
	return 0;
}

/*
 * The port's counters as the realmlx5 driver's channel gives them: IEEE 802.3
 * counts of every frame on the wire for the port, whoever sent or received it.
 * The names are those the Linux build gives the same counters where it has
 * them. In the order of struct rmx_port_counters.
 */
static const char *const mlx5_darwin_counters[] = {
	"tx_phy_packets", "rx_phy_packets",
	"rx_phy_crc_errors", "rx_phy_alignment_errors",
	"tx_phy_bytes", "rx_phy_bytes",
	"tx_phy_multicast_packets", "tx_phy_broadcast_packets",
	"rx_phy_multicast_packets", "rx_phy_broadcast_packets",
	"rx_phy_in_range_len_errors", "rx_phy_out_of_range_len_errors",
	"rx_phy_too_long_errors", "rx_phy_symbol_errors",
	"tx_phy_control_packets", "rx_phy_control_packets",
	"rx_phy_unsupported_control_packets",
	"rx_phy_pause_packets", "tx_phy_pause_packets",
	/*
	 * From the interface counters: frames the port received whole and
	 * had no room for, and those it could not send. Zero with a driver
	 * that does not give them.
	 */
	"rx_discards_phy", "tx_discards_phy", "tx_errors_phy",
};

#define MLX5_DARWIN_DISCARD_COUNTERS 3

static_assert(sizeof(struct rmx_port_counters) ==
	      (RTE_DIM(mlx5_darwin_counters) - MLX5_DARWIN_DISCARD_COUNTERS) *
	      sizeof(uint64_t),
	      "one name for each counter");

/*
 * Counters read from the port's other counter groups, each a field of the
 * group as the device lays it out (the PPCNT register): per priority, the
 * physical layer with what forward error correction corrected, and the
 * frame-size counts of RFC 2819. Named as the Linux build names them where
 * it has them. Zero with a driver that does not give the groups. Entries of
 * one group and priority are kept together: the group is read once for them.
 */
struct mlx5_darwin_group_counter {
	const char *name;
	uint8_t group;
	uint8_t priority;
	uint8_t offset;
	uint8_t bytes;
};

#define MLX5_DARWIN_PRIO(p) \
	{"rx_prio" #p "_bytes", RMX_GROUP_PER_PRIORITY, p, 0x00, 8}, \
	{"rx_prio" #p "_packets", RMX_GROUP_PER_PRIORITY, p, 0x20, 8}, \
	{"tx_prio" #p "_bytes", RMX_GROUP_PER_PRIORITY, p, 0x28, 8}, \
	{"tx_prio" #p "_packets", RMX_GROUP_PER_PRIORITY, p, 0x48, 8}, \
	{"rx_prio" #p "_pause", RMX_GROUP_PER_PRIORITY, p, 0x50, 8}, \
	{"rx_prio" #p "_pause_duration", RMX_GROUP_PER_PRIORITY, p, 0x58, 8}, \
	{"tx_prio" #p "_pause", RMX_GROUP_PER_PRIORITY, p, 0x60, 8}, \
	{"tx_prio" #p "_pause_duration", RMX_GROUP_PER_PRIORITY, p, 0x68, 8}, \
	{"rx_prio" #p "_pause_transition", RMX_GROUP_PER_PRIORITY, p, 0x70, 8}, \
	{"rx_prio" #p "_discards", RMX_GROUP_PER_PRIORITY, p, 0x78, 8}

static const struct mlx5_darwin_group_counter mlx5_darwin_group_counters[] = {
	{"rx_pcs_symbol_err_phy", RMX_GROUP_PHYSICAL_LAYER, 0, 0x08, 8},
	{"rx_fec_corrected_blocks_phy", RMX_GROUP_PHYSICAL_LAYER, 0, 0x78, 8},
	{"rx_fec_uncorrectable_blocks_phy", RMX_GROUP_PHYSICAL_LAYER, 0, 0x80, 8},
	{"rx_fec_corrected_symbols_phy", RMX_GROUP_PHYSICAL_LAYER, 0, 0x98, 8},
	{"link_down_events_phy", RMX_GROUP_PHYSICAL_LAYER, 0, 0xc0, 4},
	{"rx_corrected_bits_phy", RMX_GROUP_PHYSICAL_STATISTICS, 0, 0x18, 8},
	{"rx_err_lane_0_phy", RMX_GROUP_PHYSICAL_STATISTICS, 0, 0x20, 8},
	{"rx_err_lane_1_phy", RMX_GROUP_PHYSICAL_STATISTICS, 0, 0x28, 8},
	{"rx_err_lane_2_phy", RMX_GROUP_PHYSICAL_STATISTICS, 0, 0x30, 8},
	{"rx_err_lane_3_phy", RMX_GROUP_PHYSICAL_STATISTICS, 0, 0x38, 8},
	{"rx_undersize_pkts_phy", RMX_GROUP_RFC_2819, 0, 0x30, 8},
	{"rx_oversize_pkts_phy", RMX_GROUP_RFC_2819, 0, 0x38, 8},
	{"rx_fragments_phy", RMX_GROUP_RFC_2819, 0, 0x40, 8},
	{"rx_jabbers_phy", RMX_GROUP_RFC_2819, 0, 0x48, 8},
	{"rx_64_bytes_phy", RMX_GROUP_RFC_2819, 0, 0x58, 8},
	{"rx_65_to_127_bytes_phy", RMX_GROUP_RFC_2819, 0, 0x60, 8},
	{"rx_128_to_255_bytes_phy", RMX_GROUP_RFC_2819, 0, 0x68, 8},
	{"rx_256_to_511_bytes_phy", RMX_GROUP_RFC_2819, 0, 0x70, 8},
	{"rx_512_to_1023_bytes_phy", RMX_GROUP_RFC_2819, 0, 0x78, 8},
	{"rx_1024_to_1518_bytes_phy", RMX_GROUP_RFC_2819, 0, 0x80, 8},
	{"rx_1519_to_2047_bytes_phy", RMX_GROUP_RFC_2819, 0, 0x88, 8},
	{"rx_2048_to_4095_bytes_phy", RMX_GROUP_RFC_2819, 0, 0x90, 8},
	{"rx_4096_to_8191_bytes_phy", RMX_GROUP_RFC_2819, 0, 0x98, 8},
	{"rx_8192_to_10239_bytes_phy", RMX_GROUP_RFC_2819, 0, 0xa0, 8},
	MLX5_DARWIN_PRIO(0), MLX5_DARWIN_PRIO(1), MLX5_DARWIN_PRIO(2),
	MLX5_DARWIN_PRIO(3), MLX5_DARWIN_PRIO(4), MLX5_DARWIN_PRIO(5),
	MLX5_DARWIN_PRIO(6), MLX5_DARWIN_PRIO(7),
};

#define MLX5_DARWIN_STATS_N \
	(RTE_DIM(mlx5_darwin_counters) + RTE_DIM(mlx5_darwin_group_counters))

static_assert(MLX5_DARWIN_STATS_N <= MLX5_MAX_XSTATS, "room for every counter");

static const char *
mlx5_darwin_counter_name(unsigned int i)
{
	if (i < RTE_DIM(mlx5_darwin_counters))
		return mlx5_darwin_counters[i];
	return mlx5_darwin_group_counters[i - RTE_DIM(mlx5_darwin_counters)].name;
}

/**
 * Get the number of device statistics.
 *
 * @param dev
 *   Pointer to Ethernet device.
 * @param bond_master
 *   Indicate if the device is a bond master.
 * @param n_stats
 *   Pointer to number of stats to store.
 * @param n_stats_sec
 *   Pointer to number of stats to store for the 2nd port of the bond.
 *
 * @return
 *   0 on success, negative errno value otherwise and rte_errno is set.
 */
int
mlx5_os_get_stats_n(struct rte_eth_dev *dev, bool bond_master,
		    uint16_t *n_stats, uint16_t *n_stats_sec)
{
	RTE_SET_USED(dev);
	RTE_SET_USED(bond_master);
	RTE_SET_USED(n_stats_sec);
	*n_stats = MLX5_DARWIN_STATS_N;
	return 0;
}

/**
 * Init the structures to read device counters.
 *
 * @param dev
 *   Pointer to Ethernet device.
 */
void
mlx5_os_stats_init(struct rte_eth_dev *dev)
{
	struct mlx5_priv *priv = dev->data->dev_private;
	struct mlx5_xstats_ctrl *xstats_ctrl = &priv->xstats_ctrl;
	struct mlx5_stats_ctrl *stats_ctrl = &priv->stats_ctrl;
	unsigned int i;

	for (i = 0; i != MLX5_DARWIN_STATS_N; ++i) {
		memset(&xstats_ctrl->info[i], 0, sizeof(xstats_ctrl->info[i]));
		strlcpy(xstats_ctrl->info[i].dpdk_name, mlx5_darwin_counter_name(i),
			sizeof(xstats_ctrl->info[i].dpdk_name));
		xstats_ctrl->dev_table_idx[i] = i;
		xstats_ctrl->xstats_o_idx[i] = i;
	}
	xstats_ctrl->mlx5_stats_n = MLX5_DARWIN_STATS_N;
	xstats_ctrl->stats_n = MLX5_DARWIN_STATS_N;
	xstats_ctrl->stats_n_2nd = 0;
	if (mlx5_os_read_dev_counters(dev, false, xstats_ctrl->base) != 0) {
		xstats_ctrl->base_pending = true;
		DRV_LOG(ERR, "port %u cannot read device counters: %s",
			dev->data->port_id, strerror(rte_errno));
	}
	/* The device gives a process no queue counter: nothing to rebase. */
	if (priv->q_counters != NULL)
		mlx5_os_read_dev_stat(priv, "out_of_buffer",
				      &stats_ctrl->imissed_base);
	stats_ctrl->imissed = 0;
}

/**
 * Read device counters table.
 *
 * @param dev
 *   Pointer to Ethernet device.
 * @param bond_master
 *   Indicate if the device is a bond master.
 * @param[out] stats
 *   Counters table output buffer.
 *
 * @return
 *   0 on success and stats is filled, negative errno value otherwise and
 *   rte_errno is set.
 */
int
mlx5_os_read_dev_counters(struct rte_eth_dev *dev, bool bond_master, uint64_t *stats)
{
	struct mlx5_priv *priv = dev->data->dev_private;
	struct mlx5_xstats_ctrl *xstats_ctrl = &priv->xstats_ctrl;
	mlx5_context_st *context_obj = mlx5_os_local_ctx(priv);
	struct rmx_port_counters counters;
	uint64_t sample[MLX5_DARWIN_STATS_N];
	int ret;

	RTE_SET_USED(bond_master);
	if (context_obj == NULL) {
		rte_errno = ENODEV;
		return -rte_errno;
	}
	ret = rmx_port_counters(context_obj->devx_ctx, &counters);
	if (ret != 0)
		goto error;
	memcpy(sample, &counters, sizeof(counters));
	{
		struct rmx_port_discards discards;
		uint64_t *more = sample + sizeof(counters) / sizeof(uint64_t);

		/* An older driver has none: they then read as zero. */
		ret = rmx_port_discards(context_obj->devx_ctx, &discards);
		if (ret == -ENOTSUP)
			memset(&discards, 0, sizeof(discards));
		else if (ret != 0)
			goto error;
		more[0] = discards.in_discards;
		more[1] = discards.out_discards;
		more[2] = discards.out_errors;
	}
	{
		uint64_t *more = sample + RTE_DIM(mlx5_darwin_counters);
		uint8_t set[RMX_PORT_GROUP_BYTES];
		int group = -1, priority = -1;
		unsigned int i, j;

		for (i = 0; i != RTE_DIM(mlx5_darwin_group_counters); ++i) {
			const struct mlx5_darwin_group_counter *c =
				&mlx5_darwin_group_counters[i];
			uint64_t value = 0;

			if (c->group != group || c->priority != priority) {
				group = c->group;
				priority = c->priority;
				ret = rmx_port_group(context_obj->devx_ctx, c->group,
						     c->priority, set);
				if (ret == -ENOTSUP)
					memset(set, 0, sizeof(set));
				else if (ret != 0)
					goto error;
			}
			for (j = 0; j != c->bytes; ++j)
				value = value << 8 | set[c->offset + j];
			more[i] = value;
		}
	}
	/* Startup reads directly into the baseline. Publish only a complete set. */
	memcpy(stats, sample, sizeof(sample));
	if (xstats_ctrl->base_pending) {
		memcpy(xstats_ctrl->base, sample, sizeof(sample));
		xstats_ctrl->base_pending = false;
	}
	return 0;
error:
	rte_errno = -ret;
	return ret;
}

/**
 * The port's events: the link came up or went down, or the device is gone.
 * Completion events of queues not subscribed to a channel are of no use
 * here and are dropped.
 *
 * @param cb_arg
 *   The shared context.
 */
void
mlx5_dev_interrupt_handler(void *cb_arg)
{
	struct mlx5_dev_ctx_shared *sh = cb_arg;
	mlx5_context_st *ctx = (mlx5_context_st *)sh->cdev->ctx;
	struct rmx_event event;
	uint16_t port_id;

	while (rmx_event_get(ctx->devx_ctx, &event) == 0) {
		if (event.kind != RMX_EVENT_LINK_UP &&
		    event.kind != RMX_EVENT_LINK_DOWN &&
		    event.kind != RMX_EVENT_REMOVAL)
			continue;
		if (event.kind == RMX_EVENT_REMOVAL)
			ctx->removed = 1;
		MLX5_ETH_FOREACH_DEV(port_id, sh->cdev->dev) {
			struct rte_eth_dev *dev = &rte_eth_devices[port_id];
			struct mlx5_priv *priv = dev->data->dev_private;

			if (priv->sh != sh)
				continue;
			if (event.kind == RMX_EVENT_REMOVAL) {
				if (dev->data->dev_conf.intr_conf.rmv)
					rte_eth_dev_callback_process
						(dev, RTE_ETH_EVENT_INTR_RMV, NULL);
				continue;
			}
			mlx5_link_update(dev, 0);
			if (dev->data->dev_conf.intr_conf.lsc)
				rte_eth_dev_callback_process
					(dev, RTE_ETH_EVENT_INTR_LSC, NULL);
		}
	}
}

/**
 * DPDK callback to retrieve physical link information.
 *
 * @param dev
 *   Pointer to Ethernet device structure.
 * @param wait_to_complete
 *   Wait for request completion.
 *
 * @return
 *   0 if link status was not updated, positive if it was, a negative errno
 *   value otherwise and rte_errno is set.
 */
int
mlx5_link_update(struct rte_eth_dev *dev, int wait_to_complete)
{
	RTE_SET_USED(wait_to_complete);
	struct mlx5_priv *priv;
	mlx5_context_st *context_obj;
	struct rte_eth_link dev_link;
	int ret;

	ret = 0;
	if (!dev) {
		rte_errno = EINVAL;
		return -rte_errno;
	}
	priv = dev->data->dev_private;
	context_obj = mlx5_os_local_ctx(priv);
	/* ask the kernel driver for the port as it is now */
	{
		struct rmx_device now;

		if (rmx_query_port(context_obj->devx_ctx, &now) == 0) {
			context_obj->mlx5_dev.link_speed = now.link_speed;
			context_obj->mlx5_dev.link_state = now.link_state;
			context_obj->mlx5_dev.mtu_bytes = now.mtu_bytes;
		}
	}
	dev_link.link_speed = context_obj->mlx5_dev.link_speed / (1000 * 1000);
	dev_link.link_status =
	      (context_obj->mlx5_dev.link_state == 1 && !mlx5_is_removed(dev))
	      ? 1 : 0;
	dev_link.link_duplex = 1;
	if (dev->data->dev_link.link_speed != dev_link.link_speed ||
	    dev->data->dev_link.link_duplex != dev_link.link_duplex ||
	    dev->data->dev_link.link_status != dev_link.link_status)
		ret = 1;
	else
		ret = 0;
	dev_link.link_autoneg = dev->data->dev_link.link_autoneg;
	dev->data->dev_link = dev_link;
	return ret;
}

/**
 * DPDK callback to bring the link DOWN.
 *
 * @param dev
 *   Pointer to Ethernet device structure.
 *
 * @return
 *   0 on success, a negative errno value otherwise
 */
int
mlx5_set_link_down(struct rte_eth_dev *dev)
{
	RTE_SET_USED(dev);
	return -ENOTSUP;
}

/**
 * DPDK callback to bring the link UP.
 *
 * @param dev
 *   Pointer to Ethernet device structure.
 *
 * @return
 *   0 on success, a negative errno value otherwise
 */
int
mlx5_set_link_up(struct rte_eth_dev *dev)
{
	RTE_SET_USED(dev);
	return -ENOTSUP;
}

/**
 * DPDK callback to retrieve plug-in module EEPROM information (type and size).
 *
 * @param dev
 *   Pointer to Ethernet device structure.
 * @param[out] modinfo
 *   Storage for plug-in module EEPROM information.
 *
 * @return
 *   0 on success, a negative errno value otherwise and rte_errno is set.
 */
int
mlx5_get_module_info(struct rte_eth_dev *dev,
		     struct rte_eth_dev_module_info *modinfo)
{
	struct mlx5_priv *priv = dev->data->dev_private;
	mlx5_context_st *context_obj = mlx5_os_local_ctx(priv);
	uint8_t head[2];
	int ret;

	if (modinfo == NULL) {
		rte_errno = EINVAL;
		return -rte_errno;
	}
	ret = rmx_module_read(context_obj->devx_ctx, 0x50, 0, 0, sizeof(head), head);
	if (ret != 0) {
		/* -ENODEV: nothing in the port; -ENOTSUP: an older driver. */
		rte_errno = -ret;
		return ret;
	}
	switch (head[0]) {
	case 0x03: /* SFP: a second 256 bytes at the other bus address. */
		modinfo->type = RTE_ETH_MODULE_SFF_8472;
		modinfo->eeprom_len = RTE_ETH_MODULE_SFF_8472_LEN;
		break;
	case 0x0c: /* QSFP */
		modinfo->type = RTE_ETH_MODULE_SFF_8436;
		modinfo->eeprom_len = RTE_ETH_MODULE_SFF_8436_MAX_LEN;
		break;
	case 0x0d: /* QSFP+ */
	case 0x11: /* QSFP28 */
		modinfo->type = RTE_ETH_MODULE_SFF_8636;
		modinfo->eeprom_len = RTE_ETH_MODULE_SFF_8636_MAX_LEN;
		break;
	case 0x18: /* QSFP-DD */
	case 0x1b: /* DSFP */
	case 0x1e: /* QSFP+ with the common management interface */
		modinfo->type = RTE_ETH_MODULE_SFF_8636;
		modinfo->eeprom_len = RTE_ETH_MODULE_SFF_8636_LEN;
		break;
	default:
		rte_errno = EINVAL;
		return -rte_errno;
	}
	return 0;
}

/**
 * DPDK callback to retrieve plug-in module EEPROM data.
 *
 * The first 256 bytes are the module's lower memory and its page 0. Past
 * them an SFP's are the 256 bytes at its second bus address, and any other
 * module's are the upper halves of pages 1, 2 and 3 in turn.
 *
 * @param dev
 *   Pointer to Ethernet device structure.
 * @param[out] info
 *   Storage for plug-in module EEPROM data.
 *
 * @return
 *   0 on success, a negative errno value otherwise and rte_errno is set.
 */
int mlx5_get_module_eeprom(struct rte_eth_dev *dev,
			   struct rte_dev_eeprom_info *info)
{
	struct mlx5_priv *priv = dev->data->dev_private;
	mlx5_context_st *context_obj = mlx5_os_local_ctx(priv);
	uint8_t *data;
	uint8_t id;
	uint32_t done = 0;
	int ret;

	if (info == NULL || info->data == NULL || info->length == 0 ||
	    info->offset > RTE_ETH_MODULE_SFF_8636_MAX_LEN ||
	    info->length > RTE_ETH_MODULE_SFF_8636_MAX_LEN - info->offset) {
		rte_errno = EINVAL;
		return -rte_errno;
	}
	data = info->data;
	ret = rmx_module_read(context_obj->devx_ctx, 0x50, 0, 0, 1, &id);
	while (ret == 0 && done < info->length) {
		uint32_t at = info->offset + done, address = 0x50, page = 0;
		uint32_t offset = at, room, piece;

		if (at >= 256 && id == 0x03) {
			if (at >= RTE_ETH_MODULE_SFF_8472_LEN) {
				ret = -EINVAL;
				break;
			}
			address = 0x51;
			offset = at - 256;
		} else if (at >= 256) {
			page = (at - 128) / 128;
			offset = 128 + at % 128;
		}
		room = 256 - offset;
		piece = RTE_MIN(room, info->length - done);
		ret = rmx_module_read(context_obj->devx_ctx, address, page,
				      offset, piece, data + done);
		done += piece;
	}
	if (ret != 0) {
		rte_errno = -ret;
		return ret;
	}
	return 0;
}

/**
 * Get device current raw clock counter
 *
 * @param dev
 *   Pointer to Ethernet device structure.
 * @param[out] clock
 *   Current raw clock counter of the device.
 *
 * @return
 *   0 on success, a negative errno value otherwise and rte_errno is set.
 */
int
mlx5_read_clock(struct rte_eth_dev *dev, uint64_t *clock)
{
	int err;
	struct mlx5_devx_clock mlx5_clock;
	struct mlx5_priv *priv = dev->data->dev_private;
	mlx5_context_st *context_obj = mlx5_os_local_ctx(priv);

	err = mlx5_glue->query_rt_values(context_obj, &mlx5_clock);
	if (err != 0) {
		DRV_LOG(WARNING, "Could not query the clock: %s", strerror(err));
		rte_errno = err;
		return -err;
	}
	*clock = mlx5_clock.ticks;
	return 0;
}

/**
 * Check if mlx5 device was removed.
 *
 * @param dev
 *   Pointer to Ethernet device structure.
 *
 * @return
 *   1 when device is removed, otherwise 0.
 */
int
mlx5_is_removed(struct rte_eth_dev *dev)
{
	struct mlx5_priv *priv = dev->data->dev_private;
	mlx5_context_st *context_obj = mlx5_os_local_ctx(priv);

	if (context_obj->removed)
		return 1;
	return 0;
}

/*
 * Query dropless_rq private flag value provided by ETHTOOL.
 *
 * @param dev
 *   Pointer to Ethernet device.
 *
 * @return
 *   - 0 on success, flag is not set.
 *   - 1 on success, flag is set.
 *   - negative errno value otherwise and rte_errno is set.
 */
int mlx5_get_flag_dropless_rq(struct rte_eth_dev *dev)
{
	RTE_SET_USED(dev);
	return -ENOTSUP;
}

/**
 * Unmaps HCA PCI BAR from the current process address space.
 *
 * @param dev
 *   Pointer to Ethernet device structure.
 */
void mlx5_txpp_unmap_hca_bar(struct rte_eth_dev *dev)
{
	RTE_SET_USED(dev);
}

/**
 * Maps HCA PCI BAR to the current process address space.
 * Stores pointer in the process private structure allowing
 * to read internal and real time counter directly from the HW.
 *
 * @param dev
 *   Pointer to Ethernet device structure.
 *
 * @return
 *   0 on success and not NULL pointer to mapped area in process structure.
 *   negative otherwise and NULL pointer
 */
int mlx5_txpp_map_hca_bar(struct rte_eth_dev *dev)
{
	RTE_SET_USED(dev);
	rte_errno = ENOTSUP;
	return -ENOTSUP;
}
