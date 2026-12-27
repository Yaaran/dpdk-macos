/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright 2020 Mellanox Technologies, Ltd
 */

#ifndef RTE_PMD_MLX5_FLOW_OS_H_
#define RTE_PMD_MLX5_FLOW_OS_H_

#include "mlx5_flow.h"
#include "mlx5_malloc.h"
#include "mlx5_darwin_dr.h"

#if defined(HAVE_IBV_FLOW_DV_SUPPORT) || !defined(HAVE_INFINIBAND_VERBS_H)
extern const struct mlx5_flow_driver_ops mlx5_flow_dv_drv_ops;
extern const struct mlx5_flow_driver_ops mlx5_flow_hw_drv_ops;
#endif

/**
 * Get OS enforced flow type. MLX5_FLOW_TYPE_MAX means "non enforced type".
 *
 * @return
 *   Flow type (MLX5_FLOW_TYPE_MAX)
 */
static inline enum mlx5_flow_drv_type
mlx5_flow_os_get_type(void)
{
	return MLX5_FLOW_TYPE_DV;
}

/**
 * Check if item type is supported.
 *
 * @param item
 *   Item type to check.
 *
 * @return
 *   True is this item type is supported, false if not supported.
 */
static inline bool
mlx5_flow_os_item_supported(int item)
{
	switch (item) {
	case RTE_FLOW_ITEM_TYPE_END:
	case RTE_FLOW_ITEM_TYPE_VOID:
	case RTE_FLOW_ITEM_TYPE_ETH:
	case RTE_FLOW_ITEM_TYPE_IPV4:
	case RTE_FLOW_ITEM_TYPE_UDP:
	case RTE_FLOW_ITEM_TYPE_TCP:
	case RTE_FLOW_ITEM_TYPE_IPV6:
	case RTE_FLOW_ITEM_TYPE_VLAN:
	case RTE_FLOW_ITEM_TYPE_ESP:
	case RTE_FLOW_ITEM_TYPE_NVGRE:
	case RTE_FLOW_ITEM_TYPE_VXLAN:
	case RTE_FLOW_ITEM_TYPE_GRE:
	/* A register, matched above group 0 only. */
	case RTE_FLOW_ITEM_TYPE_TAG:
	case MLX5_RTE_FLOW_ITEM_TYPE_TAG:
	case RTE_FLOW_ITEM_TYPE_METER_COLOR:
	case RTE_FLOW_ITEM_TYPE_TX_QUEUE:
	case MLX5_RTE_FLOW_ITEM_TYPE_SQ:
		return true;
	default:
		return false;
	}
}

/**
 * Check if action type is supported.
 *
 * @param action
 *   Action type to check.
 *
 * @return
 *   True is this action type is supported, false if not supported.
 */
static inline bool
mlx5_flow_os_action_supported(int action)
{
	switch (action) {
	case RTE_FLOW_ACTION_TYPE_END:
	case RTE_FLOW_ACTION_TYPE_VOID:
	case RTE_FLOW_ACTION_TYPE_QUEUE:
	case RTE_FLOW_ACTION_TYPE_RSS:
	case RTE_FLOW_ACTION_TYPE_DROP:
	case RTE_FLOW_ACTION_TYPE_COUNT:
	case RTE_FLOW_ACTION_TYPE_MARK:
	case RTE_FLOW_ACTION_TYPE_FLAG:
	case RTE_FLOW_ACTION_TYPE_JUMP:
	/* Above group 0 only: the steering engine's. */
	case RTE_FLOW_ACTION_TYPE_SET_MAC_SRC:
	case RTE_FLOW_ACTION_TYPE_SET_MAC_DST:
	case RTE_FLOW_ACTION_TYPE_SET_IPV4_SRC:
	case RTE_FLOW_ACTION_TYPE_SET_IPV4_DST:
	case RTE_FLOW_ACTION_TYPE_SET_IPV6_SRC:
	case RTE_FLOW_ACTION_TYPE_SET_IPV6_DST:
	case RTE_FLOW_ACTION_TYPE_SET_TP_SRC:
	case RTE_FLOW_ACTION_TYPE_SET_TP_DST:
	case RTE_FLOW_ACTION_TYPE_SET_TTL:
	case RTE_FLOW_ACTION_TYPE_DEC_TTL:
	case RTE_FLOW_ACTION_TYPE_SET_IPV4_DSCP:
	case RTE_FLOW_ACTION_TYPE_SET_IPV6_DSCP:
	case RTE_FLOW_ACTION_TYPE_MODIFY_FIELD:
	case RTE_FLOW_ACTION_TYPE_VXLAN_DECAP:
	case RTE_FLOW_ACTION_TYPE_NVGRE_DECAP:
	case RTE_FLOW_ACTION_TYPE_RAW_DECAP:
	/* Sent frames only. */
	case RTE_FLOW_ACTION_TYPE_VXLAN_ENCAP:
	case RTE_FLOW_ACTION_TYPE_NVGRE_ENCAP:
	case RTE_FLOW_ACTION_TYPE_RAW_ENCAP:
	case RTE_FLOW_ACTION_TYPE_SAMPLE:
	case RTE_FLOW_ACTION_TYPE_AGE:
	case RTE_FLOW_ACTION_TYPE_SET_TAG:
	/* The flow layer's own: a register written or copied. */
	case MLX5_RTE_FLOW_ACTION_TYPE_TAG:
	case MLX5_RTE_FLOW_ACTION_TYPE_COPY_MREG:
	/* A meter, and the jump its rule is split with. */
	case RTE_FLOW_ACTION_TYPE_METER:
	case RTE_FLOW_ACTION_TYPE_OF_POP_VLAN:
	case RTE_FLOW_ACTION_TYPE_OF_PUSH_VLAN:
	case RTE_FLOW_ACTION_TYPE_OF_SET_VLAN_VID:
	case RTE_FLOW_ACTION_TYPE_OF_SET_VLAN_PCP:
	case MLX5_RTE_FLOW_ACTION_TYPE_JUMP:
		return true;
	default:
		return false;
	}
}

/**
 * Create flow table.
 *
 * @param[in] domain
 *   Pointer to relevant domain.
 * @param[in] table_id
 *   Table ID.
 * @param[out] table
 *   NULL for table 0, the port's own first table, which needs no object;
 *   the steering engine's table for any other.
 *
 * @return
 *   0 on success, negative value otherwise and errno is set.
 */
static inline int
mlx5_flow_os_create_flow_tbl(void *domain, uint32_t table_id, void **table)
{
	*table = NULL;
	if (table_id == 0)
		return 0;
#ifdef HAVE_REALMLX5_DR
	if (domain != NULL) {
		*table = mlx5dv_dr_table_create(domain, table_id);
		if (*table != NULL)
			return 0;
		rte_errno = errno ? errno : ENOMEM;
		return -rte_errno;
	}
#else
	RTE_SET_USED(domain);
#endif
	rte_errno = ENOTSUP;
	return -rte_errno;
}

/**
 * Destroy flow table.
 *
 * @param table
 *   Pointer to table to destroy.
 *
 * @return
 *   0 on success (silently ignored).
 */
static inline int
mlx5_flow_os_destroy_flow_tbl(void *table)
{
#ifdef HAVE_REALMLX5_DR
	if (table != NULL)
		return mlx5dv_dr_table_destroy(table);
#else
	RTE_SET_USED(table);
#endif
	return 0;
}

/**
 * Create flow action: packet reformat.
 *
 * @param[in] ctx
 *   Pointer to relevant device context.
 * @param[in] domain
 *   Pointer to domain handler.
 * @param[in] resource
 *   Pointer to action data resource.
 * @param[out] action
 *   Pointer to a valid action on success, NULL otherwise.
 *
 *
 * @return
 *   0 on success, or negative value on failure and errno is set.
 */
static inline int
mlx5_flow_os_create_flow_action_engine(void *dr, void **action)
{
	struct mlx5_action *made;

	*action = NULL;
	if (dr == NULL) {
		rte_errno = errno ? errno : ENOTSUP;
		return -rte_errno;
	}
	made = mlx5_malloc(MLX5_MEM_ZERO, sizeof(*made), 0, SOCKET_ID_ANY);
	if (made == NULL) {
#ifdef HAVE_REALMLX5_DR
		mlx5dv_dr_action_destroy(dr);
#endif
		rte_errno = ENOMEM;
		return -rte_errno;
	}
	made->type = MLX5_DARWIN_ACTION_ENGINE;
	made->dr = dr;
	*action = made;
	return 0;
}

static inline int
mlx5_flow_os_create_flow_action_packet_reformat(void *ctx, void *domain,
						void *resource, void **action)
{
#ifdef HAVE_REALMLX5_DR
	struct mlx5_flow_dv_encap_decap_resource *res = resource;
	void *engine = res->ft_type == MLX5DV_FLOW_TABLE_TYPE_NIC_TX ?
		       mlx5_os_dr_tx_domain(ctx) :
		       res->ft_type == MLX5DV_FLOW_TABLE_TYPE_NIC_RX ?
		       mlx5_os_dr_domain(ctx) : NULL;

	/*
	 * The engine's: received frames above group 0 (the port's first
	 * table has no reformat) and sent ones. The domain given is not
	 * used, the shared context keeps none on macOS.
	 */
	RTE_SET_USED(domain);
	*action = NULL;
	if (engine == NULL || res->flags != 0) {
		rte_errno = ENOTSUP;
		return -rte_errno;
	}
	errno = 0;
	return mlx5_flow_os_create_flow_action_engine
		(mlx5dv_dr_action_create_packet_reformat
			(engine, 0, res->reformat_type, res->size,
			 res->size ? res->buf : NULL), action);
#else
	RTE_SET_USED(ctx);
	RTE_SET_USED(domain);
	RTE_SET_USED(resource);
	RTE_SET_USED(action);
	rte_errno = ENOTSUP;
	return -rte_errno;
#endif
}

/**
 * Create flow action: modify header.
 *
 * @param[in] ctx
 *   Pointer to relevant device context.
 * @param[in] domain
 *   Pointer to domain handler.
 * @param[in] resource
 *   Pointer to action data resource.
 * @param[in] actions_len
 *   Total length of actions data in resource.
 * @param[out] action
 *   Pointer to a valid action on success, NULL otherwise.
 *
 *
 * @return
 *   0 on success, or -1 on failure and errno is set.
 */
static inline int
mlx5_flow_os_create_flow_action_modify_header(void *ctx,
					      void *domain,
					      void *resource,
					      uint32_t actions_len,
					      void **action)
{
#ifdef HAVE_REALMLX5_DR
	struct mlx5_flow_dv_modify_hdr_resource *res = resource;
	void *engine = res->ft_type == MLX5DV_FLOW_TABLE_TYPE_NIC_TX ?
		       mlx5_os_dr_tx_domain(ctx) :
		       res->ft_type == MLX5DV_FLOW_TABLE_TYPE_NIC_RX ?
		       mlx5_os_dr_domain(ctx) : NULL;

	/* As a reformat: the engine's. */
	RTE_SET_USED(domain);
	*action = NULL;
	if (engine == NULL || res->root) {
		rte_errno = ENOTSUP;
		return -rte_errno;
	}
	errno = 0;
	return mlx5_flow_os_create_flow_action_engine
		(mlx5dv_dr_action_create_modify_header
			(engine, 0, actions_len, (uint64_t *)res->actions),
		 action);
#else
	RTE_SET_USED(ctx);
	RTE_SET_USED(domain);
	RTE_SET_USED(resource);
	RTE_SET_USED(actions_len);
	RTE_SET_USED(action);
	rte_errno = ENOTSUP;
	return -rte_errno;
#endif
}

/**
 * Create flow action: destination flow table.
 *
 * @param[in] tbl_obj
 *   Pointer to destination table object.
 * @param[out] action
 *   Pointer to a valid action on success, NULL otherwise.
 *
 * @return
 *   0 on success, or negative value on failure and errno is set.
 */
static inline int
mlx5_flow_os_create_flow_action_dest_flow_tbl(void *tbl_obj, void **action)
{
#ifdef HAVE_REALMLX5_DR
	struct mlx5_action *jump;

	*action = NULL;
	if (tbl_obj == NULL) {
		rte_errno = ENOTSUP;
		return -rte_errno;
	}
	jump = mlx5_malloc(MLX5_MEM_ZERO, sizeof(*jump), 0, SOCKET_ID_ANY);
	if (jump == NULL) {
		rte_errno = ENOMEM;
		return -rte_errno;
	}
	jump->type = MLX5_DARWIN_ACTION_JUMP;
	jump->table = tbl_obj;
	jump->dr = mlx5dv_dr_action_create_dest_table(tbl_obj);
	if (jump->dr == NULL) {
		mlx5_free(jump);
		rte_errno = errno ? errno : ENOMEM;
		return -rte_errno;
	}
	*action = jump;
	return 0;
#else
	RTE_SET_USED(tbl_obj);
	RTE_SET_USED(action);
	rte_errno = ENOTSUP;
	return -rte_errno;
#endif
}

/**
 * Create flow action: destination port.
 *
 * @param[in] domain
 *   Pointer to domain handler.
 * @param[in] port_id
 *   Destination port ID.
 * @param[out] action
 *   Pointer to a valid action on success, NULL otherwise.
 *
 * @return
 *   0 on success, or negative value on failure and errno is set.
 */
static inline int
mlx5_flow_os_create_flow_action_dest_port(void *domain, uint32_t port_id,
					  void **action)
{
	RTE_SET_USED(domain);
	RTE_SET_USED(port_id);
	*action = NULL;
	rte_errno = ENOTSUP;
	return -rte_errno;
}

/**
 * Create flow action: push vlan.
 *
 * @param[in] domain
 *   Pointer to domain handler.
 * @param[in] vlan_tag
 *   VLAN tag value.
 * @param[out] action
 *   Pointer to a valid action on success, NULL otherwise.
 *
 * @return
 *   0 on success, or negative value on failure and errno is set.
 */
static inline int
mlx5_flow_os_create_flow_action_push_vlan(void *domain, rte_be32_t vlan_tag,
					  void **action)
{
#ifdef HAVE_REALMLX5_DR
	if (domain == NULL) {
		*action = NULL;
		rte_errno = ENOTSUP;
		return -rte_errno;
	}
	return mlx5_flow_os_create_flow_action_engine
		(mlx5dv_dr_action_create_push_vlan(domain, vlan_tag), action);
#else
	RTE_SET_USED(domain);
	RTE_SET_USED(vlan_tag);
	*action = NULL;
	rte_errno = ENOTSUP;
	return -rte_errno;
#endif
}

/**
 * Create flow action: count.
 *
 * @param[in] cnt_obj
 *   Pointer to DevX counter object.
 * @param[in] offset
 *   Offset of counter in array.
 * @param[out] action
 *   Pointer to a valid action on success, NULL otherwise.
 *
 * @return
 *   0 on success, or negative value on failure and errno is set.
 */
static inline int
mlx5_flow_os_create_flow_action_count(void *cnt_obj, uint16_t offset,
				      void **action)
{
	struct mlx5_action *count;

	*action = NULL;
	/* UINT16_MAX: the object is one counter, not a block of them. */
	if (cnt_obj == NULL) {
		rte_errno = ENOTSUP;
		return -rte_errno;
	}
	count = mlx5_malloc(MLX5_MEM_ZERO, sizeof(*count), 0, SOCKET_ID_ANY);
	if (count == NULL) {
		rte_errno = ENOMEM;
		return -rte_errno;
	}
	count->type = MLX5_DARWIN_ACTION_COUNT;
	count->counter = cnt_obj;
	count->counter_offset = offset == UINT16_MAX ? 0 : offset;
	*action = count;
	return 0;
}

/**
 * Create flow action: tag.
 *
 * @param[in] tag
 *   Tag value.
 * @param[out] action
 *   Pointer to a valid action on success, NULL otherwise.
 *
 * @return
 *   0 on success, or negative value on failure and errno is set.
 */
static inline int
mlx5_flow_os_create_flow_action_tag(uint32_t tag, void **action)
{
	struct mlx5_action *mark;

	*action = NULL;
	mark = mlx5_malloc(MLX5_MEM_ZERO, sizeof(*mark), 0, SOCKET_ID_ANY);
	if (mark == NULL) {
		rte_errno = ENOMEM;
		return -rte_errno;
	}
	mark->type = MLX5_DARWIN_ACTION_TAG;
	mark->tag = tag;
	*action = mark;
	return 0;
}

/**
 * Create flow action: drop.
 *
 * @param[out] action
 *   Pointer to a valid action on success, NULL otherwise.
 *
 * @return
 *   0 on success, or negative value on failure and errno is set.
 */
static inline int
mlx5_flow_os_create_flow_action_drop(void **action)
{
	struct mlx5_action *drop;

	*action = NULL;
	drop = mlx5_malloc(MLX5_MEM_ZERO, sizeof(*drop), 0, SOCKET_ID_ANY);
	if (drop == NULL) {
		rte_errno = ENOMEM;
		return -rte_errno;
	}
	drop->type = MLX5_DARWIN_ACTION_DROP;
	*action = drop;
	return 0;
}

/**
 * Create flow action: default miss.
 *
 * @param[out] action
 *   NULL action pointer.
 *
 * @return
 *   0 as success.
 */
static inline int
mlx5_flow_os_create_flow_action_default_miss(void **action)
{
	*action = 0;
	/* Silently ignore */
	return 0;
}

/**
 * Create flow action: send_to_kernel.
 *
 * @param[in] tbl
 *   Pointer to destination root table.
 * @param[in] priority
 *   Priority to which traffic will arrive.
 * @param[out] action
 *   Pointer to a valid action on success, NULL otherwise.
 *
 * @return
 *   0 on success, or -1 on failure and errno is set.
 */
static inline int
mlx5_flow_os_create_flow_action_send_to_kernel(void *tbl, uint16_t priority,
					  void **action)
{
	RTE_SET_USED(tbl);
	RTE_SET_USED(priority);
	*action = NULL;
	rte_errno = ENOTSUP;
	return -rte_errno;
}

/**
 * Create flow action: sampler
 *
 * @param[in] attr
 *   Pointer to sampler attribute
 * @param[out] action
 *   Pointer to a valid action on success, NULL otherwise.
 *
 * @return
 *   0 on success, or -1 on failure and errno is set.
 */
int mlx5_darwin_dr_sampler(struct mlx5dv_dr_flow_sampler_attr *attr,
			   void **action);

static inline int
mlx5_os_flow_dr_create_flow_action_sampler
			(struct mlx5dv_dr_flow_sampler_attr *attr,
			void **action)
{
	return mlx5_darwin_dr_sampler(attr, action);
}

/**
 * Create flow action: dest_array
 *
 * @param[in] domain
 *   Pointer to relevant domain.
 * @param[in] num_dest
 *   Number of destinations array.
 * @param[in] dests
 *   Array of destination attributes.
 * @param[out] action
 *   Pointer to a valid action on success, NULL otherwise.
 *
 * @return
 *   0 on success, or -1 on failure and errno is set.
 */
static inline int
mlx5_os_flow_dr_create_flow_action_dest_array
			(void *domain,
			 size_t num_dest,
			 struct mlx5dv_dr_action_dest_attr *dests[],
			 void **action)
{
	RTE_SET_USED(domain);
	RTE_SET_USED(num_dest);
	RTE_SET_USED(dests);
	*action = NULL;
	rte_errno = ENOTSUP;
	return -rte_errno;
}

/**
 * OS stub for mlx5_flow_adjust_priority() API.
 * Windows only supports flow priority 0 that cannot be adjusted.
 *
 * @param[in] dev
 *    Pointer to the Ethernet device structure.
 * @param[in] priority
 *    The rule base priority.
 * @param[in] subpriority
 *    The priority based on the items.
 *
 * @return
 *    0
 */
static inline uint32_t
mlx5_os_flow_adjust_priority(struct rte_eth_dev *dev, int32_t priority,
			  uint32_t subpriority)
{
	RTE_SET_USED(dev);
	RTE_SET_USED(priority);
	RTE_SET_USED(subpriority);
	return 0;
}

static inline int
mlx5_os_flow_dr_sync_domain(void *domain, uint32_t flags)
{
#ifdef HAVE_REALMLX5_DR
	if (domain != NULL)
		return mlx5dv_dr_domain_sync(domain, flags);
#else
	RTE_SET_USED(domain);
	RTE_SET_USED(flags);
#endif
	errno = ENOTSUP;
	return errno;
}

int mlx5_flow_os_validate_flow_attributes(struct rte_eth_dev *dev,
					const struct rte_flow_attr *attributes,
					bool external,
					struct rte_flow_error *error);
int mlx5_flow_os_create_flow_matcher(void *ctx,
				     void *attr,
				     void *table,
				     void **matcher);
int mlx5_flow_os_destroy_flow_matcher(void *matcher);
int mlx5_flow_os_create_flow_action_dest_devx_tir(struct mlx5_devx_obj *tir,
						  void **action);
int mlx5_flow_os_destroy_flow_action(void *action);
int mlx5_flow_os_create_flow(void *matcher, void *match_value,
			     size_t num_actions,
			     void *actions[], void **flow);
int mlx5_flow_os_destroy_flow(void *drv_flow_ptr);

/**
 * Validate ESP item.
 *
 * @param[in] item
 *   Item specification.
 * @param[in] item_flags
 *   Bit-fields that holds the items detected until now.
 * @param[in] target_protocol
 *   The next protocol in the previous item.
 * @param[in] allow_seq
 *   The match on sequence number is supported.
 * @param[out] error
 *   Pointer to error structure.
 *
 * @return
 *   0 on success, a negative errno value otherwise and rte_errno is set.
 */
int
mlx5_flow_os_validate_item_esp(const struct rte_eth_dev *dev,
			       const struct rte_flow_item *item,
			       uint64_t item_flags,
			       uint8_t target_protocol,
			       bool allow_seq,
			       struct rte_flow_error *error);

/**
 * Add per thread workspace to the global list for garbage collection.
 *
 * @param[in] ws
 *   Pointer to the flow workspace.
 */
void mlx5_flow_os_workspace_gc_add(struct mlx5_flow_workspace *ws);

#endif /* RTE_PMD_MLX5_FLOW_OS_H_ */
