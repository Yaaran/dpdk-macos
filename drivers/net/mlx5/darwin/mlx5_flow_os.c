/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright 2020 Mellanox Technologies, Ltd
 */

#include "mlx5_flow_os.h"
#include "mlx5_darwin_ext.h"

#include <rte_thread.h>

/**
 * Verify the @p attributes will be correctly understood by the NIC and store
 * them in the @p flow if everything is correct.
 *
 * @param[in] dev
 *   Pointer to dev struct.
 * @param[in] attributes
 *   Pointer to flow attributes
 * @param[in] external
 *   This flow rule is created by request external to PMD.
 * @param[out] error
 *   Pointer to error structure.
 *
 * @return
 *   - 0 on success and non root table (not a valid option for Windows yet).
 *   - 1 on success and root table.
 *   - a negative errno value otherwise and rte_errno is set.
 */
int
mlx5_flow_os_validate_flow_attributes(struct rte_eth_dev *dev,
				      const struct rte_flow_attr *attributes,
				      bool external,
				      struct rte_flow_error *error)
{
	struct mlx5_priv *priv = dev->data->dev_private;
	int ret = 1;

	RTE_SET_USED(external);
	if (attributes->egress && !attributes->ingress &&
	    !attributes->transfer) {
		/* Sent frames: the steering engine's tables only, group 0 too. */
		if (mlx5_os_dr_tx_domain(priv->sh->cdev->ctx) == NULL)
			return rte_flow_error_set(error, ENOTSUP,
					RTE_FLOW_ERROR_TYPE_ATTR_EGRESS, NULL,
					"egress rules are not supported");
		return 0;
	}
	if (attributes->group) {
		if (mlx5_os_dr_domain(priv->sh->cdev->ctx) == NULL)
			return rte_flow_error_set(error, ENOTSUP,
					RTE_FLOW_ERROR_TYPE_ATTR_GROUP, NULL,
					"groups are not supported");
		ret = 0;
	} else if (attributes->priority)
		return rte_flow_error_set(error, ENOTSUP,
					  RTE_FLOW_ERROR_TYPE_ATTR_PRIORITY,
					  NULL,
					  "priorities are not supported");
	if (attributes->transfer)
		return rte_flow_error_set(error, ENOTSUP,
					  RTE_FLOW_ERROR_TYPE_ATTR_TRANSFER,
					  NULL,
					  "transfer not supported");
	if (!(attributes->ingress))
		return rte_flow_error_set(error, ENOTSUP,
					  RTE_FLOW_ERROR_TYPE_ATTR_INGRESS,
					  NULL, "must specify ingress only");
	return ret;
}

/**
 * Create flow matcher in a flow table.
 *
 * @param[in] ctx
 *   Pointer to relevant device context.
 * @param[in] attr
 *   Pointer to relevant attributes.
 * @param[in] table
 *   Pointer to table object.
 * @param[out] matcher
 *   Pointer to a valid flow matcher object on success, NULL otherwise.
 *
 * @return
 *   0 on success, or errno on failure.
 */
int
mlx5_flow_os_create_flow_matcher(void *ctx,
				 void *attr,
				 void *table,
				 void **matcher)
{
	struct mlx5dv_flow_matcher_attr *mattr;

	*matcher = NULL;
	mattr = attr;
	if (mattr->type != IBV_FLOW_ATTR_NORMAL) {
		rte_errno = ENOTSUP;
		return -rte_errno;
	}
	struct mlx5_matcher *mlx5_matcher =
		mlx5_malloc(MLX5_MEM_ZERO,
		       sizeof(struct mlx5_matcher) +
		       MLX5_ST_SZ_BYTES(fte_match_param),
		       0, SOCKET_ID_ANY);
	if (!mlx5_matcher) {
		rte_errno = ENOMEM;
		return -rte_errno;
	}
	mlx5_matcher->ctx = ctx;
	memcpy(&mlx5_matcher->attr, attr, sizeof(mlx5_matcher->attr));
	memcpy(&mlx5_matcher->match_buf,
	       mattr->match_mask->match_buf,
	       MLX5_ST_SZ_BYTES(fte_match_param));
#ifdef HAVE_REALMLX5_DR
	/* A table above the first is the engine's, and so is its matcher. */
	if (table != NULL) {
		mlx5_matcher->dr = mlx5dv_dr_matcher_create
			(table, mattr->priority, mattr->match_criteria_enable,
			 mattr->match_mask);
		if (mlx5_matcher->dr == NULL) {
			rte_errno = errno ? errno : ENOMEM;
			mlx5_free(mlx5_matcher);
			return -rte_errno;
		}
	}
#else
	RTE_SET_USED(table);
#endif
	*matcher = mlx5_matcher;
	return 0;
}

/**
 * Destroy flow matcher.
 *
 * @param[in] matcher
 *   Pointer to matcher object to destroy.
 *
 * @return
 *   0 on success, or the value of errno on failure.
 */
int
mlx5_flow_os_destroy_flow_matcher(void *matcher)
{
#ifdef HAVE_REALMLX5_DR
	struct mlx5_matcher *mlx5_matcher = matcher;

	if (mlx5_matcher != NULL && mlx5_matcher->dr != NULL &&
	    mlx5dv_dr_matcher_destroy(mlx5_matcher->dr))
		return -1;
#endif
	mlx5_free(matcher);
	return 0;
}

/**
 * Create flow action: dest_devx_tir
 *
 * @param[in] tir
 *   Pointer to DevX tir object
 * @param[out] action
 *   Pointer to a valid action on success, NULL otherwise.
 *
 * @return
 *   0 on success, or errno on failure.
 */
int
mlx5_flow_os_create_flow_action_dest_devx_tir(struct mlx5_devx_obj *tir,
					      void **action)
{
	struct mlx5_action *mlx5_action =
		mlx5_malloc(MLX5_MEM_ZERO,
		       sizeof(struct mlx5_action),
		       0, SOCKET_ID_ANY);

	if (!mlx5_action) {
		rte_errno = ENOMEM;
		return -rte_errno;
	}
	mlx5_action->type = MLX5_FLOW_CONTEXT_DEST_TYPE_TIR;
	mlx5_action->dest_tir.id = tir->id;
	mlx5_action->tir = tir->obj;
	*action = mlx5_action;
	return 0;
}

/**
 * Destroy flow action.
 *
 * @param[in] action
 *   Pointer to action object to destroy.
 *
 * @return
 *   0 on success, or the value of errno on failure.
 */
int
mlx5_flow_os_destroy_flow_action(void *action)
{
#ifdef HAVE_REALMLX5_DR
	struct mlx5_action *mlx5_action = action;

	if (mlx5_action != NULL && mlx5_action->dr != NULL)
		mlx5dv_dr_action_destroy(mlx5_action->dr);
#endif
	mlx5_free(action);
	return 0;
}

/* A rule as this file hands it out: the engine's, or the port's first table's. */
struct mlx5_darwin_flow {
	void *dr;
	void *root;
};

#ifdef HAVE_REALMLX5_DR
/* The engine's form of an action, made the first time a rule of its needs it. */
static void *
mlx5_darwin_dr_action(void *ctx, struct mlx5_action *action)
{
	static rte_spinlock_t lock = RTE_SPINLOCK_INITIALIZER;
	void *obj;

	if (action->dr != NULL)
		return action->dr;
	rte_spinlock_lock(&lock);
	if (action->dr == NULL) {
		switch (action->type) {
		case MLX5_FLOW_CONTEXT_DEST_TYPE_TIR:
			obj = mlx5_os_dr_obj(ctx, action->tir);
			if (obj != NULL)
				action->dr =
				    mlx5dv_dr_action_create_dest_devx_tir(obj);
			break;
		case MLX5_DARWIN_ACTION_COUNT:
			obj = mlx5_os_dr_obj(ctx, action->counter);
			if (obj != NULL)
				action->dr =
				    mlx5dv_dr_action_create_flow_counter
					(obj, action->counter_offset);
			break;
		case MLX5_DARWIN_ACTION_TAG:
			action->dr = mlx5dv_dr_action_create_tag(action->tag);
			break;
		case MLX5_DARWIN_ACTION_DROP:
			action->dr = mlx5dv_dr_action_create_drop();
			break;
		default:
			break;
		}
	}
	rte_spinlock_unlock(&lock);
	return action->dr;
}

/*
 * A sampler: the engine's copy of what the flow layer asks, each action in
 * its engine form. The table to go on to is the engine's already.
 */
int
mlx5_darwin_dr_sampler(struct mlx5dv_dr_flow_sampler_attr *attr, void **action)
{
#ifdef HAVE_REALMLX5_DR
	void *dr_actions[MLX5_DV_MAX_NUMBER_OF_ACTIONS];
	struct mlx5dv_dr_flow_sampler_attr engine = *attr;
	size_t i;

	*action = NULL;
	if (attr->num_sample_actions > RTE_DIM(dr_actions) ||
	    attr->default_next_table == NULL) {
		rte_errno = ENOTSUP;
		return -rte_errno;
	}
	for (i = 0; i < attr->num_sample_actions; i++) {
		struct mlx5_action *one = (void *)attr->sample_actions[i];

		dr_actions[i] = one == NULL ? NULL :
				mlx5_darwin_dr_action(NULL, one);
		if (dr_actions[i] == NULL) {
			rte_errno = ENOTSUP;
			return -rte_errno;
		}
	}
	engine.sample_actions = (struct mlx5dv_dr_action **)dr_actions;
	errno = 0;
	return mlx5_flow_os_create_flow_action_engine
		(mlx5dv_dr_action_create_flow_sampler(&engine), action);
#else
	RTE_SET_USED(attr);
	*action = NULL;
	rte_errno = ENOTSUP;
	return -rte_errno;
#endif
}

static int
mlx5_darwin_dr_flow(struct mlx5_matcher *matcher, void *match_value,
		    size_t num_actions, void *actions[], void **flow)
{
	void *dr_actions[MLX5_DV_MAX_NUMBER_OF_ACTIONS];
	struct mlx5_darwin_flow *made;
	size_t i, n = 0;

	for (i = 0; i < num_actions; i++) {
		void *dr = actions[i] == NULL ? NULL :
			   mlx5_darwin_dr_action(matcher->ctx, actions[i]);

		/* The default miss is no action here. */
		if (actions[i] == NULL)
			continue;
		if (dr == NULL || n == RTE_DIM(dr_actions)) {
			DRV_LOG(DEBUG, "steering engine: no action of type 0x%x",
				((struct mlx5_action *)actions[i])->type);
			rte_errno = ENOTSUP;
			return -1;
		}
		dr_actions[n++] = dr;
	}
	made = mlx5_malloc(MLX5_MEM_ZERO, sizeof(*made), 0, SOCKET_ID_ANY);
	if (made == NULL) {
		rte_errno = ENOMEM;
		return -1;
	}
	made->dr = mlx5dv_dr_rule_create(matcher->dr, match_value, n,
					 dr_actions);
	if (made->dr == NULL) {
		rte_errno = errno ? errno : EINVAL;
		DRV_LOG(DEBUG, "steering engine: rule of %zu actions refused: %s",
			n, strerror(rte_errno));
		mlx5_free(made);
		return -1;
	}
	*flow = made;
	return 0;
}
#endif

/**
 * Create flow rule.
 *
 * @param[in] matcher
 *   Pointer to match mask structure.
 * @param[in] match_value
 *   Pointer to match value structure.
 * @param[in] num_actions
 *   Number of actions in flow rule.
 * @param[in] actions
 *   Pointer to array of flow rule actions.
 * @param[out] flow
 *   Pointer to a valid flow rule object on success, NULL otherwise.
 *
 * @return
 *   0 on success, or errno on failure.
 */
int
mlx5_flow_os_create_flow(void *matcher, void *match_value,
			 size_t num_actions,
			 void *actions[], void **flow)
{
	struct mlx5_action *action;
	struct mlx5_glue_rule_action more = { .drop = 0 };
	struct mlx5_darwin_flow *made;
	void *root;
	size_t i;
	struct mlx5_matcher *mlx5_matcher = matcher;
	struct mlx5_flow_dv_match_params *mlx5_match_value = match_value;
	uint32_t in[MLX5_ST_SZ_DW(devx_fs_rule_add_in)] = {0};
	void *matcher_c = MLX5_ADDR_OF(devx_fs_rule_add_in, in,
				       match_criteria);
	void *matcher_v = MLX5_ADDR_OF(devx_fs_rule_add_in, in,
				       match_value);

	MLX5_ASSERT(mlx5_matcher->ctx);
	*flow = NULL;
#ifdef HAVE_REALMLX5_DR
	if (mlx5_matcher->dr != NULL)
		return mlx5_darwin_dr_flow(mlx5_matcher, match_value,
					   num_actions, actions, flow);
#endif
	memcpy(matcher_c, mlx5_matcher->match_buf,
	       mlx5_match_value->size);
	/* Use mlx5_match_value->size for match criteria */
	memcpy(matcher_v, mlx5_match_value->buf,
	       mlx5_match_value->size);
	for (i = 0; i < num_actions; i++) {
		action = actions[i];
		if (action == NULL)
			continue;
		switch (action->type) {
		case MLX5_FLOW_CONTEXT_DEST_TYPE_TIR:
			MLX5_SET(devx_fs_rule_add_in, in,
				 dest.destination_type,
				 MLX5_FLOW_CONTEXT_DEST_TYPE_TIR);
			MLX5_SET(devx_fs_rule_add_in, in,
				 dest.destination_id,
				 action->dest_tir.id);
			break;
		case MLX5_DARWIN_ACTION_COUNT:
			more.counter = action->counter;
			more.counter_offset = action->counter_offset;
			break;
		case MLX5_DARWIN_ACTION_TAG:
			more.tagged = 1;
			more.tag = action->tag;
			break;
		case MLX5_DARWIN_ACTION_DROP:
			more.drop = 1;
			break;
#ifdef HAVE_REALMLX5_DR
		case MLX5_DARWIN_ACTION_JUMP:
			more.table = realmlx5_dr_table_obj(action->table);
			break;
#endif
		case MLX5_DARWIN_ACTION_ENGINE:
			/* A rewrite or a reformat: not in the first table. */
			rte_errno = ENOTSUP;
			return -1;
		default:
			break;
		}
	}
	MLX5_SET(devx_fs_rule_add_in, in, match_criteria_enable,
		mlx5_matcher->attr.match_criteria_enable);
	/* A rule that drops delivers nothing, so it has nothing to mark. */
	if (more.drop)
		more.tagged = 0;
	if (more.drop || more.tagged || more.counter != NULL ||
	    more.table != NULL)
		root = mlx5_glue->devx_fs_rule_add_action(mlx5_matcher->ctx,
							  in, sizeof(in), &more);
	else
		root = mlx5_glue->devx_fs_rule_add(mlx5_matcher->ctx, in,
						   sizeof(in));
	if (root == NULL)
		return -1;
	made = mlx5_malloc(MLX5_MEM_ZERO, sizeof(*made), 0, SOCKET_ID_ANY);
	if (made == NULL) {
		mlx5_glue->devx_fs_rule_del(root);
		rte_errno = ENOMEM;
		return -1;
	}
	made->root = root;
	*flow = made;
	return 0;
}

/**
 * Destroy flow rule.
 *
 * @param[in] drv_flow_ptr
 *   Pointer to flow rule object.
 *
 * @return
 *   0 on success, errno on failure.
 */
int
mlx5_flow_os_destroy_flow(void *drv_flow_ptr)
{
	struct mlx5_darwin_flow *made = drv_flow_ptr;
	int ret;

	if (made == NULL)
		return 0;
#ifdef HAVE_REALMLX5_DR
	if (made->dr != NULL)
		ret = mlx5dv_dr_rule_destroy(made->dr);
	else
#endif
		ret = mlx5_glue->devx_fs_rule_del(made->root);
	mlx5_free(made);
	return ret;
}

/* Key of thread specific flow workspace data. */
static rte_thread_key key_workspace;
/* Flow workspace global list head for garbage collector. */
static struct mlx5_flow_workspace *gc_head;
/* Spinlock for operating flow workspace list. */
static rte_spinlock_t mlx5_flow_workspace_lock = RTE_SPINLOCK_INITIALIZER;

void
mlx5_flow_os_workspace_gc_add(struct mlx5_flow_workspace *ws)
{
	rte_spinlock_lock(&mlx5_flow_workspace_lock);
	ws->gc = gc_head;
	gc_head = ws;
	rte_spinlock_unlock(&mlx5_flow_workspace_lock);
}

static void
mlx5_flow_os_workspace_gc_release(void)
{
	while (gc_head) {
		struct mlx5_flow_workspace *wks = gc_head;

		gc_head = wks->gc;
		mlx5_flow_release_workspace(wks);
	}
}

int
mlx5_flow_os_init_workspace_once(void)
{
	if (rte_thread_key_create(&key_workspace, NULL)) {
		DRV_LOG(ERR, "Can't create flow workspace data thread key.");
		rte_errno = ENOMEM;
		return -rte_errno;
	}
	return 0;
}

void *
mlx5_flow_os_get_specific_workspace(void)
{
	return rte_thread_value_get(key_workspace);
}

int
mlx5_flow_os_set_specific_workspace(struct mlx5_flow_workspace *data)
{
	return rte_thread_value_set(key_workspace, data);
}

void
mlx5_flow_os_release_workspace(void)
{
	rte_thread_key_delete(key_workspace);
	mlx5_flow_os_workspace_gc_release();
}

int
mlx5_flow_os_validate_item_esp(const struct rte_eth_dev *dev,
			    const struct rte_flow_item *item,
			    uint64_t item_flags,
			    uint8_t target_protocol,
			    bool allow_seq,
			    struct rte_flow_error *error)
{
	const struct rte_flow_item_esp *mask = item->mask;
	const struct rte_flow_item_esp *spec = item->spec;
	const int tunnel = !!(item_flags & MLX5_FLOW_LAYER_TUNNEL);
	const uint64_t l3m = tunnel ? MLX5_FLOW_LAYER_INNER_L3 :
				      MLX5_FLOW_LAYER_OUTER_L3;
	const uint64_t l4m = tunnel ? MLX5_FLOW_LAYER_INNER_L4 :
				      MLX5_FLOW_LAYER_OUTER_L4;
	static const struct rte_flow_item_esp mlx5_flow_item_esp_mask = {
		.hdr = {
			.spi = RTE_BE32(0xffffffff),
			.seq = RTE_BE32(0xffffffff),
		},
	};
	int ret;

	if (!(item_flags & l3m))
		return rte_flow_error_set(error, EINVAL,
					  RTE_FLOW_ERROR_TYPE_ITEM, item,
					  "L3 is mandatory to filter on L4");
	if (item_flags & l4m)
		return rte_flow_error_set(error, EINVAL,
					  RTE_FLOW_ERROR_TYPE_ITEM, item,
					  "multiple L4 layers not supported");
	if (target_protocol != 0xff && target_protocol != IPPROTO_ESP)
		return rte_flow_error_set(error, EINVAL,
					  RTE_FLOW_ERROR_TYPE_ITEM, item,
					  "protocol filtering not compatible"
					  " with ESP layer");
	if (!mask)
		mask = &rte_flow_item_esp_mask;
	if (spec && (spec->hdr.spi & mask->hdr.spi))
		return rte_flow_error_set(error, EINVAL,
					  RTE_FLOW_ERROR_TYPE_ITEM, item,
					  "matching on spi field in esp is not"
					  " supported on Windows");
	ret = mlx5_flow_item_acceptable
		(dev, item, (const uint8_t *)mask,
		 allow_seq ? (const uint8_t *)&mlx5_flow_item_esp_mask :
			     (const uint8_t *)&rte_flow_item_esp_mask,
		 sizeof(struct rte_flow_item_esp), MLX5_ITEM_RANGE_NOT_ACCEPTED,
		 error);
	if (ret < 0)
		return ret;
	return 0;
}
