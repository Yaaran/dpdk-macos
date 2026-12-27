/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright 2020 Mellanox Technologies, Ltd
 */

#ifndef MLX5_GLUE_H_
#define MLX5_GLUE_H_

#include <stddef.h>
#include <stdint.h>

#include <rte_byteorder.h>
#include <mlx5_darwin_defs.h>

#ifndef MLX5_GLUE_VERSION
#define MLX5_GLUE_VERSION ""
#endif

#ifndef HAVE_MLX5DV_DR
enum  mlx5dv_dr_domain_type { MLX5_UNUSED_DOMAIN_TYPE };
struct mlx5dv_dr_domain;
struct mlx5dv_dr_action;
#endif

#ifndef HAVE_MLX5_DR_CREATE_ACTION_FLOW_SAMPLE
struct mlx5dv_dr_flow_sampler_attr {
	uint32_t sample_ratio;
	void *default_next_table;
	size_t num_sample_actions;
	struct mlx5dv_dr_action **sample_actions;
	uint64_t action;
};
#endif

#ifndef HAVE_MLX5_DR_CREATE_ACTION_DEST_ARRAY
enum mlx5dv_dr_action_dest_type {
	MLX5DV_DR_ACTION_DEST,
	MLX5DV_DR_ACTION_DEST_REFORMAT,
};
struct mlx5dv_dr_action_dest_reformat {
	struct mlx5dv_dr_action *reformat;
	struct mlx5dv_dr_action *dest;
};
struct mlx5dv_dr_action_dest_attr {
	enum mlx5dv_dr_action_dest_type type;
	union {
		struct mlx5dv_dr_action *dest;
		struct mlx5dv_dr_action_dest_reformat *dest_reformat;
	};
};
#endif

enum {
	ALL_PROMISC,
	MC_PROMISC,
};

/* LIB_GLUE_VERSION must be updated every time this structure is modified. */
/*
 * What a receive rule does besides delivering to its TIR: drop instead,
 * mark what it delivers with a flow tag, count on a flow counter object.
 */
struct mlx5_glue_rule_action {
	uint8_t drop;
	uint8_t tagged;
	uint32_t tag;
	void *counter;
	uint32_t counter_offset;
	void *table; /* The shim's object of a table to go on to. */
};

/* A meter of the steering engine, as rdma-core lays it out. */
struct mlx5dv_dr_flow_meter_attr {
	void *next_table;
	uint8_t active;
	uint8_t reg_c_index;
	size_t flow_meter_parameter_sz;
	void *flow_meter_parameter;
};

struct mlx5_glue {
	const char *version;
	void *(*devx_obj_create)(void *ctx,
				 void *in, size_t inlen,
				 void *out, size_t outlen);
	int (*devx_obj_destroy)(void *obj);
	int (*devx_obj_query)(void *obj,
			      void *in, size_t inlen,
			      void *out, size_t outlen);
	int (*devx_obj_modify)(void *obj,
			       void *in, size_t inlen,
			       void *out, size_t outlen);
	int (*devx_general_cmd)(void *ctx,
			       void *in, size_t inlen,
			       void *out, size_t outlen);
	int (*devx_umem_dereg)(void *umem);
	void *(*devx_umem_reg)(void *ctx,
			void *addr, size_t size,
			uint32_t access, uint32_t *id);
	void *(*devx_alloc_uar)(void *ctx,
			uint32_t flags);
	void (*devx_free_uar)(void *uar);
	void *(*get_device_list)(int *num_devices);
	void (*free_device_list)(void *list);
	void *(*open_device)(void *device);
	int (*close_device)(void *ctx);
	int (*query_device)(void *device_bdf, void *dev_inf);
	void* (*query_hca_iseg)(void *ctx, uint32_t *cb_iseg);
	int (*devx_obj_query_async)(void *obj,
				    const void *in, size_t inlen,
				    size_t outlen, uint64_t wr_id,
				    void *cmd_comp);
	void *(*devx_create_cmd_comp)(void *ctx);
	void (*devx_destroy_cmd_comp)(void *cmd_comp);
	int (*devx_get_async_cmd_comp)(void *cmd_comp, void *cmd_resp,
				       size_t cmd_resp_len);
	int (*devx_cmd_comp_fd)(void *cmd_comp);
	void *(*devx_fs_rule_add)(void *ctx, void *in, uint32_t inlen);
	int (*devx_fs_rule_del)(void *flow);
	int (*devx_query_eqn)(void *context, uint32_t cpus, uint32_t *eqn);
	int (*query_rt_values)(void *ctx, void *devx_clock);
	void *(*devx_fs_rule_add_action)(void *ctx, void *in, uint32_t inlen,
			const struct mlx5_glue_rule_action *action);
	void *(*dv_create_flow_action_meter)
			(struct mlx5dv_dr_flow_meter_attr *attr);
	int (*destroy_flow_action)(void *action);
	int (*dv_modify_flow_action_meter)
			(void *action, struct mlx5dv_dr_flow_meter_attr *attr,
			 uint64_t modify_bits);
	struct mlx5dv_pp *(*dv_alloc_pp)(void *ctx, size_t pp_context_sz,
					 const void *pp_context,
					 uint32_t flags);
	void (*dv_free_pp)(struct mlx5dv_pp *pp);
	int (*devx_init_showdown_event)(void *ctx);
	int (*devx_set_promisc_vport)(void *ctx, uint32_t promisc_type, uint8_t f_enable);
	int (*devx_get_mtu)(void *ctx, uint32_t *mtu);
	int (*devx_set_mtu)(void *ctx, uint32_t mtu);
	ssize_t (*devx_get_event)(void *eventc,
				  struct mlx5dv_devx_async_event_hdr *event_data,
				  size_t event_resp_len);
};

extern const struct mlx5_glue *mlx5_glue;

#endif /* MLX5_GLUE_H_ */
