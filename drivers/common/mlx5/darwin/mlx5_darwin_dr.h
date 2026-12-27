/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright 2026 Michael David
 */

#ifndef RTE_PMD_MLX5_DARWIN_DR_H_
#define RTE_PMD_MLX5_DARWIN_DR_H_

#include <stddef.h>
#include <stdint.h>

#include <rte_compat.h>

/*
 * The steering engine on macOS: rdma-core's mlx5 software steering, built
 * as the realmlx5-dr library on top of the same shim the glue calls. Its
 * calls are declared here with plain pointers, so that nothing of rdma-core's
 * headers is needed to build the driver.
 */

/**
 * The receive domain of a device context, made on first use.
 *
 * @return
 *   The domain, or NULL where the process was not given steering, the
 *   library is not built in or the domain could not be made.
 */
__rte_internal
void *mlx5_os_dr_domain(void *ctx);

/**
 * A TIR or a flow counter made through the glue, as the engine's action
 * calls take it. It lives as long as the object.
 */
__rte_internal
void *mlx5_os_dr_obj(void *ctx, void *glue_obj);
/* The transmit domain; a table of its becomes, and stops being, egress group 0. */
__rte_internal
void *mlx5_os_dr_tx_domain(void *ctx);
__rte_internal
int mlx5_os_dr_tx_enter(void *ctx, void *table, int hairpin);
__rte_internal
void mlx5_os_dr_tx_leave(void *ctx, void *table);

#ifdef HAVE_REALMLX5_DR
void *mlx5dv_dr_table_create(void *domain, uint32_t level);
int mlx5dv_dr_table_destroy(void *table);
void *mlx5dv_dr_matcher_create(void *table, uint16_t priority,
			       uint8_t match_criteria_enable, void *mask);
int mlx5dv_dr_matcher_destroy(void *matcher);
void *mlx5dv_dr_rule_create(void *matcher, void *value, size_t num_actions,
			    void *actions[]);
int mlx5dv_dr_rule_destroy(void *rule);
void *mlx5dv_dr_action_create_dest_table(void *table);
void *mlx5dv_dr_action_create_pop_vlan(void);
void *mlx5dv_dr_action_create_push_vlan(void *domain, uint32_t vlan_hdr);
void *mlx5dv_dr_action_create_dest_devx_tir(void *devx_obj);
void *mlx5dv_dr_action_create_flow_counter(void *devx_obj, uint32_t offset);
void *mlx5dv_dr_action_create_tag(uint32_t tag);
void *mlx5dv_dr_action_create_drop(void);
void *mlx5dv_dr_action_create_flow_sampler(void *attr);
void *mlx5dv_dr_action_create_flow_meter(void *attr);
int mlx5dv_dr_action_modify_flow_meter(void *action, void *attr,
				       uint64_t modify_field_select);
void *mlx5dv_dr_action_create_modify_header(void *domain, uint32_t flags,
					    size_t actions_sz,
					    uint64_t actions[]);
void *mlx5dv_dr_action_create_packet_reformat(void *domain, uint32_t flags,
					      int reformat_type,
					      size_t data_sz, void *data);
int mlx5dv_dr_action_destroy(void *action);
int mlx5dv_dr_domain_sync(void *domain, uint32_t flags);
void *realmlx5_dr_table_obj(void *table);
#endif

#endif /* RTE_PMD_MLX5_DARWIN_DR_H_ */
