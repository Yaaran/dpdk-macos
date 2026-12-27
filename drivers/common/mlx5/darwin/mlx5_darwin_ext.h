/* SPDX-License-Identifier: BSD-3-Clause */

#ifndef __MLX5_DARWIN_EXT_H__
#define __MLX5_DARWIN_EXT_H__

#include <pthread.h>

#include <realmlx5_devx_shim.h>

#include "mlx5_prm.h"

/*
 * macOS reaches the device through the realmlx5 kernel driver's command
 * channel, by way of the realmlx5-devx library. The types below carry the
 * names the code shared with the Windows port uses for the same things.
 */
#define devx_device rmx_device
#define devx_device_bdf rmx_device_bdf
typedef struct rmx_ctx devx_device_ctx;
typedef struct rmx_uar devx_uar_handle;

#define MLX5_DEVX_DEVICE_NAME_SIZE 16
#define MLX5_DEVX_DEVICE_PNP_SIZE 64

typedef struct mlx5_context {
	devx_device_ctx        *devx_ctx;
	struct devx_device mlx5_dev;
	/* set when the driver reports the device gone */
	volatile int removed;
	/* The steering engine (realmlx5-dr): whether the driver gave this
	 * process steering, the engine's context and its one receive domain,
	 * made at the first table above group 0.
	 */
	int steering;
	int dr_tried;
	void *dr_ctx;
	void *dr_domain;
	/* The transmit side: a domain, made at the first egress rule, and
	 * the table of its every send queue of this process sends through
	 * first while there is one (egress group 0); the send queues.
	 */
	int dr_tx_tried;
	void *dr_tx_domain;
	void *dr_tx_entry;
	void *dr_tx_hairpin; /* The table hairpin send queues go into. */
	void *sqs;
	pthread_mutex_t sq_lock;
} mlx5_context_st;

typedef struct {
	devx_device_ctx *devx_ctx;
	struct rmx_obj *obj;
	/* The head of the command that made it and of its answer, and the
	 * object as the steering engine takes it, made when first asked for.
	 */
	uint8_t made_in[16];
	uint8_t made_out[16];
	void *dr_obj;
	void *glue_ctx; /* The context it was made in. */
	/* A send queue: its way into the transmit table, and the next one. */
	void *tx_way;
	void *tx_way_table; /* Where tx_way leads. */
	uint8_t hairpin; /* A hairpin send queue. */
	void *next_sq;
} mlx5_devx_obj_st;

struct mlx5_devx_umem {
	void                   *addr;
	struct rmx_umem        *umem_hdl;
	uint32_t                umem_id;
};

struct mlx5_pd {
	void                   *obj;
	uint32_t                pdn;
	devx_device_ctx        *devx_ctx;
};

struct mlx5_devx_clock {
	uint64_t ticks;
	u64 clock_frequency_hz;
	int is_stable_clock_frequency;
};

/* What the flow code hands to the glue to add a receive rule. */
struct mlx5_ifc_devx_fs_rule_dest_bits {
	u8 destination_type[0x8];
	u8 destination_id[0x18];
	u8 reserved_at_20[0x20];
};

struct mlx5_ifc_devx_fs_rule_add_in_bits {
	u8 match_criteria_enable[0x20];
	u8 reserved_at_20[0x20];
	struct mlx5_ifc_devx_fs_rule_dest_bits dest;
	struct mlx5_ifc_fte_match_param_bits match_criteria;
	struct mlx5_ifc_fte_match_param_bits match_value;
};

#define GET_DEVX_CTX(ctx) (((mlx5_context_st *)ctx)->devx_ctx)
#define GET_OBJ_CTX(obj)  (((mlx5_devx_obj_st *)obj)->devx_ctx)

#endif /* __MLX5_DARWIN_EXT_H__ */
