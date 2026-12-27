/* SPDX-License-Identifier: BSD-3-Clause */

#include <errno.h>
#include <fcntl.h>
#include <stdalign.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <eal_export.h>
#include <rte_malloc.h>

#include "mlx5_glue.h"
#include "../mlx5_common_log.h"
#include "mlx5_darwin_ext.h"
#include "mlx5_darwin_dr.h"
#include "mlx5_darwin_defs.h"
#include "../mlx5_malloc.h"

#ifdef HAVE_REALMLX5_DR
void *realmlx5_dr_open(struct rmx_ctx *port, const char *name);
void realmlx5_dr_close(void *context);
void *realmlx5_dr_wrap(void *context, struct rmx_obj *object, const void *in,
		       const void *out);
void realmlx5_dr_unwrap(void *wrapper);
void *mlx5dv_dr_domain_create(void *context, int type);
int mlx5dv_dr_domain_destroy(void *domain);

RTE_EXPORT_INTERNAL_SYMBOL(mlx5_os_dr_domain)
void *
mlx5_os_dr_domain(void *ctx)
{
	mlx5_context_st *mlx5_ctx = ctx;

	if (mlx5_ctx == NULL || !mlx5_ctx->steering)
		return NULL;
	if (mlx5_ctx->dr_tried)
		return mlx5_ctx->dr_domain;
	mlx5_ctx->dr_tried = 1;
	mlx5_ctx->dr_ctx = realmlx5_dr_open(mlx5_ctx->devx_ctx, "realmlx5");
	if (mlx5_ctx->dr_ctx == NULL) {
		DRV_LOG(WARNING, "steering engine: no context (errno %d)", errno);
		return NULL;
	}
	/* 0: a receive domain (MLX5DV_DR_DOMAIN_TYPE_NIC_RX). */
	mlx5_ctx->dr_domain = mlx5dv_dr_domain_create(mlx5_ctx->dr_ctx, 0);
	if (mlx5_ctx->dr_domain == NULL)
		DRV_LOG(WARNING, "steering engine: no receive domain (errno %d),"
			" flow groups above 0 are not available", errno);
	else
		DRV_LOG(INFO, "steering engine: receive domain made");
	return mlx5_ctx->dr_domain;
}


/*
 * A send queue's way into the transmit domain; the lock is held. A hairpin
 * queue goes into the table kept for what hairpin rules do on the way out,
 * when there is one, and is not seen by egress group 0 then; every other
 * queue, and a hairpin queue without such a table, goes into egress group 0
 * when that exists. A queue with neither sends as it always did.
 */
static int
mlx5_glue_tx_way(mlx5_context_st *mlx5_ctx, mlx5_devx_obj_st *sq)
{
	void *want = sq->hairpin && mlx5_ctx->dr_tx_hairpin != NULL ?
		     mlx5_ctx->dr_tx_hairpin : mlx5_ctx->dr_tx_entry;

	if (sq->tx_way_table == want)
		return 0;
	if (sq->tx_way != NULL)
		rmx_tx_rule_del(sq->tx_way);
	sq->tx_way = NULL;
	sq->tx_way_table = NULL;
	if (want == NULL)
		return 0;
	sq->tx_way = rmx_tx_rule_add(mlx5_ctx->devx_ctx, sq->obj,
				     realmlx5_dr_table_obj(want));
	if (sq->tx_way == NULL)
		return -1;
	sq->tx_way_table = want;
	return 0;
}

/* Every send queue's way as the two tables now stand; the lock is held. */
static int
mlx5_glue_tx_ways(mlx5_context_st *mlx5_ctx)
{
	mlx5_devx_obj_st *sq;
	int failed = 0;

	for (sq = mlx5_ctx->sqs; sq != NULL; sq = sq->next_sq)
		if (mlx5_glue_tx_way(mlx5_ctx, sq) && !failed)
			failed = errno ? errno : EIO;
	return failed;
}

static void
mlx5_glue_tx_close(mlx5_context_st *mlx5_ctx)
{
	pthread_mutex_lock(&mlx5_ctx->sq_lock);
	mlx5_ctx->dr_tx_entry = NULL;
	mlx5_ctx->dr_tx_hairpin = NULL;
	(void)mlx5_glue_tx_ways(mlx5_ctx);
	pthread_mutex_unlock(&mlx5_ctx->sq_lock);
	if (mlx5_ctx->dr_tx_domain != NULL &&
	    mlx5dv_dr_domain_destroy(mlx5_ctx->dr_tx_domain))
		DRV_LOG(WARNING, "steering engine: the transmit domain is still in use");
	mlx5_ctx->dr_tx_domain = NULL;
}

RTE_EXPORT_INTERNAL_SYMBOL(mlx5_os_dr_tx_domain)
void *
mlx5_os_dr_tx_domain(void *ctx)
{
	mlx5_context_st *mlx5_ctx = ctx;

	if (mlx5_os_dr_domain(ctx) == NULL)
		return NULL;
	if (mlx5_ctx->dr_tx_tried)
		return mlx5_ctx->dr_tx_domain;
	mlx5_ctx->dr_tx_tried = 1;
	/* 1: a transmit domain (MLX5DV_DR_DOMAIN_TYPE_NIC_TX). */
	mlx5_ctx->dr_tx_domain = mlx5dv_dr_domain_create(mlx5_ctx->dr_ctx, 1);
	if (mlx5_ctx->dr_tx_domain == NULL)
		DRV_LOG(WARNING, "steering engine: no transmit domain (errno %d),"
			" egress rules are not available", errno);
	else
		DRV_LOG(INFO, "steering engine: transmit domain made");
	return mlx5_ctx->dr_tx_domain;
}

/*
 * `table`, of the transmit domain, is egress group 0 from here on: what
 * every send queue of this process sends goes through it first. All of
 * them or none: a rule that saw some queues only would be no rule.
 * With `hairpin` it is the table of what hairpin rules do on the way out
 * instead, and the hairpin send queues go into it.
 */
RTE_EXPORT_INTERNAL_SYMBOL(mlx5_os_dr_tx_enter)
int
mlx5_os_dr_tx_enter(void *ctx, void *table, int hairpin)
{
	mlx5_context_st *mlx5_ctx = ctx;
	void **slot;
	int failed;

	if (mlx5_ctx == NULL || table == NULL || mlx5_ctx->dr_tx_domain == NULL)
		return -ENOTSUP;
	slot = hairpin ? &mlx5_ctx->dr_tx_hairpin : &mlx5_ctx->dr_tx_entry;
	pthread_mutex_lock(&mlx5_ctx->sq_lock);
	if (*slot != NULL) {
		pthread_mutex_unlock(&mlx5_ctx->sq_lock);
		return *slot == table ? 0 : -EEXIST;
	}
	*slot = table;
	failed = mlx5_glue_tx_ways(mlx5_ctx);
	if (failed) {
		*slot = NULL;
		(void)mlx5_glue_tx_ways(mlx5_ctx);
	}
	pthread_mutex_unlock(&mlx5_ctx->sq_lock);
	if (failed)
		DRV_LOG(WARNING, "steering engine: no way to the transmit table"
			" (errno %d), %s rules are not available", failed,
			hairpin ? "such hairpin" : "egress");
	return -failed;
}

RTE_EXPORT_INTERNAL_SYMBOL(mlx5_os_dr_tx_leave)
void
mlx5_os_dr_tx_leave(void *ctx, void *table)
{
	mlx5_context_st *mlx5_ctx = ctx;

	if (mlx5_ctx == NULL || table == NULL)
		return;
	pthread_mutex_lock(&mlx5_ctx->sq_lock);
	if (mlx5_ctx->dr_tx_entry == table)
		mlx5_ctx->dr_tx_entry = NULL;
	else if (mlx5_ctx->dr_tx_hairpin == table)
		mlx5_ctx->dr_tx_hairpin = NULL;
	else
		table = NULL;
	if (table != NULL)
		(void)mlx5_glue_tx_ways(mlx5_ctx);
	pthread_mutex_unlock(&mlx5_ctx->sq_lock);
}

RTE_EXPORT_INTERNAL_SYMBOL(mlx5_os_dr_obj)
void *
mlx5_os_dr_obj(void *ctx, void *glue_obj)
{
	mlx5_context_st *mlx5_ctx = ctx;
	mlx5_devx_obj_st *devx_obj = glue_obj;

	if (mlx5_ctx == NULL && devx_obj != NULL)
		mlx5_ctx = devx_obj->glue_ctx;
	if (mlx5_ctx == NULL || devx_obj == NULL || mlx5_ctx->dr_ctx == NULL)
		return NULL;
	if (devx_obj->dr_obj == NULL)
		devx_obj->dr_obj = realmlx5_dr_wrap(mlx5_ctx->dr_ctx,
						    devx_obj->obj,
						    devx_obj->made_in,
						    devx_obj->made_out);
	return devx_obj->dr_obj;
}

static void
mlx5_glue_dr_close(mlx5_context_st *mlx5_ctx)
{
	mlx5_glue_tx_close(mlx5_ctx);
	if (mlx5_ctx->dr_domain != NULL &&
	    mlx5dv_dr_domain_destroy(mlx5_ctx->dr_domain))
		DRV_LOG(WARNING, "steering engine: the domain is still in use");
	if (mlx5_ctx->dr_ctx != NULL)
		realmlx5_dr_close(mlx5_ctx->dr_ctx);
	mlx5_ctx->dr_domain = NULL;
	mlx5_ctx->dr_ctx = NULL;
}
#else
RTE_EXPORT_INTERNAL_SYMBOL(mlx5_os_dr_domain)
void *
mlx5_os_dr_domain(void *ctx)
{
	RTE_SET_USED(ctx);
	return NULL;
}

RTE_EXPORT_INTERNAL_SYMBOL(mlx5_os_dr_obj)
void *
mlx5_os_dr_obj(void *ctx, void *glue_obj)
{
	RTE_SET_USED(ctx);
	RTE_SET_USED(glue_obj);
	return NULL;
}

RTE_EXPORT_INTERNAL_SYMBOL(mlx5_os_dr_tx_domain)
void *
mlx5_os_dr_tx_domain(void *ctx)
{
	RTE_SET_USED(ctx);
	return NULL;
}

RTE_EXPORT_INTERNAL_SYMBOL(mlx5_os_dr_tx_enter)
int
mlx5_os_dr_tx_enter(void *ctx, void *table, int hairpin)
{
	RTE_SET_USED(hairpin);
	RTE_SET_USED(ctx);
	RTE_SET_USED(table);
	return -ENOTSUP;
}

RTE_EXPORT_INTERNAL_SYMBOL(mlx5_os_dr_tx_leave)
void
mlx5_os_dr_tx_leave(void *ctx, void *table)
{
	RTE_SET_USED(ctx);
	RTE_SET_USED(table);
}

static void
mlx5_glue_dr_close(mlx5_context_st *mlx5_ctx)
{
	RTE_SET_USED(mlx5_ctx);
}
#endif

/*
 * The device calls of the mlx5 drivers on macOS, each one a call into the
 * realmlx5-devx library. That library returns a negative errno, or NULL with
 * errno set; so do these.
 */

static void *
mlx5_glue_devx_get_device_list(int *num_devices)
{
	struct rmx_device_bdf *list = NULL;
	size_t count = 0;
	int ret = rmx_get_device_list(&count, &list);

	if (ret != 0 || list == NULL) {
		errno = ret != 0 ? -ret : ENOENT;
		*num_devices = 0;
		return NULL;
	}
	*num_devices = (int)count;
	return list;
}

static void
mlx5_glue_devx_free_device_list(void *list)
{
	if (!list) {
		errno = EINVAL;
		return;
	}
	rmx_free_device_list(list);
}

static int
mlx5_glue_devx_close_device(void *ctx)
{
	mlx5_context_st *mlx5_ctx = ctx;
	int rc;

	if (!ctx)
		return -EINVAL;
	mlx5_glue_dr_close(mlx5_ctx);
	pthread_mutex_destroy(&mlx5_ctx->sq_lock);
	rc = rmx_close_device(mlx5_ctx->devx_ctx);
	free(mlx5_ctx);
	return rc;
}

static void *
mlx5_glue_devx_open_device(void *device)
{
	mlx5_context_st *mlx5_ctx;
	int err;

	if (!device) {
		errno = EINVAL;
		return NULL;
	}
	mlx5_ctx = calloc(1, sizeof(*mlx5_ctx));
	if (!mlx5_ctx) {
		errno = ENOMEM;
		return NULL;
	}
	mlx5_ctx->devx_ctx = rmx_open_device(device);
	if (mlx5_ctx->devx_ctx == NULL) {
		err = errno;
		goto error;
	}
	err = pthread_mutex_init(&mlx5_ctx->sq_lock, NULL);
	if (err != 0) {
		rmx_close_device(mlx5_ctx->devx_ctx);
		goto error;
	}
	/* Asked for before anything is made, the only time it is given. */
	mlx5_ctx->steering = rmx_steering(mlx5_ctx->devx_ctx) == 0;
	return mlx5_ctx;
error:
	free(mlx5_ctx);
	errno = err;
	return NULL;
}

static int
mlx5_glue_devx_query_device(void *device_bdf, void *dev_inf)
{
	if (!device_bdf || !dev_inf)
		return -EINVAL;
	return rmx_query_device(device_bdf, dev_inf);
}

/* The device's registers are not mapped into a process on macOS. */
static void *
mlx5_glue_devx_query_hca_iseg_mapping(void *ctx, uint32_t *cb_iseg)
{
	RTE_SET_USED(ctx);
	if (cb_iseg != NULL)
		*cb_iseg = 0;
	errno = ENOTSUP;
	return NULL;
}

static void *
mlx5_glue_devx_obj_create(void *ctx,
			      void *in, size_t inlen,
			      void *out, size_t outlen)
{
	mlx5_devx_obj_st *devx_obj;

	if (!ctx) {
		errno = EINVAL;
		return NULL;
	}
	devx_obj = calloc(1, sizeof(*devx_obj));
	if (!devx_obj) {
		errno = ENOMEM;
		return NULL;
	}
	devx_obj->devx_ctx = GET_DEVX_CTX(ctx);
	devx_obj->obj = rmx_obj_create(devx_obj->devx_ctx, in, inlen, out, outlen);
	if (devx_obj->obj == NULL) {
		int err = errno;

		free(devx_obj);
		errno = err;
		return NULL;
	}
	devx_obj->glue_ctx = ctx;
	/* A send queue (CREATE_SQ) goes through the transmit table, if any. */
	if (inlen >= 2 && ((const uint8_t *)in)[0] == 0x09 &&
	    ((const uint8_t *)in)[1] == 0x04) {
		mlx5_context_st *mlx5_ctx = ctx;

		/* sqc.hairpin, as the driver reads it. */
		devx_obj->hairpin = inlen > 33 &&
				    (((const uint8_t *)in)[33] & 0x02) != 0;
		pthread_mutex_lock(&mlx5_ctx->sq_lock);
		devx_obj->next_sq = mlx5_ctx->sqs;
		mlx5_ctx->sqs = devx_obj;
#ifdef HAVE_REALMLX5_DR
		if (mlx5_glue_tx_way(mlx5_ctx, devx_obj))
			DRV_LOG(WARNING, "steering engine: a send queue has no"
				" way to the transmit table (errno %d)", errno);
#endif
		pthread_mutex_unlock(&mlx5_ctx->sq_lock);
	}
	if (inlen >= sizeof(devx_obj->made_in) &&
	    outlen >= sizeof(devx_obj->made_out)) {
		memcpy(devx_obj->made_in, in, sizeof(devx_obj->made_in));
		memcpy(devx_obj->made_out, out, sizeof(devx_obj->made_out));
	}
	return devx_obj;
}

static int
mlx5_glue_devx_obj_destroy(void *obj)
{
	mlx5_devx_obj_st *devx_obj = obj;
	int rc;

	if (!obj)
		return -EINVAL;
	if (devx_obj->made_in[0] == 0x09 && devx_obj->made_in[1] == 0x04 &&
	    devx_obj->glue_ctx != NULL) {
		mlx5_context_st *mlx5_ctx = devx_obj->glue_ctx;
		mlx5_devx_obj_st **at;

		pthread_mutex_lock(&mlx5_ctx->sq_lock);
		for (at = (mlx5_devx_obj_st **)&mlx5_ctx->sqs; *at != NULL;
		     at = (mlx5_devx_obj_st **)&(*at)->next_sq)
			if (*at == devx_obj) {
				*at = devx_obj->next_sq;
				break;
			}
		if (devx_obj->tx_way != NULL)
			rmx_tx_rule_del(devx_obj->tx_way);
		devx_obj->tx_way = NULL;
		devx_obj->tx_way_table = NULL;
		pthread_mutex_unlock(&mlx5_ctx->sq_lock);
	}
#ifdef HAVE_REALMLX5_DR
	if (devx_obj->dr_obj != NULL)
		realmlx5_dr_unwrap(devx_obj->dr_obj);
#endif
	rc = rmx_obj_destroy(devx_obj->obj);
	free(devx_obj);
	return rc;
}

static int
mlx5_glue_devx_cmd(struct rmx_ctx *ctx, void *in, size_t inlen,
		   void *out, size_t outlen)
{
	int rc = ctx == NULL ? -EINVAL : rmx_cmd(ctx, in, inlen, out, outlen);

	/* The common DevX error path reads errno, but rmx_cmd returns -errno. */
	if (rc < 0)
		errno = -rc;
	return rc;
}

static int
mlx5_glue_devx_general_cmd(void *ctx, void *in, size_t inlen,
			   void *out, size_t outlen)
{
	return mlx5_glue_devx_cmd(ctx == NULL ? NULL : GET_DEVX_CTX(ctx),
				  in, inlen, out, outlen);
}

/* Both devx_obj_query and devx_obj_modify use the object's own context. */
static int
mlx5_glue_devx_obj_cmd(void *obj, void *in, size_t inlen,
		       void *out, size_t outlen)
{
	return mlx5_glue_devx_cmd(obj == NULL ? NULL : GET_OBJ_CTX(obj),
				  in, inlen, out, outlen);
}

/*
 * A command asked for without waiting. The driver's channel answers each
 * command before it returns, so the command is run here and its answer is
 * left in a pipe: the asker hears of it on the pipe's descriptor, from the
 * interrupt thread, as it would from rdma-core. One answer is one write,
 * short enough to arrive whole.
 */
struct mlx5_glue_cmd_comp {
	int rd;
	int wr;
};

#define MLX5_GLUE_ASYNC_OUT_MAX 256

struct mlx5_glue_async_answer {
	uint64_t wr_id;
	uint32_t outlen;
	uint8_t out[MLX5_GLUE_ASYNC_OUT_MAX];
};

static void *
mlx5_glue_devx_create_cmd_comp(void *ctx)
{
	struct mlx5_glue_cmd_comp *comp;
	int fds[2];

	if (ctx == NULL || pipe(fds) != 0)
		return NULL;
	comp = calloc(1, sizeof(*comp));
	if (comp == NULL ||
	    fcntl(fds[0], F_SETFL, fcntl(fds[0], F_GETFL) | O_NONBLOCK) != 0 ||
	    fcntl(fds[1], F_SETFL, fcntl(fds[1], F_GETFL) | O_NONBLOCK) != 0) {
		close(fds[0]);
		close(fds[1]);
		free(comp);
		return NULL;
	}
	comp->rd = fds[0];
	comp->wr = fds[1];
	return comp;
}

static void
mlx5_glue_devx_destroy_cmd_comp(void *cmd_comp)
{
	struct mlx5_glue_cmd_comp *comp = cmd_comp;

	if (comp == NULL)
		return;
	close(comp->rd);
	close(comp->wr);
	free(comp);
}

static int
mlx5_glue_devx_cmd_comp_fd(void *cmd_comp)
{
	struct mlx5_glue_cmd_comp *comp = cmd_comp;

	return comp != NULL ? comp->rd : -1;
}

static int
mlx5_glue_devx_get_async_cmd_comp(void *cmd_comp, void *cmd_resp,
				  size_t cmd_resp_len)
{
	struct mlx5_glue_cmd_comp *comp = cmd_comp;
	struct mlx5dv_devx_async_cmd_hdr *hdr = cmd_resp;
	struct mlx5_glue_async_answer answer;
	ssize_t got;

	if (comp == NULL || hdr == NULL || cmd_resp_len < sizeof(*hdr))
		return EINVAL;
	got = read(comp->rd, &answer, sizeof(answer));
	if (got < 0)
		return errno;
	if (got != (ssize_t)sizeof(answer))
		return EIO;
	if (answer.outlen > cmd_resp_len - sizeof(*hdr))
		answer.outlen = cmd_resp_len - sizeof(*hdr);
	hdr->wr_id = answer.wr_id;
	memcpy(hdr->out_data, answer.out, answer.outlen);
	return 0;
}

static int
mlx5_glue_devx_obj_query_async(void *obj, const void *in, size_t inlen,
			       size_t outlen, uint64_t wr_id, void *cmd_comp)
{
	struct mlx5_glue_cmd_comp *comp = cmd_comp;
	struct mlx5_glue_async_answer answer;
	uint8_t cmd[MLX5_GLUE_ASYNC_OUT_MAX];
	int rc;

	if (obj == NULL || comp == NULL || in == NULL ||
	    inlen > sizeof(cmd) || outlen > sizeof(answer.out))
		return EINVAL;
	memset(&answer, 0, sizeof(answer));
	memcpy(cmd, in, inlen);
	rc = rmx_cmd(GET_OBJ_CTX(obj), cmd, inlen, answer.out, outlen);
	/* A command that failed without firmware saying so still failed. */
	if (rc != 0 && answer.out[0] == 0)
		answer.out[0] = 0x1;
	answer.outlen = outlen;
	answer.wr_id = wr_id;
	if (write(comp->wr, &answer, sizeof(answer)) !=
	    (ssize_t)sizeof(answer))
		return errno ? errno : EIO;
	return 0;
}

static int
mlx5_glue_devx_umem_dereg(void *pumem)
{
	if (!pumem)
		return -EINVAL;
	return rmx_umem_unreg(pumem);
}

static void *
mlx5_glue_devx_umem_reg(void *ctx, void *addr, size_t size,
				  uint32_t access, uint32_t *id)
{
	if (!ctx) {
		errno = EINVAL;
		return NULL;
	}
	return rmx_umem_reg(GET_DEVX_CTX(ctx), addr, size, access != 0, id);
}

static void *
mlx5_glue_devx_alloc_uar(void *ctx,
		uint32_t flags)
{
	if (!ctx) {
		errno = EINVAL;
		return NULL;
	}
	return rmx_alloc_uar(GET_DEVX_CTX(ctx), flags);
}

static int
mlx5_glue_devx_query_eqn(void *ctx,
		uint32_t cpus, uint32_t *eqn)
{
	if (!ctx)
		return -EINVAL;
	return rmx_query_eqn(GET_DEVX_CTX(ctx), cpus, eqn);
}

static void
mlx5_glue_devx_free_uar(void *uar)
{
	rmx_free_uar(uar);
}

static_assert(MLX5_ST_SZ_BYTES(fte_match_param) == 0x200,
	"PRM size of fte_match_param is broken! cannot compile macOS!");

static void*
mlx5_glue_devx_fs_rule_add_action(void *ctx, void *in, uint32_t inlen,
				  const struct mlx5_glue_rule_action *action)
{
	struct rmx_rule_action act = { .tirn = 0 };
	void *rule;
	int err;

	if (!ctx || !in || inlen < MLX5_ST_SZ_BYTES(devx_fs_rule_add_in)) {
		errno = EINVAL;
		return NULL;
	}
	if (action != NULL) {
		act.drop = action->drop;
		act.tagged = action->tagged;
		act.tag = action->tag;
		if (action->counter != NULL) {
			act.counter = ((mlx5_devx_obj_st *)action->counter)->obj;
			act.counter_offset = action->counter_offset;
		}
		act.table = action->table;
	}
	if (!act.drop && act.table == NULL &&
	    MLX5_GET(devx_fs_rule_add_in, in, dest.destination_type) !=
			MLX5_FLOW_CONTEXT_DEST_TYPE_TIR) {
		errno = ENOTSUP;
		return NULL;
	}
	if (act.table == NULL)
		act.tirn = MLX5_GET(devx_fs_rule_add_in, in, dest.destination_id);
	rule = rmx_fs_rule_add_action(GET_DEVX_CTX(ctx),
			MLX5_GET(devx_fs_rule_add_in, in, match_criteria_enable),
			MLX5_ADDR_OF(devx_fs_rule_add_in, in, match_criteria),
			MLX5_ADDR_OF(devx_fs_rule_add_in, in, match_value),
			MLX5_ST_SZ_BYTES(fte_match_param), &act);
	err = errno;
	if (rte_log_can_log(mlx5_common_logtype, RTE_LOG_DEBUG)) {
		const uint8_t *mask = (const uint8_t *)MLX5_ADDR_OF(devx_fs_rule_add_in, in, match_criteria);
		const uint8_t *value = (const uint8_t *)MLX5_ADDR_OF(devx_fs_rule_add_in, in, match_value);
		char text[2 * 64 + 2 * 64 + 8];
		unsigned int i, at = 0;

		/* the outer headers: what was asked to match, then the values */
		for (i = 0; i < 64; i++)
			at += snprintf(text + at, sizeof(text) - at, "%02x", mask[i]);
		text[at++] = '/';
		for (i = 0; i < 64; i++)
			at += snprintf(text + at, sizeof(text) - at, "%02x", value[i]);
		DRV_LOG(DEBUG, "receive rule to TIR 0x%x%s%s%s, criteria 0x%x: %s (%s)",
			MLX5_GET(devx_fs_rule_add_in, in, dest.destination_id),
			act.drop ? ", drop" : "", act.tagged ? ", tagged" : "",
			act.counter != NULL ? ", counted" : "",
			MLX5_GET(devx_fs_rule_add_in, in, match_criteria_enable),
			text, rule != NULL ? "added" : strerror(err));
	}
	errno = err;
	return rule;
}

static void *
mlx5_glue_devx_fs_rule_add(void *ctx, void *in, uint32_t inlen)
{
	return mlx5_glue_devx_fs_rule_add_action(ctx, in, inlen, NULL);
}

static int
mlx5_glue_devx_fs_rule_del(void *flow)
{
	if (!flow)
		return -EINVAL;
	return rmx_fs_rule_del(flow);
}

static int
mlx5_glue_query_rt_values(void *ctx, void *devx_clock)
{
	struct mlx5_devx_clock *clock = devx_clock;
	int err;

	if (!ctx || !clock) {
		errno = EINVAL;
		return errno;
	}
	err = rmx_clock_query(GET_DEVX_CTX(ctx), &clock->ticks,
			&clock->clock_frequency_hz);
	if (err != 0) {
		errno = -err;
		return errno;
	}
	clock->is_stable_clock_frequency = 1;
	return 0;
}

/* A rate, with the port it was made on so that it can be given back. */
struct mlx5_glue_pp {
	struct mlx5dv_pp pp;
	struct rmx_ctx *devx_ctx;
};

static struct mlx5dv_pp *
mlx5_glue_dv_alloc_pp(void *ctx, size_t pp_context_sz, const void *pp_context,
		      uint32_t flags)
{
	struct mlx5_glue_pp *rate;
	uint32_t index = 0;
	int err;

	RTE_SET_USED(flags);
	if (ctx == NULL || pp_context == NULL || pp_context_sz != 48) {
		errno = EINVAL;
		return NULL;
	}
	rate = calloc(1, sizeof(*rate));
	if (rate == NULL) {
		errno = ENOMEM;
		return NULL;
	}
	err = rmx_rate_add(GET_DEVX_CTX(ctx), pp_context, &index);
	if (err != 0 || index == 0 || index > UINT16_MAX) {
		if (err == 0 && index != 0)
			rmx_rate_remove(GET_DEVX_CTX(ctx), index);
		free(rate);
		errno = err != 0 ? -err : ENOTSUP;
		return NULL;
	}
	rate->pp.index = (uint16_t)index;
	rate->devx_ctx = GET_DEVX_CTX(ctx);
	return &rate->pp;
}

static void
mlx5_glue_dv_free_pp(struct mlx5dv_pp *pp)
{
	struct mlx5_glue_pp *rate = container_of(pp, struct mlx5_glue_pp, pp);

	if (pp == NULL)
		return;
	rmx_rate_remove(rate->devx_ctx, pp->index);
	free(rate);
}

/* Removal comes as an event on the channel; there is nothing to arm. */
static int
mlx5_glue_devx_init_showdown_event(void *ctx)
{
	if (!ctx) {
		errno = EINVAL;
		return errno;
	}
	return 0;
}

static int
mlx5_glue_devx_set_promisc_vport(void *ctx, uint32_t promisc_type, uint8_t f_enable)
{
	int err;

	if (!ctx) {
		errno = EINVAL;
		return errno;
	}
	err = rmx_set_promisc(GET_DEVX_CTX(ctx), promisc_type, f_enable);
	if (err != 0) {
		errno = -err;
		return errno;
	}
	return 0;
}

static int
mlx5_glue_devx_get_mtu(void *ctx, uint32_t *mtu)
{
	int err;

	if (!ctx || !mtu) {
		errno = EINVAL;
		return errno;
	}
	err = rmx_get_mtu(GET_DEVX_CTX(ctx), mtu);
	if (err != 0) {
		errno = -err;
		return errno;
	}
	return 0;
}

static int
mlx5_glue_devx_set_mtu(void *ctx, uint32_t mtu)
{
	int err;

	if (!ctx) {
		errno = EINVAL;
		return errno;
	}
	err = rmx_set_mtu(GET_DEVX_CTX(ctx), mtu);
	if (err != 0) {
		errno = -err;
		return errno;
	}
	return 0;
}

static ssize_t
mlx5_glue_devx_get_event(void *eventc,
			 struct mlx5dv_devx_async_event_hdr *event_data,
			 size_t event_resp_len)
{
	uint64_t cookie = 0;
	int ret;

	if (eventc == NULL || event_data == NULL ||
	    event_resp_len < sizeof(*event_data)) {
		errno = EINVAL;
		return -1;
	}
	ret = rmx_event_channel_get(eventc, &cookie);
	if (ret != 0) {
		errno = -ret;
		return -1;
	}
	event_data->cookie = cookie;
	return sizeof(*event_data);
}

/*
 * A meter, the steering engine's: handed out as the flow layer's actions
 * are, so a rule takes it like any other.
 */
static void *
mlx5_glue_dv_create_flow_action_meter(struct mlx5dv_dr_flow_meter_attr *attr)
{
#ifdef HAVE_REALMLX5_DR
	struct mlx5_action *action;

	if (attr == NULL || attr->next_table == NULL) {
		errno = EINVAL;
		return NULL;
	}
	action = mlx5_malloc(MLX5_MEM_ZERO, sizeof(*action), 0, SOCKET_ID_ANY);
	if (action == NULL) {
		errno = ENOMEM;
		return NULL;
	}
	action->type = MLX5_DARWIN_ACTION_ENGINE;
	action->dr = mlx5dv_dr_action_create_flow_meter(attr);
	if (action->dr == NULL) {
		mlx5_free(action);
		return NULL;
	}
	return action;
#else
	RTE_SET_USED(attr);
	errno = ENOTSUP;
	return NULL;
#endif
}

static int
mlx5_glue_dv_modify_flow_action_meter(void *action,
				      struct mlx5dv_dr_flow_meter_attr *attr,
				      uint64_t modify_bits)
{
#ifdef HAVE_REALMLX5_DR
	struct mlx5_action *meter = action;

	if (meter == NULL || meter->dr == NULL)
		return -EINVAL;
	return mlx5dv_dr_action_modify_flow_meter(meter->dr, attr, modify_bits);
#else
	RTE_SET_USED(action);
	RTE_SET_USED(attr);
	RTE_SET_USED(modify_bits);
	return -ENOTSUP;
#endif
}

static int
mlx5_glue_destroy_flow_action(void *action)
{
	struct mlx5_action *made = action;

#ifdef HAVE_REALMLX5_DR
	if (made != NULL && made->dr != NULL)
		mlx5dv_dr_action_destroy(made->dr);
#endif
	mlx5_free(made);
	return 0;
}

RTE_EXPORT_INTERNAL_SYMBOL(mlx5_glue)
alignas(RTE_CACHE_LINE_SIZE)
const struct mlx5_glue *mlx5_glue = &(const struct mlx5_glue){
	.version = MLX5_GLUE_VERSION,
	.get_device_list = mlx5_glue_devx_get_device_list,
	.free_device_list = mlx5_glue_devx_free_device_list,
	.open_device = mlx5_glue_devx_open_device,
	.close_device = mlx5_glue_devx_close_device,
	.query_device = mlx5_glue_devx_query_device,
	.query_hca_iseg = mlx5_glue_devx_query_hca_iseg_mapping,
	.devx_obj_create = mlx5_glue_devx_obj_create,
	.devx_obj_destroy = mlx5_glue_devx_obj_destroy,
	.devx_obj_query = mlx5_glue_devx_obj_cmd,
	.devx_obj_query_async = mlx5_glue_devx_obj_query_async,
	.devx_create_cmd_comp = mlx5_glue_devx_create_cmd_comp,
	.devx_destroy_cmd_comp = mlx5_glue_devx_destroy_cmd_comp,
	.devx_get_async_cmd_comp = mlx5_glue_devx_get_async_cmd_comp,
	.devx_cmd_comp_fd = mlx5_glue_devx_cmd_comp_fd,
	.devx_obj_modify = mlx5_glue_devx_obj_cmd,
	.devx_general_cmd = mlx5_glue_devx_general_cmd,
	.devx_umem_reg = mlx5_glue_devx_umem_reg,
	.devx_umem_dereg = mlx5_glue_devx_umem_dereg,
	.devx_alloc_uar = mlx5_glue_devx_alloc_uar,
	.devx_free_uar = mlx5_glue_devx_free_uar,
	.devx_fs_rule_add = mlx5_glue_devx_fs_rule_add,
	.devx_fs_rule_add_action = mlx5_glue_devx_fs_rule_add_action,
	.destroy_flow_action = mlx5_glue_destroy_flow_action,
	.dv_create_flow_action_meter = mlx5_glue_dv_create_flow_action_meter,
	.dv_modify_flow_action_meter = mlx5_glue_dv_modify_flow_action_meter,
	.devx_fs_rule_del = mlx5_glue_devx_fs_rule_del,
	.devx_query_eqn = mlx5_glue_devx_query_eqn,
	.devx_get_event = mlx5_glue_devx_get_event,
	.query_rt_values = mlx5_glue_query_rt_values,
	.dv_alloc_pp = mlx5_glue_dv_alloc_pp,
	.dv_free_pp = mlx5_glue_dv_free_pp,
	.devx_init_showdown_event = mlx5_glue_devx_init_showdown_event,
	.devx_set_promisc_vport = mlx5_glue_devx_set_promisc_vport,
	.devx_get_mtu = mlx5_glue_devx_get_mtu,
	.devx_set_mtu = mlx5_glue_devx_set_mtu,
};
