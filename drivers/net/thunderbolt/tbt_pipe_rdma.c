/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright(c) 2026 Michael David
 */

/*
 * Frame pipe over Apple's Thunderbolt RDMA device (librdma, "rdma_enN").
 *
 * What was measured on the device and is relied on here:
 * - Only unreliable-connected queue pairs exist, three per device.
 *   The n-th queue pair created on a device has number (9 + n) << 8 plus
 *   a low byte, and talks to the queue pair of the same slot on the peer.
 *   The peer address given at connect time is not looked at, except for
 *   the slot bits of the peer queue pair number.
 * - A message of up to 4096 bytes is one ring frame and needs a receive
 *   buffer of exactly 4096 bytes.
 * - Receives must be posted one per call.
 * - No completion events: queues can only be polled.
 * - No protection domain can be allocated while the port is down.
 * - Memory can be registered only if it starts on a page boundary (EINVAL
 *   otherwise) and lies below 1 TiB of address space (ENOMEM otherwise).
 *
 * The verbs are looked up in Apple's library by name when the first port
 * is opened, and are not bound when the program is linked: a program that
 * also holds another verbs library (the one of the mlx5 driver on macOS
 * defines ibv_alloc_pd() and others) would otherwise call that one with
 * a device of this one.
 */

#include <dlfcn.h>
#include <errno.h>
#include <stdlib.h>
#include <string.h>

#include <CoreFoundation/CoreFoundation.h>
#include <IOKit/IOKitLib.h>
#include <infiniband/verbs.h>

#include <rte_common.h>
#include <rte_malloc.h>

#include "tbt_pipe.h"
#include "tbt_log.h"

#define TBT_RDMA_PORT 1
#define TBT_RDMA_QPN_SLOT_MASK 0xffffff00u
#define TBT_RDMA_POLL_MAX 64
#define TBT_RDMA_MR_MAX 256
#define TBT_RDMA_LIB "/usr/lib/librdma.dylib"

/* The header turns these two into calls of other functions. */
#undef ibv_query_port
#undef ibv_reg_mr

#define TBT_IBV_VERBS(X) \
	X(get_device_list) X(free_device_list) X(get_device_name) \
	X(open_device) X(close_device) X(query_device) X(query_gid) X(query_port) \
	X(create_cq) X(destroy_cq) X(create_qp) X(destroy_qp) X(modify_qp) \
	X(alloc_pd) X(dealloc_pd) X(reg_mr) X(dereg_mr)

static struct {
#define X(verb) __typeof__(ibv_##verb) *verb;
	TBT_IBV_VERBS(X)
#undef X
	bool loaded;
} tbt_ibv;

static int
tbt_ibv_load(void)
{
	void *lib;

	if (tbt_ibv.loaded)
		return 0;
	lib = dlopen(TBT_RDMA_LIB, RTLD_NOW | RTLD_LOCAL);
	if (lib == NULL) {
		TBT_LOG(ERR, "cannot load %s: %s", TBT_RDMA_LIB, dlerror());
		return -ENOENT;
	}
#define X(verb) \
	tbt_ibv.verb = (__typeof__(tbt_ibv.verb))dlsym(lib, "ibv_" #verb); \
	if (tbt_ibv.verb == NULL) { \
		TBT_LOG(ERR, "%s has no ibv_" #verb "()", TBT_RDMA_LIB); \
		dlclose(lib); \
		return -ENOENT; \
	}
	TBT_IBV_VERBS(X)
#undef X
	tbt_ibv.loaded = true;
	return 0;
}

/* As the header does it: the device's own function if it has one. */
static int
tbt_ibv_query_port(struct ibv_context *ctx, uint8_t port, struct ibv_port_attr *attr)
{
	struct verbs_context *vctx = verbs_get_ctx_op(ctx, query_port);

	if (vctx != NULL)
		return vctx->query_port(ctx, port, attr, sizeof(*attr));
	memset(attr, 0, sizeof(*attr));
	return tbt_ibv.query_port(ctx, port, (struct _compat_ibv_port_attr *)attr);
}

#define ibv_get_device_list tbt_ibv.get_device_list
#define ibv_free_device_list tbt_ibv.free_device_list
#define ibv_get_device_name tbt_ibv.get_device_name
#define ibv_open_device tbt_ibv.open_device
#define ibv_close_device tbt_ibv.close_device
#define ibv_query_device tbt_ibv.query_device
#define ibv_query_gid tbt_ibv.query_gid
#define ibv_query_port tbt_ibv_query_port
#define ibv_create_cq tbt_ibv.create_cq
#define ibv_destroy_cq tbt_ibv.destroy_cq
#define ibv_create_qp tbt_ibv.create_qp
#define ibv_destroy_qp tbt_ibv.destroy_qp
#define ibv_modify_qp tbt_ibv.modify_qp
#define ibv_alloc_pd tbt_ibv.alloc_pd
#define ibv_dealloc_pd tbt_ibv.dealloc_pd
#define ibv_reg_mr tbt_ibv.reg_mr
#define ibv_dereg_mr tbt_ibv.dereg_mr

struct __rte_cache_aligned tbt_rdma_queue {
	struct ibv_qp *qp;
	struct ibv_cq *rx_cq;
	struct ibv_cq *tx_cq;
};

struct tbt_rdma {
	struct tbt_pipe base;
	struct ibv_context *ctx;
	struct ibv_pd *pd;
	uint16_t nb_queues;
	struct tbt_rdma_queue q[TBT_PIPE_MAX_QUEUES];
	struct ibv_mr *mr[TBT_RDMA_MR_MAX]; /* registered, in no order */
	uint16_t nb_mr;
	char name[IBV_SYSFS_NAME_MAX];
};

static const struct tbt_pipe_ops tbt_rdma_ops;
static void tbt_rdma_stop(struct tbt_pipe *pipe);

int
tbt_pipe_rdma_open(const char *name, struct tbt_pipe **pipe, struct tbt_pipe_info *info)
{
	struct ibv_device_attr attr;
	struct ibv_device **list;
	struct tbt_rdma *p;
	int i, n = 0, ret = -ENODEV;

	ret = tbt_ibv_load();
	if (ret != 0)
		return ret;
	ret = -ENODEV;
	p = rte_zmalloc("tbt_pipe", sizeof(*p), RTE_CACHE_LINE_SIZE);
	if (p == NULL)
		return -ENOMEM;
	p->base.ops = &tbt_rdma_ops;
	strlcpy(p->name, name, sizeof(p->name));

	list = ibv_get_device_list(&n);
	if (list == NULL) {
		ret = -errno;
		goto fail;
	}
	for (i = 0; i < n; i++) {
		if (strcmp(ibv_get_device_name(list[i]), name) != 0)
			continue;
		/* Never open a device of another kind: it is not ours to probe. */
		if (list[i]->transport_type != IBV_TRANSPORT_THUNDERBOLT) {
			TBT_LOG(ERR, "%s is not a Thunderbolt RDMA device", name);
			ret = -ENOTSUP;
			break;
		}
		p->ctx = ibv_open_device(list[i]);
		if (p->ctx == NULL)
			ret = errno != 0 ? -errno : -EIO;
		break;
	}
	ibv_free_device_list(list);
	if (p->ctx == NULL) {
		if (ret == -ENODEV)
			TBT_LOG(ERR, "no RDMA device named %s (is Thunderbolt RDMA enabled?)", name);
		goto fail;
	}

	if (ibv_query_device(p->ctx, &attr) != 0) {
		ret = -EIO;
		goto fail;
	}
	info->max_queues = RTE_MIN(attr.max_qp, TBT_PIPE_MAX_QUEUES);
	/* More than about 512 posted receive frames make the connect step fail. */
	info->max_depth = RTE_MIN(attr.max_qp_wr, 512);
	if (info->max_queues == 0) {
		ret = -ENOTSUP;
		goto fail;
	}
	*pipe = &p->base;
	return 0;

fail:
	if (p->ctx != NULL)
		ibv_close_device(p->ctx);
	rte_free(p);
	return ret;
}

static void
tbt_rdma_close(struct tbt_pipe *pipe)
{
	struct tbt_rdma *p = (struct tbt_rdma *)pipe;
	if (p == NULL)
		return;
	tbt_rdma_stop(pipe);
	ibv_close_device(p->ctx);
	rte_free(p);
}

static int
tbt_rdma_mac(struct tbt_pipe *pipe, uint8_t *mac)
{
	struct tbt_rdma *p = (struct tbt_rdma *)pipe;
	union ibv_gid gid;
	int i;

	/*
	 * macOS does not tell an ordinary process the address of an interface.
	 * The device lists the interface's link-local IPv6 address, which is
	 * made from it (fe80::/64 and the modified EUI-64).
	 */
	for (i = 0; i < 8; i++) {
		if (ibv_query_gid(p->ctx, TBT_RDMA_PORT, i, &gid) != 0)
			continue;
		if (gid.raw[0] != 0xfe || gid.raw[1] != 0x80 || gid.raw[11] != 0xff || gid.raw[12] != 0xfe)
			continue;
		mac[0] = gid.raw[8] ^ 0x02;
		mac[1] = gid.raw[9];
		mac[2] = gid.raw[10];
		mac[3] = gid.raw[13];
		mac[4] = gid.raw[14];
		mac[5] = gid.raw[15];
		return 0;
	}
	return -ENOENT;
}

static uint64_t
tbt_rdma_speed(struct tbt_pipe *pipe)
{
	struct tbt_rdma *p = (struct tbt_rdma *)pipe;
	io_service_t service;
	CFTypeRef value;
	int64_t bps = 0;

	/*
	 * The RDMA device says nothing about speed. The Thunderbolt IP port
	 * above it in the I/O registry has the speed of the same cable.
	 */
	service = IOServiceGetMatchingService(kIOMainPortDefault, IOServiceNameMatching(p->name));
	if (service == IO_OBJECT_NULL)
		return 0;
	value = IORegistryEntrySearchCFProperty(service, kIOServicePlane, CFSTR("IOLinkSpeed"),
			kCFAllocatorDefault, kIORegistryIterateRecursively | kIORegistryIterateParents);
	if (value != NULL) {
		if (CFGetTypeID(value) == CFNumberGetTypeID())
			CFNumberGetValue(value, kCFNumberSInt64Type, &bps);
		CFRelease(value);
	}
	IOObjectRelease(service);
	return bps > 0 ? (uint64_t)bps : 0;
}

static bool
tbt_rdma_link_up(struct tbt_pipe *pipe)
{
	struct tbt_rdma *p = (struct tbt_rdma *)pipe;
	struct ibv_port_attr attr;

	if (ibv_query_port(p->ctx, TBT_RDMA_PORT, &attr) != 0)
		return false;
	return attr.state == IBV_PORT_ACTIVE;
}

static int
tbt_rdma_queue_create(struct tbt_rdma *p, uint16_t idx, uint16_t rx_depth, uint16_t tx_depth)
{
	struct tbt_rdma_queue *q = &p->q[idx];
	struct ibv_qp_init_attr init;
	struct ibv_qp_attr attr;

	q->rx_cq = ibv_create_cq(p->ctx, rx_depth, NULL, NULL, 0);
	q->tx_cq = ibv_create_cq(p->ctx, tx_depth, NULL, NULL, 0);
	if (q->rx_cq == NULL || q->tx_cq == NULL) {
		TBT_LOG(ERR, "%s: cannot create completion queues for queue %u: %s",
			p->name, idx, strerror(errno));
		return -ENOMEM;
	}

	memset(&init, 0, sizeof(init));
	init.send_cq = q->tx_cq;
	init.recv_cq = q->rx_cq;
	init.qp_type = IBV_QPT_UC;
	init.cap.max_send_wr = tx_depth;
	init.cap.max_recv_wr = rx_depth;
	init.cap.max_send_sge = 1;
	init.cap.max_recv_sge = 1;
	q->qp = ibv_create_qp(p->pd, &init);
	if (q->qp == NULL) {
		TBT_LOG(ERR, "%s: cannot create queue %u (another user of the port?): %s",
			p->name, idx, strerror(errno));
		return -EBUSY;
	}
	/*
	 * Queues pair up by slot. If something else holds a slot of this
	 * device, our queue numbering would not match the peer's.
	 */
	if ((q->qp->qp_num >> 8) != (p->q[0].qp->qp_num >> 8) + idx) {
		TBT_LOG(ERR, "%s: queue %u got slot %u, expected %u: the port has another user",
			p->name, idx, q->qp->qp_num >> 8, (p->q[0].qp->qp_num >> 8) + idx);
		return -EBUSY;
	}

	memset(&attr, 0, sizeof(attr));
	attr.qp_state = IBV_QPS_INIT;
	attr.port_num = TBT_RDMA_PORT;
	attr.qp_access_flags = IBV_ACCESS_LOCAL_WRITE | IBV_ACCESS_REMOTE_READ | IBV_ACCESS_REMOTE_WRITE;
	if (ibv_modify_qp(q->qp, &attr,
			IBV_QP_STATE | IBV_QP_PKEY_INDEX | IBV_QP_PORT | IBV_QP_ACCESS_FLAGS) != 0)
		goto fail;

	memset(&attr, 0, sizeof(attr));
	attr.qp_state = IBV_QPS_RTR;
	attr.path_mtu = IBV_MTU_1024;
	attr.dest_qp_num = q->qp->qp_num & TBT_RDMA_QPN_SLOT_MASK;
	attr.ah_attr.port_num = TBT_RDMA_PORT;
	attr.ah_attr.is_global = 1;
	attr.ah_attr.grh.hop_limit = 1;
	/* Peer LID and GID are not looked at; any well-formed value does. */
	attr.ah_attr.dlid = 1;
	attr.ah_attr.grh.dgid.raw[0] = 0xfe;
	attr.ah_attr.grh.dgid.raw[1] = 0x80;
	attr.ah_attr.grh.dgid.raw[15] = 1;
	attr.ah_attr.grh.sgid_index = 0;
	if (ibv_modify_qp(q->qp, &attr,
			IBV_QP_STATE | IBV_QP_AV | IBV_QP_PATH_MTU | IBV_QP_DEST_QPN | IBV_QP_RQ_PSN) != 0)
		goto fail;

	memset(&attr, 0, sizeof(attr));
	attr.qp_state = IBV_QPS_RTS;
	if (ibv_modify_qp(q->qp, &attr, IBV_QP_STATE | IBV_QP_SQ_PSN) != 0)
		goto fail;
	return 0;

fail:
	TBT_LOG(ERR, "%s: cannot connect queue %u: %s", p->name, idx, strerror(errno));
	return -EIO;
}

static int
tbt_rdma_start(struct tbt_pipe *pipe, uint16_t nb_queues, uint16_t rx_depth, uint16_t tx_depth)
{
	struct tbt_rdma *p = (struct tbt_rdma *)pipe;
	uint16_t i;
	int ret;

	if (p->pd != NULL)
		return -EBUSY;
	if (nb_queues == 0 || nb_queues > TBT_PIPE_MAX_QUEUES)
		return -EINVAL;
	p->pd = ibv_alloc_pd(p->ctx);
	if (p->pd == NULL)
		return -ENETDOWN;
	for (i = 0; i < nb_queues; i++) {
		ret = tbt_rdma_queue_create(p, i, rx_depth, tx_depth);
		if (ret != 0) {
			p->nb_queues = i + 1;
			tbt_rdma_stop(pipe);
			return ret;
		}
	}
	p->nb_queues = nb_queues;
	return 0;
}

static void
tbt_rdma_stop(struct tbt_pipe *pipe)
{
	struct tbt_rdma *p = (struct tbt_rdma *)pipe;
	uint16_t i;

	if (p->pd == NULL)
		return;
	for (i = 0; i < p->nb_queues; i++) {
		struct tbt_rdma_queue *q = &p->q[i];

		if (q->qp != NULL) {
			struct ibv_qp_attr attr = { .qp_state = IBV_QPS_ERR };

			/*
			 * Apple's library fails to unmap the queues of a pair
			 * destroyed in another state when its context has more
			 * than one pair, and says so on stderr.
			 */
			ibv_modify_qp(q->qp, &attr, IBV_QP_STATE);
			ibv_destroy_qp(q->qp);
		}
		if (q->rx_cq != NULL)
			ibv_destroy_cq(q->rx_cq);
		if (q->tx_cq != NULL)
			ibv_destroy_cq(q->tx_cq);
		memset(q, 0, sizeof(*q));
	}
	p->nb_queues = 0;
	/*
	 * Only now, with no queue left that could write into it,
	 * is the memory let go.
	 */
	while (p->nb_mr != 0)
		ibv_dereg_mr(p->mr[--p->nb_mr]);
	if (ibv_dealloc_pd(p->pd) != 0)
		TBT_LOG(WARNING, "%s: cannot release the protection domain: %s",
			p->name, strerror(errno));
	p->pd = NULL;
}

static int
tbt_rdma_mem_register(struct tbt_pipe *pipe, void *addr, size_t len, void **handle, uint32_t *key)
{
	struct tbt_rdma *p = (struct tbt_rdma *)pipe;
	struct ibv_mr *mr;

	if (p->pd == NULL)
		return -ENETDOWN;
	if (p->nb_mr == TBT_RDMA_MR_MAX)
		return -ENOSPC;
	mr = ibv_reg_mr(p->pd, addr, len, IBV_ACCESS_LOCAL_WRITE);
	if (mr == NULL) {
		/* The library has been seen to leave a negative value in errno. */
		TBT_LOG(DEBUG, "%s: registering %p + %zu failed, errno %d", p->name, addr, len, errno);
		return errno != 0 ? -abs(errno) : -ENOMEM;
	}
	p->mr[p->nb_mr++] = mr;
	*handle = mr;
	*key = mr->lkey;
	return 0;
}

static void
tbt_rdma_mem_unregister(struct tbt_pipe *pipe, void *handle)
{
	struct tbt_rdma *p = (struct tbt_rdma *)pipe;
	uint16_t i;

	for (i = 0; i < p->nb_mr; i++) {
		if (p->mr[i] != handle)
			continue;
		p->mr[i] = p->mr[--p->nb_mr];
		ibv_dereg_mr(handle);
		return;
	}
}

static int
tbt_rdma_post_rx(struct tbt_pipe *pipe, uint16_t queue, void *buf, uint32_t key, uint64_t cookie)
{
	struct tbt_rdma *p = (struct tbt_rdma *)pipe;
	struct ibv_sge sge = { .addr = (uintptr_t)buf, .length = TBT_FRAME_SIZE, .lkey = key };
	struct ibv_recv_wr wr = { .wr_id = cookie, .sg_list = &sge, .num_sge = 1 };
	struct ibv_recv_wr *bad;
	int ret;

	ret = ibv_post_recv(p->q[queue].qp, &wr, &bad);
	return ret == 0 ? 0 : -abs(ret);
}

static int
tbt_rdma_send(struct tbt_pipe *pipe, uint16_t queue, const void *buf, uint32_t len, uint32_t key,
		uint64_t cookie)
{
	struct tbt_rdma *p = (struct tbt_rdma *)pipe;
	struct ibv_sge sge = { .addr = (uintptr_t)buf, .length = len, .lkey = key };
	struct ibv_send_wr wr = {
		.wr_id = cookie,
		.sg_list = &sge,
		.num_sge = 1,
		.opcode = IBV_WR_SEND,
		.send_flags = IBV_SEND_SIGNALED,
	};
	struct ibv_send_wr *bad;
	int ret;

	ret = ibv_post_send(p->q[queue].qp, &wr, &bad);
	if (ret == 0)
		return 0;
	return abs(ret) == ENOMEM ? -EAGAIN : -abs(ret);
}

static inline int
tbt_rdma_poll(struct ibv_cq *cq, struct tbt_comp *comp, int n)
{
	struct ibv_wc wc[TBT_RDMA_POLL_MAX];
	int i, got;

	got = ibv_poll_cq(cq, RTE_MIN(n, TBT_RDMA_POLL_MAX), wc);
	if (unlikely(got < 0))
		return -EIO;
	for (i = 0; i < got; i++) {
		comp[i].cookie = wc[i].wr_id;
		comp[i].len = wc[i].byte_len;
		comp[i].status = wc[i].status;
	}
	return got;
}

static int
tbt_rdma_poll_rx(struct tbt_pipe *pipe, uint16_t queue, struct tbt_comp *comp, int n)
{
	struct tbt_rdma *p = (struct tbt_rdma *)pipe;
	return tbt_rdma_poll(p->q[queue].rx_cq, comp, n);
}

static int
tbt_rdma_poll_tx(struct tbt_pipe *pipe, uint16_t queue, struct tbt_comp *comp, int n)
{
	struct tbt_rdma *p = (struct tbt_rdma *)pipe;
	return tbt_rdma_poll(p->q[queue].tx_cq, comp, n);
}

static const struct tbt_pipe_ops tbt_rdma_ops = {
	.close = tbt_rdma_close,
	.mac = tbt_rdma_mac,
	.speed = tbt_rdma_speed,
	.link_up = tbt_rdma_link_up,
	.start = tbt_rdma_start,
	.stop = tbt_rdma_stop,
	.mem_register = tbt_rdma_mem_register,
	.mem_unregister = tbt_rdma_mem_unregister,
	.post_rx = tbt_rdma_post_rx,
	.send = tbt_rdma_send,
	.poll_rx = tbt_rdma_poll_rx,
	.poll_tx = tbt_rdma_poll_tx,
};
