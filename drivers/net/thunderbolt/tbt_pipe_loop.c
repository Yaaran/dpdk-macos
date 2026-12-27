/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright(c) 2026 Michael David
 */

/*
 * Frame pipe between two ports of one process, for tests without a cable.
 *
 * The two ports opened under the same name are the two ends. Frames are
 * copied from the sender's memory into a receive buffer of the other end.
 *
 * It behaves as the Thunderbolt RDMA device was found to:
 *
 * - A queue may send while it has sent fewer frames than the other end has
 *   posted receive buffers for. Both count from their own start, modulo
 *   65536, and a restart of one end does not change the count of the other.
 * - A frame that is allowed by that count but finds no receive buffer is
 *   lost, and its send completes as if it had arrived.
 * - A frame sent while the other end has no queue waits for one.
 * - Memory must be registered, from a page boundary on.
 *
 * Both ends of queue k share a lock. Changes to the link or memory
 * registrations take all the queue locks in ascending order.
 */

#include <errno.h>
#include <stdlib.h>
#include <string.h>

#include <rte_branch_prediction.h>
#include <rte_common.h>
#include <rte_eal_paging.h>
#include <rte_malloc.h>
#include <rte_spinlock.h>
#include <rte_string_fns.h>

#include "tbt_pipe.h"
#include "tbt_log.h"

#define TBT_LOOP_DEPTH 512
#define TBT_LOOP_MR_MAX 256
#define TBT_LOOP_PORTS 16

struct tbt_loop_frame {
	void *buf;
	uint32_t len;
	uint64_t cookie;
};

/* First in, first out; head and tail run freely. */
struct tbt_loop_fifo {
	struct tbt_loop_frame f[TBT_LOOP_DEPTH];
	uint32_t head;
	uint32_t tail;
};

struct __rte_cache_aligned tbt_loop_queue {
	struct tbt_loop_fifo posted;  /* receive buffers waiting for a frame */
	struct tbt_loop_fifo rx_done; /* received, not yet polled */
	struct tbt_loop_fifo pending; /* handed to send, not yet gone */
	struct tbt_loop_fifo tx_done; /* gone, not yet polled */
	uint16_t posts;               /* receive buffers posted since start */
	uint16_t sent;                /* frames gone since start */
	uint16_t mr_hint;             /* last matching registration */
};

struct __rte_cache_aligned tbt_loop_queue_lock {
	rte_spinlock_t lock;
};

/* A link outlives either endpoint, including the one opened first. */
struct tbt_loop_link {
	struct tbt_loop_queue_lock q[TBT_PIPE_MAX_QUEUES];
	unsigned int users;
};

struct tbt_loop {
	struct tbt_pipe base;
	char name[32];
	struct tbt_loop *peer;
	struct tbt_loop_link *link;
	bool started;
	uint8_t side;
	uint16_t nb_queues;
	uint16_t rx_depth;
	uint16_t tx_depth;
	struct tbt_loop_queue q[TBT_PIPE_MAX_QUEUES];
	struct {
		uintptr_t start;
		uintptr_t end;
		uint32_t key;
	} mr[TBT_LOOP_MR_MAX];
	uint16_t nb_mr;
	uint32_t next_key;
};

/* Protect port lookup and link allocation. Never taken with a queue lock held. */
static rte_spinlock_t tbt_loop_lock = RTE_SPINLOCK_INITIALIZER;
static struct tbt_loop *tbt_loop_ports[TBT_LOOP_PORTS];
static struct tbt_loop_link tbt_loop_links[TBT_LOOP_PORTS];
static const struct tbt_pipe_ops tbt_loop_ops;

static void
tbt_loop_lock_all(struct tbt_loop *p)
	__rte_no_thread_safety_analysis /* locks taken in a loop */
{
	uint16_t i;

	for (i = 0; i < TBT_PIPE_MAX_QUEUES; i++)
		rte_spinlock_lock(&p->link->q[i].lock);
}

static void
tbt_loop_unlock_all(struct tbt_loop *p)
	__rte_no_thread_safety_analysis
{
	uint16_t i;

	for (i = TBT_PIPE_MAX_QUEUES; i-- > 0;)
		rte_spinlock_unlock(&p->link->q[i].lock);
}

static inline uint32_t
tbt_loop_count(const struct tbt_loop_fifo *f)
{
	return f->tail - f->head;
}

static inline void
tbt_loop_push(struct tbt_loop_fifo *f, void *buf, uint32_t len, uint64_t cookie)
{
	f->f[f->tail++ % TBT_LOOP_DEPTH] = (struct tbt_loop_frame){ buf, len, cookie };
}

static inline struct tbt_loop_frame
tbt_loop_pop(struct tbt_loop_fifo *f)
{
	return f->f[f->head++ % TBT_LOOP_DEPTH];
}

static bool
tbt_loop_mem_ok(const struct tbt_loop *p, struct tbt_loop_queue *q, const void *buf,
		uint32_t len, uint32_t key)
{
	uintptr_t a = (uintptr_t)buf;
	uint16_t i = q->mr_hint;

	/* Unregister can move a region. Recheck the key and range every time. */
	if (unlikely(i >= p->nb_mr || p->mr[i].key != key)) {
		for (i = 0; i < p->nb_mr; i++)
			if (p->mr[i].key == key)
				break;
		if (i == p->nb_mr)
			return false;
		q->mr_hint = i;
	}
	return a >= p->mr[i].start && a < p->mr[i].end && len <= p->mr[i].end - a;
}

/* Lock held. Move what may go from queue idx of p to the other end. */
static void
tbt_loop_pump(struct tbt_loop *p, uint16_t idx)
{
	struct tbt_loop *peer = p->peer;
	struct tbt_loop_queue *q = &p->q[idx];
	struct tbt_loop_queue *pq;

	if (tbt_loop_count(&q->pending) == 0 || !p->started || idx >= p->nb_queues ||
			peer == NULL || !peer->started || idx >= peer->nb_queues)
		return;
	pq = &peer->q[idx];
	while (tbt_loop_count(&q->pending) != 0 && (int16_t)(pq->posts - q->sent) > 0) {
		struct tbt_loop_frame f = tbt_loop_pop(&q->pending);

		q->sent++;
		if (tbt_loop_count(&pq->posted) != 0) {
			struct tbt_loop_frame r = tbt_loop_pop(&pq->posted);

			memcpy(r.buf, f.buf, f.len);
			tbt_loop_push(&pq->rx_done, r.buf, f.len, r.cookie);
		}
		/* else: allowed by the counts, but nowhere to go: lost */
		tbt_loop_push(&q->tx_done, NULL, 0, f.cookie);
	}
}

static void
tbt_loop_stop_locked(struct tbt_loop *p)
{
	p->started = false;
	p->nb_queues = 0;
	p->nb_mr = 0;
	memset(p->q, 0, sizeof(p->q));
}

int
tbt_pipe_loop_open(const char *name, struct tbt_pipe **pipe, struct tbt_pipe_info *info)
{
	struct tbt_loop *p, *other = NULL;
	struct tbt_loop_link *unused = NULL;
	int i, slot = -1, ret = 0;

	p = rte_zmalloc("tbt_loop", sizeof(*p), RTE_CACHE_LINE_SIZE);
	if (p == NULL)
		return -ENOMEM;
	p->base.ops = &tbt_loop_ops;
	strlcpy(p->name, name, sizeof(p->name));

	rte_spinlock_lock(&tbt_loop_lock);
	for (i = 0; i < TBT_LOOP_PORTS; i++) {
		struct tbt_loop *o = tbt_loop_ports[i];

		if (unused == NULL && tbt_loop_links[i].users == 0)
			unused = &tbt_loop_links[i];
		if (o == NULL) {
			if (slot < 0)
				slot = i;
		} else if (strcmp(o->name, name) == 0) {
			if (other != NULL || o->peer != NULL)
				ret = -EBUSY; /* both ends are taken */
			other = o;
		}
	}
	if (ret == 0 && (slot < 0 || (other == NULL && unused == NULL)))
		ret = -ENOSPC;
	if (ret == 0) {
		p->link = other != NULL ? other->link : unused;
		if (p->link->users++ == 0) {
			for (i = 0; i < TBT_PIPE_MAX_QUEUES; i++)
				rte_spinlock_init(&p->link->q[i].lock);
		}
		tbt_loop_ports[slot] = p;
		if (other != NULL) {
			tbt_loop_lock_all(p);
			p->peer = other;
			other->peer = p;
			p->side = !other->side;
			tbt_loop_unlock_all(p);
		}
	}
	rte_spinlock_unlock(&tbt_loop_lock);
	if (ret != 0) {
		TBT_LOG(ERR, "%s: cannot open: %s", name, strerror(-ret));
		rte_free(p);
		return ret;
	}
	info->max_queues = TBT_PIPE_MAX_QUEUES;
	info->max_depth = TBT_LOOP_DEPTH;
	*pipe = &p->base;
	return 0;
}

static void
tbt_loop_close(struct tbt_pipe *pipe)
{
	struct tbt_loop *p = (struct tbt_loop *)pipe;
	int i;

	rte_spinlock_lock(&tbt_loop_lock);
	tbt_loop_lock_all(p);
	tbt_loop_stop_locked(p);
	if (p->peer != NULL)
		p->peer->peer = NULL;
	tbt_loop_unlock_all(p);
	p->link->users--;
	for (i = 0; i < TBT_LOOP_PORTS; i++)
		if (tbt_loop_ports[i] == p)
			tbt_loop_ports[i] = NULL;
	rte_spinlock_unlock(&tbt_loop_lock);
	rte_free(p);
}

static int
tbt_loop_mac(struct tbt_pipe *pipe, uint8_t *mac)
{
	struct tbt_loop *p = (struct tbt_loop *)pipe;
	size_t n = strlen(p->name);

	/* Locally administered, different on the two ends. */
	mac[0] = 0x02;
	mac[1] = 0x74;
	mac[2] = 0x62;
	mac[3] = n > 1 ? p->name[n - 2] : 0;
	mac[4] = n > 0 ? p->name[n - 1] : 0;
	mac[5] = p->side;
	return 0;
}

static uint64_t
tbt_loop_speed(struct tbt_pipe *pipe __rte_unused)
{
	return UINT64_C(80000000000);
}

/* The cable is in while the other end is open. */
static bool
tbt_loop_link_up(struct tbt_pipe *pipe)
{
	struct tbt_loop *p = (struct tbt_loop *)pipe;
	bool up;

	rte_spinlock_lock(&tbt_loop_lock);
	up = p->peer != NULL;
	rte_spinlock_unlock(&tbt_loop_lock);
	return up;
}

static int
tbt_loop_start(struct tbt_pipe *pipe, uint16_t nb_queues, uint16_t rx_depth, uint16_t tx_depth)
{
	struct tbt_loop *p = (struct tbt_loop *)pipe;
	int ret = 0;

	if (nb_queues == 0 || nb_queues > TBT_PIPE_MAX_QUEUES ||
			rx_depth > TBT_LOOP_DEPTH || tx_depth > TBT_LOOP_DEPTH)
		return -EINVAL;
	tbt_loop_lock_all(p);
	if (p->started) {
		ret = -EBUSY;
	} else if (p->peer == NULL) {
		ret = -ENETDOWN;
	} else {
		memset(p->q, 0, sizeof(p->q));
		p->nb_queues = nb_queues;
		p->rx_depth = rx_depth;
		p->tx_depth = tx_depth;
		p->started = true;
	}
	tbt_loop_unlock_all(p);
	return ret;
}

static void
tbt_loop_stop(struct tbt_pipe *pipe)
{
	struct tbt_loop *p = (struct tbt_loop *)pipe;

	tbt_loop_lock_all(p);
	tbt_loop_stop_locked(p);
	tbt_loop_unlock_all(p);
}

static int
tbt_loop_mem_register(struct tbt_pipe *pipe, void *addr, size_t len, void **handle, uint32_t *key)
{
	struct tbt_loop *p = (struct tbt_loop *)pipe;
	int ret = 0;

	if (((uintptr_t)addr & (rte_mem_page_size() - 1)) != 0)
		return -EINVAL;
	tbt_loop_lock_all(p);
	if (!p->started) {
		ret = -ENETDOWN;
	} else if (p->nb_mr == TBT_LOOP_MR_MAX) {
		ret = -ENOSPC;
	} else {
		p->mr[p->nb_mr].start = (uintptr_t)addr;
		p->mr[p->nb_mr].end = (uintptr_t)addr + len;
		p->mr[p->nb_mr].key = ++p->next_key;
		*key = p->next_key;
		*handle = (void *)(uintptr_t)p->next_key;
		p->nb_mr++;
	}
	tbt_loop_unlock_all(p);
	return ret;
}

static void
tbt_loop_mem_unregister(struct tbt_pipe *pipe, void *handle)
{
	struct tbt_loop *p = (struct tbt_loop *)pipe;
	uint16_t i;

	tbt_loop_lock_all(p);
	for (i = 0; i < p->nb_mr; i++) {
		if (p->mr[i].key != (uint32_t)(uintptr_t)handle)
			continue;
		p->mr[i] = p->mr[--p->nb_mr];
		break;
	}
	tbt_loop_unlock_all(p);
}

static int
tbt_loop_post_rx(struct tbt_pipe *pipe, uint16_t queue, void *buf, uint32_t key, uint64_t cookie)
{
	struct tbt_loop *p = (struct tbt_loop *)pipe;
	struct tbt_loop_queue *q;
	int ret = 0;

	if (unlikely(queue >= TBT_PIPE_MAX_QUEUES))
		return -ENETDOWN;
	q = &p->q[queue];
	rte_spinlock_lock(&p->link->q[queue].lock);
	if (!p->started || queue >= p->nb_queues) {
		ret = -ENETDOWN;
	} else if (!tbt_loop_mem_ok(p, q, buf, TBT_FRAME_SIZE, key)) {
		ret = -EFAULT;
	} else if (tbt_loop_count(&q->posted) + tbt_loop_count(&q->rx_done) >= p->rx_depth) {
		ret = -ENOMEM;
	} else {
		tbt_loop_push(&q->posted, buf, 0, cookie);
		q->posts++;
		if (p->peer != NULL)
			tbt_loop_pump(p->peer, queue);
	}
	rte_spinlock_unlock(&p->link->q[queue].lock);
	return ret;
}

static int
tbt_loop_send(struct tbt_pipe *pipe, uint16_t queue, const void *buf, uint32_t len, uint32_t key,
		uint64_t cookie)
{
	struct tbt_loop *p = (struct tbt_loop *)pipe;
	struct tbt_loop_queue *q;
	int ret = 0;

	if (unlikely(queue >= TBT_PIPE_MAX_QUEUES))
		return -ENETDOWN;
	q = &p->q[queue];
	rte_spinlock_lock(&p->link->q[queue].lock);
	if (!p->started || queue >= p->nb_queues) {
		ret = -ENETDOWN;
	} else if (len == 0 || len > TBT_FRAME_SIZE || !tbt_loop_mem_ok(p, q, buf, len, key)) {
		ret = -EFAULT;
	} else if (tbt_loop_count(&q->pending) + tbt_loop_count(&q->tx_done) >= p->tx_depth) {
		ret = -EAGAIN;
	} else {
		tbt_loop_push(&q->pending, RTE_PTR_UNQUAL(buf), len, cookie);
		tbt_loop_pump(p, queue);
	}
	rte_spinlock_unlock(&p->link->q[queue].lock);
	return ret;
}

static int
tbt_loop_poll(struct tbt_loop *p, uint16_t queue, bool rx, struct tbt_comp *comp, int n)
{
	struct tbt_loop_fifo *f;
	int got = 0;

	if (unlikely(queue >= TBT_PIPE_MAX_QUEUES))
		return 0;
	rte_spinlock_lock(&p->link->q[queue].lock);
	if (p->started && queue < p->nb_queues) {
		tbt_loop_pump(p, queue);
		f = rx ? &p->q[queue].rx_done : &p->q[queue].tx_done;
		while (got < n && tbt_loop_count(f) != 0) {
			struct tbt_loop_frame d = tbt_loop_pop(f);

			comp[got].cookie = d.cookie;
			comp[got].len = d.len;
			comp[got].status = 0;
			got++;
		}
	}
	rte_spinlock_unlock(&p->link->q[queue].lock);
	return got;
}

static int
tbt_loop_poll_rx(struct tbt_pipe *pipe, uint16_t queue, struct tbt_comp *comp, int n)
{
	return tbt_loop_poll((struct tbt_loop *)pipe, queue, true, comp, n);
}

static int
tbt_loop_poll_tx(struct tbt_pipe *pipe, uint16_t queue, struct tbt_comp *comp, int n)
{
	return tbt_loop_poll((struct tbt_loop *)pipe, queue, false, comp, n);
}

static const struct tbt_pipe_ops tbt_loop_ops = {
	.close = tbt_loop_close,
	.mac = tbt_loop_mac,
	.speed = tbt_loop_speed,
	.link_up = tbt_loop_link_up,
	.start = tbt_loop_start,
	.stop = tbt_loop_stop,
	.mem_register = tbt_loop_mem_register,
	.mem_unregister = tbt_loop_mem_unregister,
	.post_rx = tbt_loop_post_rx,
	.send = tbt_loop_send,
	.poll_rx = tbt_loop_poll_rx,
	.poll_tx = tbt_loop_poll_tx,
};
