/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright(c) 2026 Michael David
 */

#ifndef TBT_PIPE_H
#define TBT_PIPE_H

/**
 * @file
 * Frame pipe: the part of the driver that moves Thunderbolt ring frames.
 *
 * The ethdev part of the driver knows nothing below this interface.
 * Today the only implementation is over Apple's Thunderbolt RDMA device
 * (tbt_pipe_rdma.c); another transport has to provide these functions
 * with the same behaviour:
 *
 * - A port has up to TBT_PIPE_MAX_QUEUES queues. Queue k of one end talks to
 *   queue k of the other end. Frames of one queue arrive in the order sent.
 * - A frame is at most TBT_FRAME_SIZE bytes. A receive buffer is always
 *   TBT_FRAME_SIZE bytes.
 * - A send completes when the frame has left; the memory of the frame
 *   must stay untouched until then. Sends of one queue complete in order.
 * - Memory handed to send or receive must be registered first. The transport
 *   may refuse memory it cannot use (see tbt_pipe_mem_register()).
 * - Queue functions are not thread safe: one thread per queue and direction.
 *   Rx and Tx of the same queue may run on different threads.
 */

#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>
#include <string.h>

#define TBT_FRAME_SIZE 4096
#define TBT_PIPE_MAX_QUEUES 3

struct tbt_pipe;

/** One finished receive or send. */
struct tbt_comp {
	uint64_t cookie; /**< Value given when the frame was posted. */
	uint32_t len;    /**< Received bytes. Not set for a send. */
	int status;      /**< 0, or a transport error code. */
};

/** Limits of an opened port. */
struct tbt_pipe_info {
	uint16_t max_queues;
	uint16_t max_depth; /**< Frames that one queue may hold, per direction. */
};

/** What a transport provides. The functions below describe each entry. */
struct tbt_pipe_ops {
	void (*close)(struct tbt_pipe *pipe);
	int (*mac)(struct tbt_pipe *pipe, uint8_t *mac);
	uint64_t (*speed)(struct tbt_pipe *pipe);
	bool (*link_up)(struct tbt_pipe *pipe);
	int (*start)(struct tbt_pipe *pipe, uint16_t nb_queues, uint16_t rx_depth,
			uint16_t tx_depth);
	void (*stop)(struct tbt_pipe *pipe);
	int (*mem_register)(struct tbt_pipe *pipe, void *addr, size_t len, void **handle,
			uint32_t *key);
	void (*mem_unregister)(struct tbt_pipe *pipe, void *handle);
	int (*post_rx)(struct tbt_pipe *pipe, uint16_t queue, void *buf, uint32_t key,
			uint64_t cookie);
	int (*send)(struct tbt_pipe *pipe, uint16_t queue, const void *buf, uint32_t len,
			uint32_t key, uint64_t cookie);
	int (*poll_rx)(struct tbt_pipe *pipe, uint16_t queue, struct tbt_comp *comp, int n);
	int (*poll_tx)(struct tbt_pipe *pipe, uint16_t queue, struct tbt_comp *comp, int n);
};

/** Every transport starts its own port structure with this. */
struct tbt_pipe {
	const struct tbt_pipe_ops *ops;
};

/** Apple's Thunderbolt RDMA device, by its name rdma_enN. */
int tbt_pipe_rdma_open(const char *name, struct tbt_pipe **pipe, struct tbt_pipe_info *info);

/**
 * Two ports of one process joined back to back, for tests without a cable:
 * the two ports opened under the same name are the two ends.
 * It counts frames as the RDMA device does, see tbt_pipe_loop.c.
 */
#define TBT_PIPE_LOOP_PREFIX "loop_"
int tbt_pipe_loop_open(const char *name, struct tbt_pipe **pipe, struct tbt_pipe_info *info);

/** Attach to one port by name. Takes nothing from the port yet. */
static inline int
tbt_pipe_open(const char *name, struct tbt_pipe **pipe, struct tbt_pipe_info *info)
{
	if (strncmp(name, TBT_PIPE_LOOP_PREFIX, sizeof(TBT_PIPE_LOOP_PREFIX) - 1) == 0)
		return tbt_pipe_loop_open(name, pipe, info);
	return tbt_pipe_rdma_open(name, pipe, info);
}

/** Let go of the port. Queues must be stopped. */
static inline void
tbt_pipe_close(struct tbt_pipe *pipe)
{
	if (pipe != NULL)
		pipe->ops->close(pipe);
}

/** The Ethernet address macOS uses for the same port, 6 bytes. */
static inline int
tbt_pipe_mac(struct tbt_pipe *pipe, uint8_t *mac)
{
	return pipe->ops->mac(pipe, mac);
}

/** Speed of the cable in bits per second as macOS states it, 0 if unknown. */
static inline uint64_t
tbt_pipe_speed(struct tbt_pipe *pipe)
{
	return pipe->ops->speed(pipe);
}

/** True if the cable is in and the far end answers at the link level. */
static inline bool
tbt_pipe_link_up(struct tbt_pipe *pipe)
{
	return pipe->ops->link_up(pipe);
}

/** Create the queues. Fails if the link is down. */
static inline int
tbt_pipe_start(struct tbt_pipe *pipe, uint16_t nb_queues, uint16_t rx_depth, uint16_t tx_depth)
{
	return pipe->ops->start(pipe, nb_queues, rx_depth, tx_depth);
}

/**
 * Destroy the queues, then release all memory still registered.
 * Frames still posted are forgotten without a completion.
 */
static inline void
tbt_pipe_stop(struct tbt_pipe *pipe)
{
	pipe->ops->stop(pipe);
}

/**
 * Register memory for use in frames. Only between start and stop.
 * The start must be on a page boundary.
 * Memory in use by a queue must not be unregistered; stop releases it.
 */
static inline int
tbt_pipe_mem_register(struct tbt_pipe *pipe, void *addr, size_t len, void **handle,
		uint32_t *key)
{
	return pipe->ops->mem_register(pipe, addr, len, handle, key);
}

static inline void
tbt_pipe_mem_unregister(struct tbt_pipe *pipe, void *handle)
{
	pipe->ops->mem_unregister(pipe, handle);
}

/** Give one receive buffer of TBT_FRAME_SIZE bytes to a queue. */
static inline int
tbt_pipe_post_rx(struct tbt_pipe *pipe, uint16_t queue, void *buf, uint32_t key,
		uint64_t cookie)
{
	return pipe->ops->post_rx(pipe, queue, buf, key, cookie);
}

/** Send one frame. -EAGAIN when the queue cannot take it now. */
static inline int
tbt_pipe_send(struct tbt_pipe *pipe, uint16_t queue, const void *buf, uint32_t len,
		uint32_t key, uint64_t cookie)
{
	return pipe->ops->send(pipe, queue, buf, len, key, cookie);
}

/** Collect up to n finished receives, or sends. Returns the count, or a negative errno. */
static inline int
tbt_pipe_poll_rx(struct tbt_pipe *pipe, uint16_t queue, struct tbt_comp *comp, int n)
{
	return pipe->ops->poll_rx(pipe, queue, comp, n);
}

static inline int
tbt_pipe_poll_tx(struct tbt_pipe *pipe, uint16_t queue, struct tbt_comp *comp, int n)
{
	return pipe->ops->poll_tx(pipe, queue, comp, n);
}

#endif /* TBT_PIPE_H */
