/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright(c) 2010-2018 Intel Corporation
 */

#include <string.h>
#include <sys/types.h>
#include <sys/event.h>
#include <sys/queue.h>
#include <unistd.h>
#include <errno.h>
#include <stdbool.h>

#include <eal_export.h>
#include <eal_trace_internal.h>
#include <rte_errno.h>
#include <rte_lcore.h>
#include <rte_spinlock.h>
#include <rte_common.h>
#include <rte_interrupts.h>
#include <rte_epoll.h>
#include <rte_per_lcore.h>
#include <rte_pause.h>

#include "eal_private.h"
#include "eal_alarm_private.h"

#define MAX_INTR_EVENTS 16

/**
 * union buffer for reading on different devices
 */
union rte_intr_read_buffer {
	char charbuf[16];                /* for others */
};

TAILQ_HEAD(rte_intr_cb_list, rte_intr_callback);
TAILQ_HEAD(rte_intr_source_list, rte_intr_source);

struct rte_intr_callback {
	TAILQ_ENTRY(rte_intr_callback) next;
	rte_intr_callback_fn cb_fn;  /**< callback address */
	void *cb_arg;                /**< parameter for callback */
	uint8_t pending_delete;      /**< delete after callback is called */
	rte_intr_unregister_callback_fn ucb_fn; /**< fn to call before cb is deleted */
};

struct rte_intr_source {
	TAILQ_ENTRY(rte_intr_source) next;
	const struct rte_intr_handle *intr_handle; /**< interrupt handle */
	struct rte_intr_cb_list callbacks;  /**< user callbacks */
	uint32_t active;
};

/* global spinlock for interrupt data operation */
static rte_spinlock_t intr_lock = RTE_SPINLOCK_INITIALIZER;

/* interrupt sources list */
static struct rte_intr_source_list intr_sources;

/* interrupt handling thread */
static rte_thread_t intr_thread;

/* After startup only the interrupt thread can close this descriptor.
 * Serialize the close with callback registration and removal.
 */
static int kq = -1;

static int
intr_source_to_kevent(const struct rte_intr_handle *ih, struct kevent *ke)
{
	ke->ident = rte_intr_fd_get(ih);
	/* alarm callbacks are special case */
	if (rte_intr_type_get(ih) == RTE_INTR_HANDLE_ALARM) {
		uint64_t timeout_ns;

		/*
		 * Deletion only needs the identifier and filter. The alarm
		 * list can already be empty after cancellation or expiry.
		 */
		ke->filter = EVFILT_TIMER;
		if ((ke->flags & EV_DELETE) != 0)
			return 0;

		/* get soonest alarm timeout */
		if (eal_alarm_get_timeout_ns(&timeout_ns) < 0)
			return -1;

		/* timers are one shot */
		ke->flags |= EV_ONESHOT;
		ke->fflags = NOTE_NSECONDS;
		ke->data = timeout_ns;
	} else {
		ke->filter = EVFILT_READ;
	}
	return 0;
}

static void
intr_delete_kevent(const struct rte_intr_handle *intr_handle)
{
	struct kevent ke = { .flags = EV_DELETE };
	int ret;

	/* The interrupt thread may have exited before cleanup. */
	if (kq < 0)
		return;

	if (intr_source_to_kevent(intr_handle, &ke) < 0) {
		EAL_LOG(ERR, "Cannot convert to kevent");
		return;
	}
	do {
		ret = kevent(kq, &ke, 1, NULL, 0, NULL);
	} while (ret < 0 && errno == EINTR);

	/* An expired one-shot timer is automatically removed by kqueue. */
	if (ret == 0 || (ke.filter == EVFILT_TIMER && errno == ENOENT))
		return;
	EAL_LOG(ERR, "Error removing fd %d kevent, %s", (int)ke.ident, strerror(errno));
}

RTE_EXPORT_SYMBOL(rte_intr_callback_register)
int
rte_intr_callback_register(const struct rte_intr_handle *intr_handle,
		rte_intr_callback_fn cb, void *cb_arg)
{
	struct rte_intr_callback *callback;
	struct rte_intr_source *src;
	int ret = 0, add_event = 0;

	/* first do parameter checking */
	if (rte_intr_fd_get(intr_handle) < 0 || cb == NULL) {
		EAL_LOG(ERR,
			"Registering with invalid input parameter");
		return -EINVAL;
	}
	rte_spinlock_lock(&intr_lock);
	if (kq < 0) {
		rte_spinlock_unlock(&intr_lock);
		EAL_LOG(ERR, "Kqueue is not active");
		return -ENODEV;
	}

	/* find the source for this intr_handle */
	TAILQ_FOREACH(src, &intr_sources, next) {
		if (src->intr_handle == intr_handle)
			break;
	}

	/* if this is an alarm interrupt and it already has a callback,
	 * then we don't want to create a new callback because the only
	 * thing on the list should be eal_alarm_callback() and we may
	 * be called just to reset the timer.
	 */
	if (src != NULL &&
			rte_intr_type_get(src->intr_handle) == RTE_INTR_HANDLE_ALARM &&
			!TAILQ_EMPTY(&src->callbacks)) {
		callback = NULL;
	} else {
		/* allocate a new interrupt callback entity */
		callback = calloc(1, sizeof(*callback));
		if (callback == NULL) {
			EAL_LOG(ERR, "Can not allocate memory");
			ret = -ENOMEM;
			goto fail;
		}
		callback->cb_fn = cb;
		callback->cb_arg = cb_arg;
		callback->pending_delete = 0;
		callback->ucb_fn = NULL;

		if (src == NULL) {
			src = calloc(1, sizeof(*src));
			if (src == NULL) {
				EAL_LOG(ERR, "Can not allocate memory");
				ret = -ENOMEM;
				goto fail;
			} else {
				src->intr_handle = intr_handle;
				TAILQ_INIT(&src->callbacks);
				TAILQ_INSERT_TAIL(&intr_sources, src, next);
			}
		}

		/* we had no interrupts for this */
		if (TAILQ_EMPTY(&src->callbacks))
			add_event = 1;

		TAILQ_INSERT_TAIL(&(src->callbacks), callback, next);
	}

	/* add events to the queue. timer events are special as we need to
	 * re-set the timer.
	 */
	if (add_event ||
			rte_intr_type_get(src->intr_handle) == RTE_INTR_HANDLE_ALARM) {
		struct kevent ke;

		memset(&ke, 0, sizeof(ke));
		ke.flags = EV_ADD; /* mark for addition to the queue */

		if (intr_source_to_kevent(intr_handle, &ke) < 0) {
			EAL_LOG(ERR, "Cannot convert interrupt handle to kevent");
			ret = -ENODEV;
			goto fail;
		}

		/**
		 * add the intr file descriptor into wait list.
		 */
		if (kevent(kq, &ke, 1, NULL, 0, NULL) < 0) {
			ret = -errno;
			/* currently, nic_uio does not support interrupts, so
			 * this error will always be triggered and output to the
			 * user. so, don't output it unless debug log level set.
			 */
			if (ret == -ENODEV)
				EAL_LOG(DEBUG, "Interrupt handle %d not supported",
					rte_intr_fd_get(src->intr_handle));
			else
				EAL_LOG(ERR, "Error adding fd %d kevent, %s",
					rte_intr_fd_get(src->intr_handle),
					strerror(-ret));
			goto fail;
		}
	}
	rte_eal_trace_intr_callback_register(intr_handle, cb, cb_arg, ret);
	rte_spinlock_unlock(&intr_lock);

	return 0;
fail:
	/* clean up */
	if (src != NULL) {
		if (callback != NULL)
			TAILQ_REMOVE(&(src->callbacks), callback, next);
		if (TAILQ_EMPTY(&(src->callbacks))) {
			TAILQ_REMOVE(&intr_sources, src, next);
			free(src);
		}
	}
	free(callback);
	rte_eal_trace_intr_callback_register(intr_handle, cb, cb_arg, ret);
	rte_spinlock_unlock(&intr_lock);
	return ret;
}

RTE_EXPORT_SYMBOL(rte_intr_callback_unregister_pending)
int
rte_intr_callback_unregister_pending(const struct rte_intr_handle *intr_handle,
				rte_intr_callback_fn cb_fn, void *cb_arg,
				rte_intr_unregister_callback_fn ucb_fn)
{
	int ret;
	struct rte_intr_source *src;
	struct rte_intr_callback *cb, *next;

	/* do parameter checking first */
	if (rte_intr_fd_get(intr_handle) < 0) {
		EAL_LOG(ERR,
		"Unregistering with invalid input parameter");
		return -EINVAL;
	}

	rte_spinlock_lock(&intr_lock);

	/* check if the interrupt source for the fd is existent */
	TAILQ_FOREACH(src, &intr_sources, next)
		if (src->intr_handle == intr_handle)
			break;

	/* No interrupt source registered for the fd */
	if (src == NULL) {
		ret = -ENOENT;

	/* only usable if the source is active */
	} else if (src->active == 0) {
		ret = -EAGAIN;

	} else {
		ret = 0;

		/* walk through the callbacks and mark all that match. */
		for (cb = TAILQ_FIRST(&src->callbacks); cb != NULL; cb = next) {
			next = TAILQ_NEXT(cb, next);
			if (cb->cb_fn == cb_fn && (cb_arg == (void *)-1 ||
					cb->cb_arg == cb_arg)) {
				cb->pending_delete = 1;
				cb->ucb_fn = ucb_fn;
				ret++;
			}
		}
	}

	rte_spinlock_unlock(&intr_lock);

	return ret;
}

RTE_EXPORT_SYMBOL(rte_intr_callback_unregister)
int
rte_intr_callback_unregister(const struct rte_intr_handle *intr_handle,
		rte_intr_callback_fn cb_fn, void *cb_arg)
{
	int ret;
	struct rte_intr_source *src;
	struct rte_intr_callback *cb, *next;

	/* do parameter checking first */
	if (rte_intr_fd_get(intr_handle) < 0) {
		EAL_LOG(ERR,
		"Unregistering with invalid input parameter");
		return -EINVAL;
	}

	rte_spinlock_lock(&intr_lock);

	/* check if the interrupt source for the fd is existent */
	TAILQ_FOREACH(src, &intr_sources, next)
		if (src->intr_handle == intr_handle)
			break;

	/* No interrupt source registered for the fd */
	if (src == NULL) {
		ret = -ENOENT;

	/* interrupt source has some active callbacks right now. */
	} else if (src->active != 0) {
		ret = -EAGAIN;

	/* ok to remove. */
	} else {
		ret = 0;

		/* Walk through the callbacks and remove all that match. */
		for (cb = TAILQ_FIRST(&src->callbacks); cb != NULL; cb = next) {
			next = TAILQ_NEXT(cb, next);
			if (cb->cb_fn == cb_fn && (cb_arg == (void *)-1 ||
					cb->cb_arg == cb_arg)) {
				TAILQ_REMOVE(&src->callbacks, cb, next);
				free(cb);
				ret++;
			}
		}

		/* all callbacks for that source are removed. */
		if (TAILQ_EMPTY(&src->callbacks)) {
			intr_delete_kevent(intr_handle);
			TAILQ_REMOVE(&intr_sources, src, next);
			free(src);
		}
	}
	rte_eal_trace_intr_callback_unregister(intr_handle, cb_fn, cb_arg,
		ret);
	rte_spinlock_unlock(&intr_lock);

	return ret;
}

RTE_EXPORT_SYMBOL(rte_intr_callback_unregister_sync)
int
rte_intr_callback_unregister_sync(const struct rte_intr_handle *intr_handle,
		rte_intr_callback_fn cb_fn, void *cb_arg)
{
	int ret = 0;

	while ((ret = rte_intr_callback_unregister(intr_handle, cb_fn, cb_arg)) == -EAGAIN)
		rte_pause();

	return ret;
}

RTE_EXPORT_SYMBOL(rte_intr_enable)
int
rte_intr_enable(const struct rte_intr_handle *intr_handle)
{
	int rc = 0;

	if (intr_handle == NULL)
		return -1;

	if (rte_intr_type_get(intr_handle) == RTE_INTR_HANDLE_VDEV) {
		rc = 0;
		goto out;
	}

	if (rte_intr_fd_get(intr_handle) < 0 ||
			rte_intr_dev_fd_get(intr_handle) < 0) {
		rc = -1;
		goto out;
	}

	switch (rte_intr_type_get(intr_handle)) {
	/* A device of the PCIPass extension: its bus passes every interrupt on. */
	case RTE_INTR_HANDLE_UIO:
		rc = 0;
		break;
	/* not used at this moment */
	case RTE_INTR_HANDLE_ALARM:
		rc = -1;
		break;
	/* not used at this moment */
	case RTE_INTR_HANDLE_DEV_EVENT:
		rc = -1;
		break;
	/* unknown handle type */
	default:
		EAL_LOG(ERR, "Unknown handle type of fd %d",
			rte_intr_fd_get(intr_handle));
		rc = -1;
		break;
	}

out:
	rte_eal_trace_intr_enable(intr_handle, rc);
	return rc;
}

RTE_EXPORT_SYMBOL(rte_intr_disable)
int
rte_intr_disable(const struct rte_intr_handle *intr_handle)
{
	int rc = 0;

	if (intr_handle == NULL)
		return -1;

	if (rte_intr_type_get(intr_handle) == RTE_INTR_HANDLE_VDEV) {
		rc = 0;
		goto out;
	}

	if (rte_intr_fd_get(intr_handle) < 0 ||
			rte_intr_dev_fd_get(intr_handle) < 0) {
		rc = -1;
		goto out;
	}

	switch (rte_intr_type_get(intr_handle)) {
	/* A device of the PCIPass extension: its bus passes every interrupt on. */
	case RTE_INTR_HANDLE_UIO:
		rc = 0;
		break;
	/* not used at this moment */
	case RTE_INTR_HANDLE_ALARM:
		rc = -1;
		break;
	/* not used at this moment */
	case RTE_INTR_HANDLE_DEV_EVENT:
		rc = -1;
		break;
	/* unknown handle type */
	default:
		EAL_LOG(ERR, "Unknown handle type of fd %d",
			rte_intr_fd_get(intr_handle));
		rc = -1;
		break;
	}
out:
	rte_eal_trace_intr_disable(intr_handle, rc);
	return rc;
}

RTE_EXPORT_SYMBOL(rte_intr_ack)
int
rte_intr_ack(const struct rte_intr_handle *intr_handle)
{
	if (rte_intr_type_get(intr_handle) == RTE_INTR_HANDLE_VDEV ||
			rte_intr_type_get(intr_handle) == RTE_INTR_HANDLE_UIO)
		return 0;

	return -1;
}

static void
eal_intr_process_interrupts(struct kevent *events, int nfds)
{
	struct rte_intr_callback active_cb;
	union rte_intr_read_buffer buf;
	struct rte_intr_callback *cb, *next;
	struct rte_intr_source *src;
	int n, bytes_read;

	for (n = 0; n < nfds; n++) {
		int event_fd = events[n].ident;
		bool call = false;

		rte_spinlock_lock(&intr_lock);
		TAILQ_FOREACH(src, &intr_sources, next)
			if (rte_intr_fd_get(src->intr_handle) == event_fd)
				break;
		if (src == NULL) {
			rte_spinlock_unlock(&intr_lock);
			continue;
		}

		/* mark this interrupt source as active and release the lock. */
		src->active = 1;
		rte_spinlock_unlock(&intr_lock);

		/* Only some handle types require a read to consume the event. */
		switch (rte_intr_type_get(src->intr_handle)) {
		case RTE_INTR_HANDLE_ALARM:
		case RTE_INTR_HANDLE_VDEV:
		case RTE_INTR_HANDLE_EXT:
		case RTE_INTR_HANDLE_DEV_EVENT:
			call = true;
			break;
		default:
			bytes_read = read(event_fd, &buf, 1);
			if (bytes_read < 0) {
				if (errno == EINTR || errno == EWOULDBLOCK)
					break;

				EAL_LOG(ERR, "Error reading from file "
					"descriptor %d: %s",
					event_fd,
					strerror(errno));
			} else if (bytes_read == 0)
				EAL_LOG(ERR, "Read nothing from file "
					"descriptor %d", event_fd);
			else
				call = true;
			break;
		}

		/* grab a lock, again to call callbacks and update status. */
		rte_spinlock_lock(&intr_lock);

		if (call) {
			/* Finally, call all callbacks. */
			TAILQ_FOREACH(cb, &src->callbacks, next) {

				/* make a copy and unlock. */
				active_cb = *cb;
				rte_spinlock_unlock(&intr_lock);

				/* call the actual callback */
				active_cb.cb_fn(active_cb.cb_arg);

				/*get the lock back. */
				rte_spinlock_lock(&intr_lock);
			}
		}

		/* we done with that interrupt source, release it. */
		src->active = 0;

		/* check if any callback are supposed to be removed */
		for (cb = TAILQ_FIRST(&src->callbacks); cb != NULL; cb = next) {
			next = TAILQ_NEXT(cb, next);
			if (cb->pending_delete) {
				TAILQ_REMOVE(&src->callbacks, cb, next);
				/* The unregister callback may close the descriptor. */
				if (TAILQ_EMPTY(&src->callbacks))
					intr_delete_kevent(src->intr_handle);
				if (cb->ucb_fn)
					cb->ucb_fn(src->intr_handle, cb->cb_arg);
				free(cb);
			}
		}

		/* all callbacks for that source are removed. */
		if (TAILQ_EMPTY(&src->callbacks)) {
			TAILQ_REMOVE(&intr_sources, src, next);
			free(src);
		}

		rte_spinlock_unlock(&intr_lock);
	}
}

static uint32_t
eal_intr_thread_main(void *arg __rte_unused)
{
	struct kevent events[MAX_INTR_EVENTS];
	int nfds;

	/* host thread, never break out */
	for (;;) {
		/* do not change anything, just wait */
		nfds = kevent(kq, NULL, 0, events, MAX_INTR_EVENTS, NULL);

		/* kevent fail */
		if (nfds < 0) {
			if (errno == EINTR)
				continue;
			EAL_LOG(ERR,
				"kevent returns with fail");
			break;
		}
		/* kevent timeout, will never happen here */
		else if (nfds == 0)
			continue;

		/* kevent has at least one fd ready to read */
		eal_intr_process_interrupts(events, nfds);
	}
	rte_spinlock_lock(&intr_lock);
	close(kq);
	kq = -1;
	rte_spinlock_unlock(&intr_lock);
	return 0;
}

int
rte_eal_intr_init(void)
{
	int ret = 0;

	/* init the global interrupt source head */
	TAILQ_INIT(&intr_sources);

	kq = kqueue();
	if (kq < 0) {
		rte_errno = errno;
		EAL_LOG(ERR, "Cannot create kqueue instance");
		return -1;
	}

	/* create the host thread to wait/handle the interrupt */
	ret = rte_thread_create_internal_control(&intr_thread, "intr",
			eal_intr_thread_main, NULL);
	if (ret != 0) {
		close(kq);
		kq = -1;
		rte_errno = ret < 0 ? -ret : ret;
		EAL_LOG(ERR,
			"Failed to create thread for interrupt handling");
		return -rte_errno;
	}

	return 0;
}

/*
 * The epoll calls on a kqueue. An "epoll descriptor" is a kqueue; a watched
 * descriptor is a read filter on it whose user data is the caller's event.
 * The event bits are Linux's: readable, and edge-triggered where asked for.
 */
#define DARWIN_EPOLLIN  0x001u
#define DARWIN_EPOLLPRI 0x002u
#define DARWIN_EPOLLET  (1u << 31)
#define DARWIN_EPOLL_CTL_ADD 1
#define DARWIN_EPOLL_CTL_DEL 2
#define DARWIN_MAX_ITER_EVNUM 64
#define DARWIN_NB_OTHER_INTR 1

static RTE_DEFINE_PER_LCORE(int, _epfd) = -1; /**< a kqueue for each thread */

static void
eal_intr_proc_rxtx_intr(int fd, const struct rte_intr_handle *intr_handle)
{
	union {
		uint64_t count;
		char bytes[16];
	} buf;
	int bytes_read;
	int nbytes;

	switch (rte_intr_type_get(intr_handle)) {
	case RTE_INTR_HANDLE_VDEV:
		/* For vdev, number of bytes to read is set by driver */
		bytes_read = rte_intr_efd_counter_size_get(intr_handle);
		break;
	case RTE_INTR_HANDLE_EXT:
		return;
	default:
		bytes_read = 1;
		break;
	}
	if (bytes_read <= 0 || (size_t)bytes_read > sizeof(buf))
		return;
	/* read out to clear the ready-to-be-read state */
	do {
		nbytes = read(fd, &buf, bytes_read);
	} while (nbytes < 0 && errno == EINTR);
}

static int
eal_epoll_process_event(struct kevent *evs, unsigned int n,
			struct rte_epoll_event *events)
{
	unsigned int i, count = 0;
	struct rte_epoll_event *rev;
	uint32_t valid_status;

	for (i = 0; i < n; i++) {
		rev = evs[i].udata;
		valid_status = RTE_EPOLL_VALID;
		/* ACQUIRE here pairs with RELEASE below, as a lock on the event. */
		if (!rev || !rte_atomic_compare_exchange_strong_explicit(&rev->status,
				    &valid_status, RTE_EPOLL_EXEC,
				    rte_memory_order_acquire, rte_memory_order_relaxed))
			continue;

		events[count].status        = RTE_EPOLL_VALID;
		events[count].fd            = rev->fd;
		events[count].epfd          = rev->epfd;
		events[count].epdata.event  = DARWIN_EPOLLIN;
		events[count].epdata.data   = rev->epdata.data;
		if (rev->epdata.cb_fun)
			rev->epdata.cb_fun(rev->fd, rev->epdata.cb_arg);

		rte_atomic_store_explicit(&rev->status, RTE_EPOLL_VALID,
				rte_memory_order_release);
		count++;
	}
	return count;
}

RTE_EXPORT_INTERNAL_SYMBOL(rte_intr_tls_epfd)
int
rte_intr_tls_epfd(void)
{
	if (RTE_PER_LCORE(_epfd) == -1) {
		int pfd = kqueue();

		if (pfd < 0) {
			EAL_LOG(ERR, "Cannot create kqueue instance");
			return -1;
		}
		RTE_PER_LCORE(_epfd) = pfd;
	}
	return RTE_PER_LCORE(_epfd);
}

static int
eal_epoll_wait(int epfd, struct rte_epoll_event *events,
	       int maxevents, int timeout, bool interruptible)
{
	struct kevent evs[DARWIN_MAX_ITER_EVNUM];
	struct timespec ts, zero = { 0, 0 };
	uint32_t i, k, n, num;
	int rc;

	if (!events) {
		EAL_LOG(ERR, "rte_epoll_event can't be NULL");
		return -1;
	}
	if (epfd == RTE_EPOLL_PER_THREAD)
		epfd = rte_intr_tls_epfd();
	if (timeout >= 0) {
		ts.tv_sec = timeout / 1000;
		ts.tv_nsec = (long)(timeout % 1000) * 1000000;
	}
	num = maxevents;
	n = RTE_MIN(RTE_DIM(evs), num);
	while (1) {
		rc = kevent(epfd, NULL, 0, evs, n, timeout >= 0 ? &ts : NULL);
		if (likely(rc > 0)) {
			for (i = 0, k = 0; rc > 0;) {
				k += rc;
				rc = eal_epoll_process_event(evs, rc, events + i);
				i += rc;
				/* more that are already waiting, up to maxevents */
				n = RTE_MIN(RTE_DIM(evs), num - k);
				rc = (n == 0) ? 0 : kevent(epfd, NULL, 0, evs, n, &zero);
			}
			return i;
		} else if (rc < 0) {
			if (errno == EINTR) {
				if (interruptible)
					return -1;
				continue;
			}
			EAL_LOG(ERR, "kevent returns with fail %s", strerror(errno));
			return -1;
		}
		return 0; /* timed out */
	}
}

RTE_EXPORT_SYMBOL(rte_epoll_wait)
int
rte_epoll_wait(int epfd, struct rte_epoll_event *events,
		int maxevents, int timeout)
{
	return eal_epoll_wait(epfd, events, maxevents, timeout, false);
}

RTE_EXPORT_SYMBOL(rte_epoll_wait_interruptible)
int
rte_epoll_wait_interruptible(int epfd, struct rte_epoll_event *events,
			     int maxevents, int timeout)
{
	return eal_epoll_wait(epfd, events, maxevents, timeout, true);
}

static inline void
eal_epoll_data_safe_free(struct rte_epoll_event *ev)
{
	uint32_t valid_status = RTE_EPOLL_VALID;

	while (!rte_atomic_compare_exchange_strong_explicit(&ev->status, &valid_status,
		    RTE_EPOLL_INVALID, rte_memory_order_acquire, rte_memory_order_relaxed)) {
		while (rte_atomic_load_explicit(&ev->status,
				rte_memory_order_relaxed) != RTE_EPOLL_VALID)
			rte_pause();
		valid_status = RTE_EPOLL_VALID;
	}
	memset(&ev->epdata, 0, sizeof(ev->epdata));
	ev->fd = -1;
	ev->epfd = -1;
}

RTE_EXPORT_SYMBOL(rte_epoll_ctl)
int
rte_epoll_ctl(int epfd, int op, int fd, struct rte_epoll_event *event)
{
	struct kevent ke;

	if (!event) {
		EAL_LOG(ERR, "rte_epoll_event can't be NULL");
		return -EINVAL;
	}
	if (epfd == RTE_EPOLL_PER_THREAD)
		epfd = rte_intr_tls_epfd();

	if (op == DARWIN_EPOLL_CTL_ADD) {
		/*
		 * epoll refuses a descriptor that is already in the set. A
		 * kqueue replaces the filter and cannot be asked, so only the
		 * same event added twice is caught.
		 */
		if (rte_atomic_load_explicit(&event->status,
				rte_memory_order_relaxed) != RTE_EPOLL_INVALID &&
		    event->fd == fd && event->epfd == epfd)
			return -EEXIST;
		rte_atomic_store_explicit(&event->status, RTE_EPOLL_VALID,
				rte_memory_order_relaxed);
		event->fd = fd; /* ignore fd in event */
		event->epfd = epfd;
		EV_SET(&ke, fd, EVFILT_READ, EV_ADD |
		       ((event->epdata.event & DARWIN_EPOLLET) ? EV_CLEAR : 0),
		       0, 0, event);
	} else if (op == DARWIN_EPOLL_CTL_DEL) {
		EV_SET(&ke, fd, EVFILT_READ, EV_DELETE, 0, 0, NULL);
	} else {
		return -EINVAL;
	}
	if (kevent(epfd, &ke, 1, NULL, 0, NULL) < 0) {
		int err = errno;

		EAL_LOG(ERR, "Error op %d fd %d kevent, %s", op, fd, strerror(err));
		if (op == DARWIN_EPOLL_CTL_ADD)
			rte_atomic_store_explicit(&event->status, RTE_EPOLL_INVALID,
					rte_memory_order_relaxed);
		return -err;
	}
	if (op == DARWIN_EPOLL_CTL_DEL && rte_atomic_load_explicit(&event->status,
			rte_memory_order_relaxed) != RTE_EPOLL_INVALID)
		eal_epoll_data_safe_free(event);
	return 0;
}

RTE_EXPORT_INTERNAL_SYMBOL(rte_intr_rx_ctl)
int
rte_intr_rx_ctl(struct rte_intr_handle *intr_handle,
		int epfd, int op, unsigned int vec, void *data)
{
	struct rte_epoll_event *rev;
	struct rte_epoll_data *epdata;
	unsigned int efd_idx;
	int rc = 0;

	efd_idx = (vec >= RTE_INTR_VEC_RXTX_OFFSET) ?
		(vec - RTE_INTR_VEC_RXTX_OFFSET) : vec;

	if (intr_handle == NULL || rte_intr_nb_efd_get(intr_handle) == 0 ||
			efd_idx >= (unsigned int)rte_intr_nb_efd_get(intr_handle)) {
		EAL_LOG(ERR, "Wrong intr vector number.");
		return -EPERM;
	}

	switch (op) {
	case RTE_INTR_EVENT_ADD:
		rev = rte_intr_elist_index_get(intr_handle, efd_idx);
		if (rte_atomic_load_explicit(&rev->status,
				rte_memory_order_relaxed) != RTE_EPOLL_INVALID) {
			EAL_LOG(INFO, "Event already been added.");
			return -EEXIST;
		}
		epdata = &rev->epdata;
		epdata->event  = DARWIN_EPOLLIN | DARWIN_EPOLLPRI | DARWIN_EPOLLET;
		epdata->data   = data;
		epdata->cb_fun = (rte_intr_event_cb_t)eal_intr_proc_rxtx_intr;
		epdata->cb_arg = (void *)intr_handle;
		rc = rte_epoll_ctl(epfd, DARWIN_EPOLL_CTL_ADD,
			rte_intr_efds_index_get(intr_handle, efd_idx), rev);
		if (!rc)
			EAL_LOG(DEBUG,
				"efd %d associated with vec %d added on epfd %d",
				rev->fd, vec, epfd);
		break;
	case RTE_INTR_EVENT_DEL:
		rev = rte_intr_elist_index_get(intr_handle, efd_idx);
		if (rte_atomic_load_explicit(&rev->status,
				rte_memory_order_relaxed) == RTE_EPOLL_INVALID) {
			EAL_LOG(INFO, "Event does not exist.");
			return -EPERM;
		}
		rc = rte_epoll_ctl(rev->epfd, DARWIN_EPOLL_CTL_DEL, rev->fd, rev);
		break;
	default:
		EAL_LOG(ERR, "event op type mismatch");
		rc = -EPERM;
	}
	return rc;
}

RTE_EXPORT_INTERNAL_SYMBOL(rte_intr_free_epoll_fd)
void
rte_intr_free_epoll_fd(struct rte_intr_handle *intr_handle)
{
	uint32_t i;
	struct rte_epoll_event *rev;

	for (i = 0; i < (uint32_t)rte_intr_nb_efd_get(intr_handle); i++) {
		rev = rte_intr_elist_index_get(intr_handle, i);
		if (rte_atomic_load_explicit(&rev->status,
				rte_memory_order_relaxed) == RTE_EPOLL_INVALID)
			continue;
		if (rte_epoll_ctl(rev->epfd, DARWIN_EPOLL_CTL_DEL, rev->fd, rev)) {
			/* force free if the entry valid */
			eal_epoll_data_safe_free(rev);
		}
	}
}

RTE_EXPORT_INTERNAL_SYMBOL(rte_intr_efd_enable)
int
rte_intr_efd_enable(struct rte_intr_handle *intr_handle, uint32_t nb_efd)
{
	/*
	 * There is no eventfd and no kernel interrupt vector to tie one to:
	 * a driver brings its own descriptors (a virtual device does, and so
	 * does one whose handle is external). Otherwise the one descriptor
	 * of the handle serves, as on Linux.
	 */
	if (rte_intr_type_get(intr_handle) == RTE_INTR_HANDLE_VDEV) {
		if ((uint64_t)rte_intr_efd_counter_size_get(intr_handle) > 16) {
			EAL_LOG(ERR, "the efd_counter_size is oversized");
			return -EINVAL;
		}
	} else {
		if (rte_intr_efds_index_set(intr_handle, 0, rte_intr_fd_get(intr_handle)))
			return -rte_errno;
		if (rte_intr_nb_efd_set(intr_handle, RTE_MIN(nb_efd, 1U)))
			return -rte_errno;
		if (rte_intr_max_intr_set(intr_handle, DARWIN_NB_OTHER_INTR))
			return -rte_errno;
	}
	return 0;
}

RTE_EXPORT_INTERNAL_SYMBOL(rte_intr_efd_disable)
void
rte_intr_efd_disable(struct rte_intr_handle *intr_handle)
{
	rte_intr_free_epoll_fd(intr_handle);
	rte_intr_nb_efd_set(intr_handle, 0);
	rte_intr_max_intr_set(intr_handle, 0);
}

RTE_EXPORT_INTERNAL_SYMBOL(rte_intr_dp_is_en)
int
rte_intr_dp_is_en(struct rte_intr_handle *intr_handle)
{
	return !(!rte_intr_nb_efd_get(intr_handle));
}

RTE_EXPORT_INTERNAL_SYMBOL(rte_intr_allow_others)
int
rte_intr_allow_others(struct rte_intr_handle *intr_handle)
{
	if (!rte_intr_dp_is_en(intr_handle))
		return 1;
	return !!(rte_intr_max_intr_get(intr_handle) -
			rte_intr_nb_efd_get(intr_handle));
}

RTE_EXPORT_INTERNAL_SYMBOL(rte_intr_cap_multiple)
int
rte_intr_cap_multiple(struct rte_intr_handle *intr_handle)
{
	if (rte_intr_type_get(intr_handle) == RTE_INTR_HANDLE_VDEV)
		return 1;
	return 0;
}

RTE_EXPORT_SYMBOL(rte_thread_is_intr)
int rte_thread_is_intr(void)
{
	return rte_thread_equal(intr_thread, rte_thread_self());
}

RTE_EXPORT_INTERNAL_SYMBOL(rte_intr_active_events_flags)
uint32_t
rte_intr_active_events_flags(void)
{
	return 0;
}
