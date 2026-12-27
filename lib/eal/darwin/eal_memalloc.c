/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright (c) 2020 Dmitry Kozlyuk
 * Copyright (c) 2026 Michael David
 */

/*
 * Memory that comes and goes at run time, on macOS.
 *
 * There are no huge pages here and no physical addresses. A segment is a
 * fixed-size piece (see eal_hugepage_info.c) of ordinary memory at its place
 * in a memseg list's reserved address range: allocating one maps it there,
 * freeing one puts the reservation back and returns the memory to the
 * system. Its I/O address is its virtual address. The list walking is the
 * Windows implementation's.
 *
 * A process that others may join (not --in-memory, not --no-shconf) takes
 * each segment from a POSIX shared memory object of its own, named after the
 * runtime directory, the list and the segment: a secondary process maps the
 * same object at the same address. Shared memory objects have no file
 * behind them, so nothing is written to disk. A secondary follows the
 * primary's map as the Linux implementation does, from which that part
 * comes: it keeps a copy of each list and maps or unmaps where the copy
 * and the primary's differ.
 */

#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/mman.h>
#include <sys/stat.h>

#include <eal_export.h>
#include <rte_cycles.h>
#include <rte_eal.h>
#include <rte_eal_darwin.h>
#include <rte_eal_memconfig.h>

#include <rte_errno.h>
#include <rte_log.h>
#include <rte_memory.h>

#include "eal_internal_cfg.h"
#include "eal_memalloc.h"
#include "eal_memcfg.h"
#include "eal_private.h"
#include "eal_filesystem.h"

/* A secondary's own record of what it has mapped, list by list. */
static struct rte_memseg_list local_memsegs[RTE_MAX_MEMSEG_LISTS];

/* Who maps segments for a device and names their I/O addresses, if anyone. */
static struct {
	rte_eal_darwin_dma_map_t map;
	rte_eal_darwin_dma_unmap_t unmap;
	void *arg;
} dma_mapper;

/* The socket that has no processor: only its memory is mapped for devices. */
#define DMA_SOCKET_ID 0 /* with --nodma-socket: the only socket mapped for devices */

RTE_EXPORT_INTERNAL_SYMBOL(rte_eal_darwin_dma_socket)
int
rte_eal_darwin_dma_socket(void)
{
	return eal_get_internal_configuration()->dma_socket ? DMA_SOCKET_ID : SOCKET_ID_ANY;
}

/* Whether memory of this socket is mapped for devices. */
static bool
dma_mapped_socket(int socket_id)
{
	int only = rte_eal_darwin_dma_socket();

	return only == SOCKET_ID_ANY || only == socket_id;
}

/*
 * A device that reads an address nothing is mapped at can be left unable to
 * transmit until it is unplugged. So memory that is not mapped for devices
 * does not go without an I/O address: every segment of it gets the address
 * of one piece of scratch memory that is mapped. A buffer from there that
 * reaches a device by mistake costs its contents, and nothing else. The
 * scratch memory is two segments long: a buffer is shorter than a segment,
 * so from any offset in the first it ends inside the second.
 */
static rte_iova_t
dma_sink(size_t seg_len)
{
	static rte_iova_t sink = RTE_BAD_IOVA;
	static size_t sink_len;
	rte_iova_t iova;
	void *va;

	if (sink != RTE_BAD_IOVA && seg_len <= sink_len)
		return sink;
	va = mmap(NULL, 2 * seg_len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (va == MAP_FAILED)
		return RTE_BAD_IOVA;
	if (dma_mapper.map(va, 2 * seg_len, &iova, dma_mapper.arg) < 0) {
		munmap(va, 2 * seg_len);
		EAL_LOG(WARNING, "No scratch memory for devices: memory of the extra socket must not reach them");
		return RTE_BAD_IOVA;
	}
	sink = iova;
	sink_len = seg_len;
	return sink;
}

struct dma_mapping {
	struct rte_memseg *seg;
	rte_iova_t iova;
};

struct dma_registration {
	rte_eal_darwin_dma_map_t map;
	void *arg;
	struct dma_mapping *mappings;
	size_t count;
};

static int
dma_map_existing(const struct rte_memseg_list *msl, const struct rte_memseg *ms, void *arg)
{
	struct dma_registration *reg = arg;
	struct dma_mapping *entry;
	int ret;

	if (msl->external)
		return 0;
	entry = &reg->mappings[reg->count];
	entry->seg = rte_mem_virt2memseg(ms->addr, msl);
	if (entry->seg == NULL)
		return -EINVAL;
	if (dma_mapped_socket(ms->socket_id)) {
		ret = reg->map(ms->addr, ms->len, &entry->iova, reg->arg);
		if (ret < 0)
			return ret;
	}
	reg->count++;
	return 0;
}

RTE_EXPORT_INTERNAL_SYMBOL(rte_eal_darwin_dma_register)
int
rte_eal_darwin_dma_register(rte_eal_darwin_dma_map_t map, rte_eal_darwin_dma_unmap_t unmap,
		void *arg)
{
	struct rte_mem_config *mcfg = rte_eal_get_configuration()->mem_config;
	struct dma_registration reg = { .map = map, .arg = arg };
	size_t i, count = 0;
	int ret;

	if (rte_eal_process_type() != RTE_PROC_PRIMARY)
		return -ENOTSUP;
	if (map == NULL || unmap == NULL)
		return -EINVAL;
	rte_mcfg_mem_write_lock();
	if (dma_mapper.map != NULL) {
		ret = -EBUSY;
		goto out;
	}
	/* Keep the original IOVAs until every mapping has succeeded. */
	for (i = 0; i < RTE_MAX_MEMSEG_LISTS; i++)
		if (!mcfg->memsegs[i].external)
			count += mcfg->memsegs[i].memseg_arr.count;
	if (count != 0) {
		reg.mappings = calloc(count, sizeof(*reg.mappings));
		if (reg.mappings == NULL) {
			ret = -ENOMEM;
			goto out;
		}
	}
	ret = rte_memseg_walk_thread_unsafe(dma_map_existing, &reg);
	if (ret < 0) {
		while (reg.count != 0) {
			struct rte_memseg *seg = reg.mappings[--reg.count].seg;

			if (dma_mapped_socket(seg->socket_id))
				unmap(seg->addr, seg->len, arg);
		}
		EAL_LOG(ERR, "Cannot map the memory that exists for the device");
		goto out;
	}
	dma_mapper.map = map;
	dma_mapper.unmap = unmap;
	dma_mapper.arg = arg;
	for (i = 0; i < reg.count; i++) {
		struct rte_memseg *seg = reg.mappings[i].seg;

		seg->iova = dma_mapped_socket(seg->socket_id) ?
			reg.mappings[i].iova : dma_sink(seg->len);
	}
out:
	free(reg.mappings);
	rte_mcfg_mem_write_unlock();
	return ret;
}

/* Whether segments are shared memory objects that another process can map. */
static bool
segments_shared(void)
{
	const struct internal_config *internal_conf =
		eal_get_internal_configuration();

	return !internal_conf->in_memory && !internal_conf->no_shconf;
}

static char segment_prefix[17];

/*
 * POSIX shared memory names are system-wide. The same relative path can
 * name different runtime directories and different paths can name the
 * same one. Encode the directory's device and inode once, before creating
 * or unlinking any objects. Six bits per character leave room for both
 * indices within the macOS limit of 31 characters.
 */
static int
segment_prefix_init(void)
{
	static const char digits[] =
		"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz-_";
	const char *dir = rte_eal_get_runtime_dir();
	struct stat st;
	__uint128_t id;
	unsigned int i;

	if (stat(dir, &st) < 0) {
		EAL_LOG(ERR, "Cannot stat runtime directory %s: %s", dir, strerror(errno));
		return -1;
	}
	id = ((__uint128_t)(uint32_t)st.st_dev << 64) | st.st_ino;
	for (i = 0; i < sizeof(segment_prefix) - 1; i++) {
		segment_prefix[i] = digits[id & 63];
		id >>= 6;
	}
	return 0;
}

static void
segment_name(char *name, size_t len, unsigned int list_idx, unsigned int seg_idx)
{
	RTE_BUILD_BUG_ON(RTE_MAX_MEMSEG_LISTS > 256);
	snprintf(name, len, "/rte%s%02x.%x", segment_prefix, list_idx, seg_idx);
}

int
eal_memalloc_get_seg_fd(int list_idx __rte_unused, int seg_idx __rte_unused)
{
	/* Anonymous memory: no file behind a segment. */
	return -ENOTSUP;
}

int
eal_memalloc_set_seg_fd(int list_idx __rte_unused, int seg_idx __rte_unused,
		int fd __rte_unused)
{
	return -ENOTSUP;
}

int
eal_memalloc_set_seg_list_fd(int list_idx __rte_unused, int fd __rte_unused)
{
	return -ENOTSUP;
}

int
eal_memalloc_get_seg_fd_offset(int list_idx __rte_unused,
		int seg_idx __rte_unused, size_t *offset __rte_unused)
{
	return -ENOTSUP;
}

static int
alloc_seg(struct rte_memseg *ms, void *requested_addr, int socket_id,
	struct hugepage_info *hi, int list_idx, int seg_idx)
{
	size_t alloc_sz = hi->hugepage_sz;
	void *addr;
	int fd = -1;

	if (ms->len > 0) {
		/* If a segment is already allocated as needed, return it. */
		if ((ms->addr == requested_addr) &&
			(ms->socket_id == socket_id) &&
			(ms->hugepage_sz == hi->hugepage_sz)) {
			return 0;
		}
		EAL_LOG(DEBUG, "Attempted to reallocate segment %p "
			"(size %zu) on socket %d", ms->addr,
			ms->len, ms->socket_id);
		return -1;
	}
	if (requested_addr == NULL)
		return -1;
	if (segments_shared()) {
		char name[32];

		segment_name(name, sizeof(name), list_idx, seg_idx);
		if (rte_eal_process_type() == RTE_PROC_PRIMARY) {
			/* One left by a process that did not clean up. */
			shm_unlink(name);
			fd = shm_open(name, O_CREAT | O_EXCL | O_RDWR, 0600);
			if (fd >= 0 && ftruncate(fd, alloc_sz) < 0) {
				EAL_LOG(DEBUG, "Cannot size %s: %s", name,
					strerror(errno));
				close(fd);
				shm_unlink(name);
				return -1;
			}
		} else {
			fd = shm_open(name, O_RDWR, 0);
		}
		if (fd < 0) {
			EAL_LOG(DEBUG, "Cannot open %s: %s", name,
				strerror(errno));
			return -1;
		}
		addr = mmap(requested_addr, alloc_sz, PROT_READ | PROT_WRITE,
			    MAP_SHARED | MAP_FIXED, fd, 0);
		close(fd);
		if (addr == MAP_FAILED &&
		    rte_eal_process_type() == RTE_PROC_PRIMARY)
			shm_unlink(name);
	} else {
		/* Over the reservation: fresh memory, zero when first touched. */
		addr = mmap(requested_addr, alloc_sz, PROT_READ | PROT_WRITE,
			    MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
	}
	if (addr == MAP_FAILED) {
		EAL_LOG(DEBUG, "Cannot map %zu bytes at %p: %s", alloc_sz,
			requested_addr, strerror(errno));
		return -1;
	}

	ms->addr = addr;
	ms->hugepage_sz = hi->hugepage_sz;
	ms->len = alloc_sz;
	ms->nchannel = rte_memory_get_nchannel();
	ms->nrank = rte_memory_get_nrank();
	/* Until a mapper names another: see alloc_seg_walk(). */
	ms->iova = (rte_iova_t)(uintptr_t)addr;
	ms->socket_id = socket_id;
	return 0;
}

static int
free_seg(struct rte_memseg *ms, int list_idx, int seg_idx)
{
	int ret = 0;

	/* The reservation again: the memory goes back to the system. */
	if (mmap(ms->addr, ms->len, PROT_NONE,
		 MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0) == MAP_FAILED) {
		EAL_LOG(DEBUG, "Cannot release %zu bytes at %p: %s", ms->len,
			ms->addr, strerror(errno));
		ret = -1;
	}
	/* The object goes when the last process that mapped it lets go. */
	if (segments_shared() && rte_eal_process_type() == RTE_PROC_PRIMARY) {
		char name[32];

		segment_name(name, sizeof(name), list_idx, seg_idx);
		shm_unlink(name);
	}
	/* Must clear the segment, because alloc_seg() inspects it. */
	memset(ms, 0, sizeof(*ms));
	return ret;
}

struct alloc_walk_param {
	struct hugepage_info *hi;
	struct rte_memseg **ms;
	size_t page_sz;
	unsigned int segs_allocated;
	unsigned int n_segs;
	int socket;
	bool exact;
};

static int
alloc_seg_walk(const struct rte_memseg_list *msl, void *arg)
{
	struct rte_mem_config *mcfg = rte_eal_get_configuration()->mem_config;
	struct alloc_walk_param *wa = arg;
	struct rte_memseg_list *cur_msl;
	size_t page_sz;
	int cur_idx, start_idx, j;
	unsigned int msl_idx, need, i;

	if (msl->page_sz != wa->page_sz)
		return 0;
	if (msl->socket_id != wa->socket)
		return 0;

	page_sz = (size_t)msl->page_sz;

	msl_idx = msl - mcfg->memsegs;
	cur_msl = &mcfg->memsegs[msl_idx];

	if (cur_msl->base_va == NULL) {
		EAL_LOG(ERR, "Base VA is NULL for memseg list");
		return -1;
	}

	need = wa->n_segs;

	/* try finding space in memseg list */
	if (wa->exact) {
		/* if we require exact number of pages in a list, find them */
		cur_idx = rte_fbarray_find_next_n_free(
			&cur_msl->memseg_arr, 0, need);
		if (cur_idx < 0)
			return 0;
		start_idx = cur_idx;
	} else {
		int cur_len;

		/* we don't require exact number of pages, so we're going to go
		 * for best-effort allocation. that means finding the biggest
		 * unused block, and going with that.
		 */
		cur_idx = rte_fbarray_find_biggest_free(
			&cur_msl->memseg_arr, 0);
		if (cur_idx < 0)
			return 0;
		start_idx = cur_idx;
		/* adjust the size to possibly be smaller than original
		 * request, but do not allow it to be bigger.
		 */
		cur_len = rte_fbarray_find_contig_free(
			&cur_msl->memseg_arr, cur_idx);
		need = RTE_MIN(need, (unsigned int)cur_len);
	}

	for (i = 0; i < need; i++, cur_idx++) {
		struct rte_memseg *cur;
		void *map_addr;

		cur = rte_fbarray_get(&cur_msl->memseg_arr, cur_idx);
		map_addr = RTE_PTR_ADD(cur_msl->base_va, cur_idx * page_sz);

		if (alloc_seg(cur, map_addr, wa->socket, wa->hi, msl_idx,
			      cur_idx)) {
			EAL_LOG(DEBUG, "attempted to allocate %i segments, "
				"but only %i were allocated", need, i);

			/* if exact number wasn't requested, stop */
			if (!wa->exact)
				goto out;

			goto rollback;
		}
		if (wa->ms)
			wa->ms[i] = cur;

		rte_fbarray_set_used(&cur_msl->memseg_arr, cur_idx);
	}

out:
	/*
	 * Segments that came together are mapped for the device together, so
	 * that their I/O addresses follow one another as their addresses do.
	 */
	if (i > 0 && dma_mapper.map != NULL && dma_mapped_socket(wa->socket) &&
			rte_eal_process_type() == RTE_PROC_PRIMARY) {
		void *run = RTE_PTR_ADD(cur_msl->base_va, start_idx * page_sz);
		rte_iova_t iova = RTE_BAD_IOVA;

		if (dma_mapper.map(run, (size_t)i * page_sz, &iova, dma_mapper.arg) < 0) {
			EAL_LOG(DEBUG, "Cannot map %u segments at %p for the device", i, run);
			goto rollback;
		}
		for (j = start_idx; j < cur_idx; j++) {
			struct rte_memseg *seg = rte_fbarray_get(&cur_msl->memseg_arr, j);

			seg->iova = iova + (rte_iova_t)(j - start_idx) * page_sz;
		}
	}
	if (i > 0 && dma_mapper.map != NULL && !dma_mapped_socket(wa->socket) &&
			rte_eal_process_type() == RTE_PROC_PRIMARY) {
		for (j = start_idx; j < start_idx + (int)i; j++) {
			struct rte_memseg *seg = rte_fbarray_get(&cur_msl->memseg_arr, j);

			seg->iova = dma_sink(seg->len);
		}
	}
	wa->segs_allocated = i;
	if (i > 0)
		cur_msl->version++;

	/* if we didn't allocate any segments, move on to the next list */
	return i > 0;

rollback:
	/* The run never acquired a DMA mapping. Release its backing objects only. */
	for (j = start_idx; j < cur_idx; j++) {
		struct rte_fbarray *arr = &cur_msl->memseg_arr;
		struct rte_memseg *seg = rte_fbarray_get(arr, j);

		rte_fbarray_set_free(arr, j);
		if (free_seg(seg, msl_idx, j) < 0)
			EAL_LOG(DEBUG, "Cannot free page");
	}
	if (wa->ms != NULL)
		memset(wa->ms, 0, sizeof(*wa->ms) * wa->n_segs);
	return -1;
}

struct free_walk_param {
	struct hugepage_info *hi;
	struct rte_memseg *ms;
};
static int
free_seg_walk(const struct rte_memseg_list *msl, void *arg)
{
	struct rte_mem_config *mcfg = rte_eal_get_configuration()->mem_config;
	struct rte_memseg_list *found_msl;
	struct free_walk_param *wa = arg;
	uintptr_t start_addr, end_addr;
	int msl_idx, seg_idx, ret;

	start_addr = (uintptr_t) msl->base_va;
	end_addr = start_addr + msl->len;

	if ((uintptr_t)wa->ms->addr < start_addr ||
		(uintptr_t)wa->ms->addr >= end_addr)
		return 0;

	msl_idx = msl - mcfg->memsegs;
	seg_idx = RTE_PTR_DIFF(wa->ms->addr, start_addr) / msl->page_sz;

	/* msl is const */
	found_msl = &mcfg->memsegs[msl_idx];
	found_msl->version++;

	if (dma_mapper.unmap != NULL && dma_mapped_socket(wa->ms->socket_id))
		dma_mapper.unmap(wa->ms->addr, wa->ms->len, dma_mapper.arg);
	rte_fbarray_set_free(&found_msl->memseg_arr, seg_idx);
	ret = free_seg(wa->ms, msl_idx, seg_idx);

	return (ret < 0) ? (-1) : 1;
}

int
eal_memalloc_alloc_seg_bulk(struct rte_memseg **ms, int n_segs,
		size_t page_sz, int socket, bool exact)
{
	unsigned int i;
	int ret = -1;
	struct alloc_walk_param wa;
	struct hugepage_info *hi = NULL;
	struct internal_config *internal_conf =
		eal_get_internal_configuration();

	if (internal_conf->legacy_mem) {
		EAL_LOG(ERR, "dynamic allocation not supported in legacy mode");
		return -ENOTSUP;
	}

	for (i = 0; i < internal_conf->num_hugepage_sizes; i++) {
		struct hugepage_info *hpi = &internal_conf->hugepage_info[i];
		if (page_sz == hpi->hugepage_sz) {
			hi = hpi;
			break;
		}
	}
	if (!hi) {
		EAL_LOG(ERR, "cannot find relevant hugepage_info entry");
		return -1;
	}

	memset(&wa, 0, sizeof(wa));
	wa.exact = exact;
	wa.hi = hi;
	wa.ms = ms;
	wa.n_segs = n_segs;
	wa.page_sz = page_sz;
	wa.socket = socket;
	wa.segs_allocated = 0;

	/* memalloc is locked, so it's safe to use thread-unsafe version */
	ret = rte_memseg_list_walk_thread_unsafe(alloc_seg_walk, &wa);
	if (ret == 0) {
		EAL_LOG(ERR, "cannot find suitable memseg_list");
		ret = -1;
	} else if (ret > 0) {
		ret = (int)wa.segs_allocated;
	}

	return ret;
}

struct rte_memseg *
eal_memalloc_alloc_seg(size_t page_sz, int socket)
{
	struct rte_memseg *ms = NULL;
	eal_memalloc_alloc_seg_bulk(&ms, 1, page_sz, socket, true);
	return ms;
}

int
eal_memalloc_free_seg_bulk(struct rte_memseg **ms, int n_segs)
{
	int seg, ret = 0;
	struct internal_config *internal_conf =
		eal_get_internal_configuration();

	/* dynamic free not supported in legacy mode */
	if (internal_conf->legacy_mem)
		return -1;

	for (seg = 0; seg < n_segs; seg++) {
		struct rte_memseg *cur = ms[seg];
		struct hugepage_info *hi = NULL;
		struct free_walk_param wa;
		size_t i;
		int walk_res;

		/* if this page is marked as unfreeable, fail */
		if (cur->flags & RTE_MEMSEG_FLAG_DO_NOT_FREE) {
			EAL_LOG(DEBUG, "Page is not allowed to be freed");
			ret = -1;
			continue;
		}

		memset(&wa, 0, sizeof(wa));

		for (i = 0; i < RTE_DIM(internal_conf->hugepage_info); i++) {
			hi = &internal_conf->hugepage_info[i];
			if (cur->hugepage_sz == hi->hugepage_sz)
				break;
		}
		if (i == RTE_DIM(internal_conf->hugepage_info)) {
			EAL_LOG(ERR, "Can't find relevant hugepage_info entry");
			ret = -1;
			continue;
		}

		wa.ms = cur;
		wa.hi = hi;

		/* memalloc is locked, so it's safe to use thread-unsafe version
		 */
		walk_res = rte_memseg_list_walk_thread_unsafe(free_seg_walk,
				&wa);
		if (walk_res == 1)
			continue;
		if (walk_res == 0)
			EAL_LOG(ERR, "Couldn't find memseg list");
		ret = -1;
	}
	return ret;
}

int
eal_memalloc_free_seg(struct rte_memseg *ms)
{
	return eal_memalloc_free_seg_bulk(&ms, 1);
}

/* One run of segments that the primary has and this process has not, or the other way. */
static int
sync_chunk(struct rte_memseg_list *primary_msl,
		struct rte_memseg_list *local_msl, struct hugepage_info *hi,
		unsigned int msl_idx, bool used, int start, int end)
{
	struct rte_fbarray *l_arr, *p_arr;
	int i, ret, chunk_len, diff_len;

	l_arr = &local_msl->memseg_arr;
	p_arr = &primary_msl->memseg_arr;
	chunk_len = end - start;

	/* find how many contiguous pages we can map/unmap for this chunk */
	diff_len = used ?
			rte_fbarray_find_contig_free(l_arr, start) :
			rte_fbarray_find_contig_used(l_arr, start);
	/* has to be at least one page */
	if (diff_len < 1)
		return -1;
	diff_len = RTE_MIN(chunk_len, diff_len);

	/* The application hears of memory going before it goes. */
	if (!used) {
		struct rte_memseg *ms = rte_fbarray_get(l_arr, start);

		eal_memalloc_mem_event_notify(RTE_MEM_EVENT_FREE, ms->addr,
				(size_t)primary_msl->page_sz * diff_len);
	}

	for (i = 0; i < diff_len; i++) {
		struct rte_memseg *p_ms, *l_ms;
		int seg_idx = start + i;

		l_ms = rte_fbarray_get(l_arr, seg_idx);
		p_ms = rte_fbarray_get(p_arr, seg_idx);
		if (l_ms == NULL || p_ms == NULL)
			return -1;
		if (used) {
			ret = alloc_seg(l_ms, p_ms->addr, p_ms->socket_id, hi,
					msl_idx, seg_idx);
			if (ret < 0)
				return -1;
			rte_fbarray_set_used(l_arr, seg_idx);
		} else {
			ret = free_seg(l_ms, msl_idx, seg_idx);
			rte_fbarray_set_free(l_arr, seg_idx);
			if (ret < 0)
				return -1;
		}
	}

	/* And of memory that has come once it is there. */
	if (used) {
		struct rte_memseg *ms = rte_fbarray_get(l_arr, start);

		eal_memalloc_mem_event_notify(RTE_MEM_EVENT_ALLOC, ms->addr,
				(size_t)primary_msl->page_sz * diff_len);
	}

	/* calculate how much we can advance until next chunk */
	diff_len = used ?
			rte_fbarray_find_contig_used(l_arr, start) :
			rte_fbarray_find_contig_free(l_arr, start);
	return RTE_MIN(chunk_len, diff_len);
}

/*
 * Two passes over a list, as on Linux: first everything the primary has
 * allocated is mapped here, then everything it has freed is unmapped.
 */
static int
sync_status(struct rte_memseg_list *primary_msl,
		struct rte_memseg_list *local_msl, struct hugepage_info *hi,
		unsigned int msl_idx, bool used)
{
	struct rte_fbarray *l_arr, *p_arr;
	int p_idx, l_chunk_len, p_chunk_len, ret;
	int start, end;

	l_arr = &local_msl->memseg_arr;
	p_arr = &primary_msl->memseg_arr;

	p_idx = used ? rte_fbarray_find_next_used(p_arr, 0) :
		       rte_fbarray_find_next_free(p_arr, 0);
	while (p_idx >= 0) {
		int next;

		if (used) {
			p_chunk_len = rte_fbarray_find_contig_used(p_arr, p_idx);
			l_chunk_len = rte_fbarray_find_contig_used(l_arr, p_idx);
		} else {
			p_chunk_len = rte_fbarray_find_contig_free(p_arr, p_idx);
			l_chunk_len = rte_fbarray_find_contig_free(l_arr, p_idx);
		}
		next = p_idx + p_chunk_len;
		if (l_chunk_len < p_chunk_len) {
			start = p_idx + l_chunk_len;
			end = p_idx + p_chunk_len;
			do {
				ret = sync_chunk(primary_msl, local_msl, hi,
						msl_idx, used, start, end);
				start += ret;
			} while (start < end && ret >= 0);
			if (ret < 0)
				return -1;
		}
		p_idx = used ? rte_fbarray_find_next_used(p_arr, next) :
			       rte_fbarray_find_next_free(p_arr, next);
	}
	return 0;
}

static int
sync_walk(const struct rte_memseg_list *msl, void *arg __rte_unused)
{
	struct rte_mem_config *mcfg = rte_eal_get_configuration()->mem_config;
	struct rte_memseg_list *primary_msl, *local_msl;
	struct hugepage_info *hi = NULL;
	struct internal_config *internal_conf =
		eal_get_internal_configuration();
	unsigned int i;
	int msl_idx;

	if (msl->external)
		return 0;

	msl_idx = msl - mcfg->memsegs;
	primary_msl = &mcfg->memsegs[msl_idx];
	local_msl = &local_memsegs[msl_idx];

	for (i = 0; i < RTE_DIM(internal_conf->hugepage_info); i++) {
		if (primary_msl->page_sz ==
				internal_conf->hugepage_info[i].hugepage_sz) {
			hi = &internal_conf->hugepage_info[i];
			break;
		}
	}
	if (hi == NULL) {
		EAL_LOG(ERR, "Can't find relevant hugepage_info entry");
		return -1;
	}
	if (local_msl->version == primary_msl->version)
		return 0;
	if (sync_status(primary_msl, local_msl, hi, msl_idx, true) < 0 ||
	    sync_status(primary_msl, local_msl, hi, msl_idx, false) < 0)
		return -1;
	local_msl->version = primary_msl->version;
	return 0;
}

int
eal_memalloc_sync_with_primary(void)
{
	/* nothing to be done in primary */
	if (rte_eal_process_type() == RTE_PROC_PRIMARY)
		return 0;

	/* memalloc is locked, so it's safe to call thread-unsafe version */
	if (rte_memseg_list_walk_thread_unsafe(sync_walk, NULL))
		return -1;
	return 0;
}

static int
secondary_msl_create_walk(const struct rte_memseg_list *msl,
		void *arg __rte_unused)
{
	struct rte_mem_config *mcfg = rte_eal_get_configuration()->mem_config;
	struct rte_memseg_list *primary_msl, *local_msl;
	char name[RTE_FBARRAY_NAME_LEN];
	int msl_idx, ret;

	if (msl->external)
		return 0;

	msl_idx = msl - mcfg->memsegs;
	primary_msl = &mcfg->memsegs[msl_idx];
	local_msl = &local_memsegs[msl_idx];

	/* One for each secondary: the process and the time tell them apart. */
	ret = snprintf(name, sizeof(name), "%s_%d_%"PRIx64,
		primary_msl->memseg_arr.name, (int)getpid(),
		rte_get_tsc_cycles());
	if (ret >= (int)sizeof(name)) {
		EAL_LOG(ERR, "fbarray name for a local memory map is too long");
		return -1;
	}
	ret = rte_fbarray_init(&local_msl->memseg_arr, name,
		primary_msl->memseg_arr.len,
		primary_msl->memseg_arr.elt_sz);
	if (ret < 0) {
		EAL_LOG(ERR, "Cannot initialize local memory map");
		return -1;
	}
	local_msl->base_va = primary_msl->base_va;
	local_msl->len = primary_msl->len;
	return 0;
}

static int
secondary_msl_destroy_walk(const struct rte_memseg_list *msl,
		void *arg __rte_unused)
{
	struct rte_mem_config *mcfg = rte_eal_get_configuration()->mem_config;
	struct rte_memseg_list *local_msl;
	int msl_idx;

	if (msl->external)
		return 0;

	msl_idx = msl - mcfg->memsegs;
	local_msl = &local_memsegs[msl_idx];
	if (local_msl->base_va == NULL)
		return 0;
	if (rte_fbarray_destroy(&local_msl->memseg_arr) < 0) {
		EAL_LOG(ERR, "Cannot destroy local memory map");
		return -1;
	}
	local_msl->base_va = NULL;
	local_msl->len = 0;
	return 0;
}

/* The primary's segments stop having names; the memory lasts while mapped. */
static int
unlink_walk(const struct rte_memseg_list *msl, void *arg)
{
	struct rte_mem_config *mcfg = rte_eal_get_configuration()->mem_config;
	const bool every = arg != NULL;
	int msl_idx = msl - mcfg->memsegs;
	char name[32];
	int i;

	if (msl->external)
		return 0;
	if (every) {
		/* Before the first allocation: what an earlier process left. */
		for (i = 0; i < (int)msl->memseg_arr.len; i++) {
			segment_name(name, sizeof(name), msl_idx, i);
			shm_unlink(name);
		}
		return 0;
	}
	i = rte_fbarray_find_next_used(&mcfg->memsegs[msl_idx].memseg_arr, 0);
	while (i >= 0) {
		segment_name(name, sizeof(name), msl_idx, i);
		shm_unlink(name);
		i = rte_fbarray_find_next_used(
				&mcfg->memsegs[msl_idx].memseg_arr, i + 1);
	}
	return 0;
}

int
eal_memalloc_cleanup(void)
{
	if (rte_eal_process_type() == RTE_PROC_PRIMARY) {
		if (segments_shared())
			rte_memseg_list_walk_thread_unsafe(unlink_walk, NULL);
		return 0;
	}
	if (rte_memseg_list_walk_thread_unsafe(secondary_msl_destroy_walk,
			NULL))
		return -1;
	return 0;
}

int
eal_memalloc_init(void)
{
	static int every;

	if (segments_shared() && segment_prefix_init() < 0)
		return -1;
	if (rte_eal_process_type() == RTE_PROC_SECONDARY) {
		/* memory_hotplug_lock is held during initialization */
		if (rte_memseg_list_walk_thread_unsafe(
				secondary_msl_create_walk, NULL) < 0)
			return -1;
		return 0;
	}
	if (segments_shared())
		rte_memseg_list_walk_thread_unsafe(unlink_walk, &every);
	return 0;
}
