/* SPDX-License-Identifier: BSD-3-Clause */

/*
 * Ordered start-up functions on macOS.
 *
 * RTE_INIT_PRIO() records each function and its priority in a section of the
 * image it is linked into. Before main(), every image already loaded is
 * searched for that section and its functions are run, lowest priority
 * number first and otherwise in link order. The same ordering applies to
 * a plugin and its dependencies loaded together by dlopen().
 */

#include <stdbool.h>
#include <stdint.h>

#include <mach-o/dyld.h>
#include <mach-o/getsect.h>

#include <rte_common.h>

struct darwin_init_image {
	const struct darwin_init_image *next;
	struct rte_darwin_init *entry;
	unsigned long count;
	unsigned long first_priority;
};

/*
 * The writable section belongs to this mapping, even if dyld reuses an
 * address after dlclose(). Priority zero is reserved for claimed images.
 */
static bool
darwin_init_find(const struct mach_header *header, struct darwin_init_image *image)
{
	unsigned long size = 0;

	if (header == NULL || header->magic != MH_MAGIC_64)
		return false;
	image->entry = (struct rte_darwin_init *)(void *)getsectiondata(
			(const struct mach_header_64 *)(const void *)header,
			RTE_DARWIN_INIT_SEGMENT, RTE_DARWIN_INIT_SECTION, &size);
	image->count = size / sizeof(*image->entry);
	if (image->entry == NULL || image->count == 0)
		return false;
	image->first_priority = image->entry[0].priority;
	return image->first_priority != 0;
}

/*
 * Run the functions of some images, lowest priority number first. Within a
 * priority the last image goes first: the system lists an image before the
 * libraries it depends on, and those have to start before it does.
 */
static void
darwin_init_run(const struct darwin_init_image *images)
{
	const struct darwin_init_image *image;
	unsigned long priority = 0, next, i;

	for (;;) {
		next = UINT64_MAX;
		for (image = images; image != NULL; image = image->next) {
			const struct rte_darwin_init *entry = image->entry;

			for (i = 0; i < image->count; i++) {
				unsigned long prio = i == 0 ? image->first_priority :
						entry[i].priority;

				if (prio == priority) {
					if (entry[i].func != NULL)
						entry[i].func();
				} else if (prio > priority && prio < next) {
					next = prio;
				}
			}
		}
		if (next == UINT64_MAX)
			break;
		priority = next;
	}
}

/*
 * dyld can announce a plugin before its newly loaded dependencies. Collect
 * the whole group before calling any function, just as at process start.
 * Only walk the image list at startup or inside dyld's load notification,
 * where dyld serializes dlopen and dlclose. Keep a stack block for each
 * 32 pending DPDK images, independent of the number of other libraries.
 */
static void
darwin_init_pending(uint32_t i, uint32_t loaded, const struct darwin_init_image *pending)
{
	struct darwin_init_image images[32];
	unsigned int count = 0;

	for (; i < loaded; i++) {
		struct darwin_init_image *image = &images[count];

		if (!darwin_init_find(_dyld_get_image_header(i), image))
			continue;
		/* Claim the batch before an initializer can itself call dlopen(). */
		image->entry[0].priority = 0;
		image->next = pending;
		pending = image;
		if (++count == RTE_DIM(images)) {
			darwin_init_pending(i + 1, loaded, pending);
			return;
		}
	}
	darwin_init_run(pending);
}

static void
darwin_init_added(const struct mach_header *header, intptr_t slide)
{
	struct darwin_init_image image;

	RTE_SET_USED(slide);
	if (!darwin_init_find(header, &image))
		return;
	darwin_init_pending(0, _dyld_image_count(), NULL);
}

static void __attribute__((constructor, used))
darwin_init_start(void)
{
	darwin_init_pending(0, _dyld_image_count(), NULL);
	/* The callback also runs for images already loaded at registration. */
	_dyld_register_func_for_add_image(darwin_init_added);
}
