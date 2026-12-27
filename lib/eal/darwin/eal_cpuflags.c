/* SPDX-License-Identifier: BSD-3-Clause */

#include <stdint.h>
#include <string.h>
#include <sys/types.h>
#include <sys/sysctl.h>

#include <rte_common.h>
#include <rte_cpuflags.h>
#include <eal_export.h>

/*
 * macOS has no auxiliary vector. The architecture code asks for the words
 * Linux keeps there, so they are put together from what sysctl reports, bit
 * for bit as Linux numbers them on this architecture.
 */
#define DARWIN_AT_PLATFORM 15
#define DARWIN_AT_HWCAP 16
#define DARWIN_AT_HWCAP2 26

#if defined(RTE_ARCH_ARM64)
static bool
darwin_has(const char *name)
{
	int value = 0;
	size_t size = sizeof(value);

	return sysctlbyname(name, &value, &size, NULL, 0) == 0 && value != 0;
}
#endif

RTE_EXPORT_SYMBOL(rte_cpu_getauxval)
unsigned long
rte_cpu_getauxval(unsigned long type)
{
	unsigned long word = 0;

#if defined(RTE_ARCH_ARM64)
	if (type == DARWIN_AT_HWCAP) {
		/* every Apple Silicon processor has these two */
		word |= 1UL << 0;	/* FP */
		word |= 1UL << 1;	/* NEON */
		if (darwin_has("hw.optional.arm.FEAT_AES"))
			word |= 1UL << 3;
		if (darwin_has("hw.optional.arm.FEAT_PMULL"))
			word |= 1UL << 4;
		if (darwin_has("hw.optional.arm.FEAT_SHA1"))
			word |= 1UL << 5;
		if (darwin_has("hw.optional.arm.FEAT_SHA256"))
			word |= 1UL << 6;
		if (darwin_has("hw.optional.arm.FEAT_CRC32") ||
				darwin_has("hw.optional.armv8_crc32"))
			word |= 1UL << 7;
		if (darwin_has("hw.optional.arm.FEAT_LSE"))
			word |= 1UL << 8;	/* ATOMICS */
	} else if (type == DARWIN_AT_HWCAP2) {
		if (darwin_has("hw.optional.arm.FEAT_FlagM2"))
			word |= 1UL << 7;
		if (darwin_has("hw.optional.arm.FEAT_FRINTTS"))
			word |= 1UL << 8;
		if (darwin_has("hw.optional.arm.FEAT_WFxT"))
			word |= 1UL << 31;
	}
#else
	RTE_SET_USED(type);
#endif
	return word;
}

RTE_EXPORT_SYMBOL(rte_cpu_strcmp_auxval)
int
rte_cpu_strcmp_auxval(unsigned long type, const char *str)
{
#if defined(RTE_ARCH_ARM64)
	if (type == DARWIN_AT_PLATFORM && str != NULL)
		return strcmp(str, "aarch64");
#else
	RTE_SET_USED(type);
	RTE_SET_USED(str);
#endif
	return -1;
}
