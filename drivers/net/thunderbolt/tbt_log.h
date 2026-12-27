/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright(c) 2026 Michael David
 */

#ifndef TBT_LOG_H
#define TBT_LOG_H

#include <rte_log.h>

extern int tbt_logtype;
#define RTE_LOGTYPE_TBT tbt_logtype

#define TBT_LOG(level, ...) \
	RTE_LOG_LINE(level, TBT, __VA_ARGS__)

#endif /* TBT_LOG_H */
