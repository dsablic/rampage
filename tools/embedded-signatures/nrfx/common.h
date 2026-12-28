/* SPDX-License-Identifier: Apache-2.0 */
/* The part of nrfx's glue (what a project must supply to the drivers) that every configuration here shares. */
#ifndef EMBSIG_NRFX_COMMON_H
#define EMBSIG_NRFX_COMMON_H

#include <soc/nrfx_atomic.h>
#include <soc/nrfx_coredep.h>

/* Release builds check neither. */
#define NRFX_ASSERT(expression)
#define NRFX_STATIC_ASSERT(expression) _Static_assert(expression, "nrfx")

#define NRFX_DELAY_DWT_BASED 0

#define nrfx_atomic_t nrfx_atomic_u32_t
#define NRFX_ATOMIC_FETCH_STORE(p_data, value) nrfx_atomic_u32_fetch_store(p_data, value)
#define NRFX_ATOMIC_FETCH_OR(p_data, value) nrfx_atomic_u32_fetch_or(p_data, value)
#define NRFX_ATOMIC_FETCH_AND(p_data, value) nrfx_atomic_u32_fetch_and(p_data, value)
#define NRFX_ATOMIC_FETCH_XOR(p_data, value) nrfx_atomic_u32_fetch_xor(p_data, value)
#define NRFX_ATOMIC_FETCH_ADD(p_data, value) nrfx_atomic_u32_fetch_add(p_data, value)
#define NRFX_ATOMIC_FETCH_SUB(p_data, value) nrfx_atomic_u32_fetch_sub(p_data, value)
#define NRFX_ATOMIC_CAS(p_data, old_value, new_value) __sync_bool_compare_and_swap(p_data, old_value, new_value)
#define NRFX_CLZ(value) __builtin_clz(value)
#define NRFX_CTZ(value) __builtin_ctz(value)

#define NRFX_CUSTOM_ERROR_CODES 0
#define NRFX_EVENT_READBACK_ENABLED 1

#define NRFX_DPPI_CHANNELS_USED 0
#define NRFX_DPPI_GROUPS_USED 0
#define NRFX_PPI_CHANNELS_USED 0
#define NRFX_PPI_GROUPS_USED 0
#define NRFX_GPIOTE_CHANNELS_USED 0
#define NRFX_EGUS_USED 0
/* nrfx 1.x only. */
#define NRFX_SWI_USED 0
#define NRFX_TIMERS_USED 0

#endif
