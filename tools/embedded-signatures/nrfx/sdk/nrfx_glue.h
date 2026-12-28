/* SPDX-License-Identifier: Apache-2.0 */
/* nrfx glue in the manner of Nordic's nRF5 SDK: interrupts through CMSIS's inline functions, critical sections and
 * error handling through functions of the program. */
#ifndef NRFX_GLUE_H__
#define NRFX_GLUE_H__

#include "../common.h"

extern void app_util_critical_region_enter(uint8_t *p_nested);
extern void app_util_critical_region_exit(uint8_t nested);

#define NRFX_IRQ_PRIORITY_SET(irq_number, priority) NVIC_SetPriority((IRQn_Type)(irq_number), priority)
#define NRFX_IRQ_ENABLE(irq_number) NVIC_EnableIRQ((IRQn_Type)(irq_number))
#define NRFX_IRQ_IS_ENABLED(irq_number) (NVIC_GetEnableIRQ((IRQn_Type)(irq_number)) != 0)
#define NRFX_IRQ_DISABLE(irq_number) NVIC_DisableIRQ((IRQn_Type)(irq_number))
#define NRFX_IRQ_PENDING_SET(irq_number) NVIC_SetPendingIRQ((IRQn_Type)(irq_number))
#define NRFX_IRQ_PENDING_CLEAR(irq_number) NVIC_ClearPendingIRQ((IRQn_Type)(irq_number))
#define NRFX_IRQ_IS_PENDING(irq_number) (NVIC_GetPendingIRQ((IRQn_Type)(irq_number)) == 1)

#define NRFX_CRITICAL_SECTION_ENTER() \
    {                                 \
        uint8_t nested_ = 0;          \
        app_util_critical_region_enter(&nested_);
#define NRFX_CRITICAL_SECTION_EXIT()        \
        app_util_critical_region_exit(nested_); \
    }

#define NRFX_DELAY_US(us_time) nrfx_coredep_delay_us(us_time)

#endif
