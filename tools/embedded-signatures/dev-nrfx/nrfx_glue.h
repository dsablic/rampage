/* SPDX-License-Identifier: Apache-2.0 */
/* The development firmware's nrfx glue, unlike both of training's (../nrfx): interrupts through CMSIS's inline
 * functions, critical sections by masking every interrupt, and a delay function of its own. */
#ifndef NRFX_GLUE_H__
#define NRFX_GLUE_H__

#include "../nrfx/common.h"

extern void board_delay_us(uint32_t microseconds);

#define NRFX_IRQ_PRIORITY_SET(irq_number, priority) NVIC_SetPriority((IRQn_Type)(irq_number), (priority) + 1)
#define NRFX_IRQ_ENABLE(irq_number)                      \
    do {                                                 \
        NVIC_ClearPendingIRQ((IRQn_Type)(irq_number));   \
        NVIC_EnableIRQ((IRQn_Type)(irq_number));         \
    } while (0)
#define NRFX_IRQ_IS_ENABLED(irq_number) (NVIC_GetEnableIRQ((IRQn_Type)(irq_number)) != 0)
#define NRFX_IRQ_DISABLE(irq_number) NVIC_DisableIRQ((IRQn_Type)(irq_number))
#define NRFX_IRQ_PENDING_SET(irq_number) NVIC_SetPendingIRQ((IRQn_Type)(irq_number))
#define NRFX_IRQ_PENDING_CLEAR(irq_number) NVIC_ClearPendingIRQ((IRQn_Type)(irq_number))
#define NRFX_IRQ_IS_PENDING(irq_number) (NVIC_GetPendingIRQ((IRQn_Type)(irq_number)) == 1)

#define NRFX_CRITICAL_SECTION_ENTER()        \
    {                                        \
        uint32_t masked_ = __get_PRIMASK(); \
        __disable_irq();
#define NRFX_CRITICAL_SECTION_EXIT() \
        __set_PRIMASK(masked_);      \
    }

#define NRFX_DELAY_US(us_time) board_delay_us(us_time)

#endif
