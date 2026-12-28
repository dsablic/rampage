/* SPDX-License-Identifier: Apache-2.0 */
/* nrfx glue in the manner of an RTOS port such as Zephyr's: the kernel sets interrupt priorities itself, enables
 * interrupts through functions of its own, and masks them inline for critical sections. */
#ifndef NRFX_GLUE_H__
#define NRFX_GLUE_H__

#include "../common.h"

extern void arch_irq_enable(unsigned int irq);
extern void arch_irq_disable(unsigned int irq);
extern int arch_irq_is_enabled(unsigned int irq);
extern void k_busy_wait(uint32_t microseconds);

#define NRFX_IRQ_PRIORITY_SET(irq_number, priority) ((void)(priority))
#define NRFX_IRQ_ENABLE(irq_number) arch_irq_enable(irq_number)
#define NRFX_IRQ_IS_ENABLED(irq_number) arch_irq_is_enabled(irq_number)
#define NRFX_IRQ_DISABLE(irq_number) arch_irq_disable(irq_number)
#define NRFX_IRQ_PENDING_SET(irq_number) NVIC_SetPendingIRQ((IRQn_Type)(irq_number))
#define NRFX_IRQ_PENDING_CLEAR(irq_number) NVIC_ClearPendingIRQ((IRQn_Type)(irq_number))
#define NRFX_IRQ_IS_PENDING(irq_number) (NVIC_GetPendingIRQ((IRQn_Type)(irq_number)) == 1)

__STATIC_FORCEINLINE uint32_t embsig_irq_lock(void)
{
#if defined(__ARM_ARCH_6M__)
    uint32_t key = __get_PRIMASK();
    __disable_irq();
#else
    uint32_t key = __get_BASEPRI();
    __set_BASEPRI_MAX(1U << (8U - __NVIC_PRIO_BITS));
    __ISB();
#endif
    return key;
}

__STATIC_FORCEINLINE void embsig_irq_unlock(uint32_t key)
{
#if defined(__ARM_ARCH_6M__)
    if (key == 0) {
        __enable_irq();
    }
#else
    __set_BASEPRI(key);
#endif
    __ISB();
}

#define NRFX_CRITICAL_SECTION_ENTER() \
    {                                 \
        uint32_t key_ = embsig_irq_lock();
#define NRFX_CRITICAL_SECTION_EXIT() \
        embsig_irq_unlock(key_);     \
    }

#define NRFX_DELAY_US(us_time) k_busy_wait(us_time)

#endif
