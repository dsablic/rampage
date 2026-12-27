/* SPDX-License-Identifier: Apache-2.0 */
/* A device header without a device: what the CMSIS-RTOS2 wrapper needs of one (interrupt numbers of the core's own
 * exceptions and the CMSIS core header). */
#ifndef EMBSIG_DEVICE_H
#define EMBSIG_DEVICE_H

typedef enum {
    NonMaskableInt_IRQn = -14,
    SVCall_IRQn = -5,
    PendSV_IRQn = -2,
    SysTick_IRQn = -1,
    Device0_IRQn = 0,
} IRQn_Type;

#define __NVIC_PRIO_BITS EMBSIG_PRIO_BITS
#define __Vendor_SysTickConfig 0
#define __MPU_PRESENT 1
#if defined(__ARM_ARCH_8M_MAIN__)
#define __CM33_REV 0x0004
#define __FPU_PRESENT 1
#define __VTOR_PRESENT 1
#define __DSP_PRESENT 1
#include "core_cm33.h"
#elif defined(__ARM_ARCH_6M__)
#define __CM0_REV 0x0000
#include "core_cm0.h"
#elif defined(__ARM_ARCH_7M__)
#define __CM3_REV 0x0200
#include "core_cm3.h"
#elif defined(__ARM_FP) && (__ARM_FP & 8)
#define __CM7_REV 0x0101
#define __FPU_PRESENT 1
#define __ICACHE_PRESENT 1
#define __DCACHE_PRESENT 1
#include "core_cm7.h"
#else
#define __CM4_REV 0x0001
#define __FPU_PRESENT 1
#include "core_cm4.h"
#endif

#endif
