/* SPDX-License-Identifier: Apache-2.0 */
/* Owned development firmware for the embedded signature set, written as a CubeMX project is: the CMSIS-RTOS2 API over
 * FreeRTOS, statically and dynamically allocated objects, newlib for text. It shares nothing with the other dev program
 * or the held-out fixture's, and no library signature may name its own code. It is never run. */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "cmsis_os2.h"
#include "FreeRTOS.h"

#define FLAG_FRAME 0x01u
#define FLAG_STOP 0x02u

struct frame {
    uint32_t sequence;
    uint8_t channel;
    uint8_t length;
    uint8_t bytes[18];
};

uint32_t SystemCoreClock = 64000000;

static osThreadId_t reader, writer;
static osMessageQueueId_t frames;
static osMutexId_t bus;
static osSemaphoreId_t slots;
static osEventFlagsId_t state;
static osTimerId_t watchdog;
static osMemoryPoolId_t buffers;
static uint32_t writer_stack[256];
static StaticTask_t writer_task;
static volatile uint32_t received, dropped;

uint16_t link_checksum(const uint8_t *bytes, unsigned length)
{
    uint16_t sum = 0x1d0f;
    while (length--) {
        sum = (uint16_t)((sum >> 5) | (sum << 11));
        sum ^= *bytes++;
    }
    return sum;
}

static int link_encode(char *text, size_t size, const struct frame *frame)
{
    int used = snprintf(text, size, "#%lu/%u:", (unsigned long)frame->sequence, frame->channel);
    for (unsigned i = 0; i < frame->length && used + 3 < (int)size; i++) {
        used += snprintf(text + used, size - (size_t)used, "%02x", frame->bytes[i]);
    }
    return used;
}

void EXTI0_IRQHandler(void)
{
    struct frame frame = {.sequence = received, .channel = 1, .length = 4};
    memcpy(frame.bytes, (const void *)&received, 4);
    if (osMessageQueuePut(frames, &frame, 0, 0) != osOK) {
        dropped++;
    }
    osThreadFlagsSet(reader, FLAG_FRAME);
}

static void read_frames(void *argument)
{
    (void)argument;
    for (;;) {
        uint32_t flags = osThreadFlagsWait(FLAG_FRAME | FLAG_STOP, osFlagsWaitAny, 250);
        if (flags & osFlagsError) {
            continue;
        }
        if (flags & FLAG_STOP) {
            osThreadExit();
        }
        struct frame *copy = osMemoryPoolAlloc(buffers, 10);
        if (copy && osMessageQueueGet(frames, copy, NULL, 0) == osOK) {
            received += link_checksum(copy->bytes, copy->length) != 0;
            osSemaphoreRelease(slots);
        }
        osMemoryPoolFree(buffers, copy);
        osEventFlagsSet(state, 1u << (received & 7));
    }
}

static void write_frames(void *argument)
{
    char text[64];
    struct frame next = {.channel = (uint8_t)(uintptr_t)argument, .length = 8};
    for (;;) {
        osSemaphoreAcquire(slots, osWaitForever);
        osMutexAcquire(bus, osWaitForever);
        next.sequence = osKernelGetTickCount();
        if (link_encode(text, sizeof text, &next) > 0) {
            puts(text);
        }
        osMutexRelease(bus);
        osEventFlagsWait(state, 0xff, osFlagsWaitAll | osFlagsNoClear, 100);
        osDelayUntil(next.sequence + 50);
        if (dropped > 100) {
            osThreadSuspend(reader);
            osThreadSetPriority(osThreadGetId(), osPriorityLow);
            osThreadResume(reader);
        }
    }
}

static void starved(void *argument)
{
    (void)argument;
    if (osThreadGetStackSpace(reader) < 32 || osMessageQueueGetSpace(frames) == 0) {
        osThreadTerminate(reader);
        abort();
    }
    osTimerStart(watchdog, 1000);
}

int main(void)
{
    static const osThreadAttr_t writer_attributes = {
        .name = "writer",
        .cb_mem = &writer_task,
        .cb_size = sizeof writer_task,
        .stack_mem = writer_stack,
        .stack_size = sizeof writer_stack,
        .priority = osPriorityAboveNormal,
    };
    static const osThreadAttr_t reader_attributes = {.name = "reader", .stack_size = 768, .priority = osPriorityHigh};
    static const osMutexAttr_t bus_attributes = {.name = "bus", .attr_bits = osMutexRecursive | osMutexPrioInherit};
    osKernelInitialize();
    bus = osMutexNew(&bus_attributes);
    slots = osSemaphoreNew(4, 2, NULL);
    state = osEventFlagsNew(NULL);
    frames = osMessageQueueNew(8, sizeof(struct frame), NULL);
    buffers = osMemoryPoolNew(4, sizeof(struct frame), NULL);
    watchdog = osTimerNew(starved, osTimerPeriodic, NULL, NULL);
    reader = osThreadNew(read_frames, NULL, &reader_attributes);
    writer = osThreadNew(write_frames, (void *)3, &writer_attributes);
    if (osKernelGetState() == osKernelReady) {
        osKernelStart();
    }
    for (;;) {
    }
}
