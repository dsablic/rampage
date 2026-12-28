/* SPDX-License-Identifier: Apache-2.0 */
/* What picolibc leaves to the platform, for the development firmware linked with it: the standard streams, the heap,
 * the thread pointer and the end of the program. It is never run. */
#include <stdint.h>
#include <stdio.h>
#include <sys/types.h>
#include <unistd.h>

static volatile uint32_t platform_data;

static int platform_put(char byte, FILE *stream)
{
    (void)stream;
    platform_data = (uint8_t)byte;
    return byte;
}

static int platform_get(FILE *stream)
{
    (void)stream;
    return (int)(platform_data & 0xff);
}

static FILE platform_stream = FDEV_SETUP_STREAM(platform_put, platform_get, NULL, _FDEV_SETUP_RW);
FILE *const stdin = &platform_stream;
FILE *const stdout = &platform_stream;
FILE *const stderr = &platform_stream;

static uint64_t platform_thread[16];

/* Called by compiled code, which expects every register but r0 kept. */
__attribute__((naked)) void __aeabi_read_tp(void)
{
    __asm__ volatile("push {r1, lr}\n ldr r0, =%c0\n pop {r1, pc}\n .ltorg" ::"i"(platform_thread));
}

void *sbrk(ptrdiff_t by)
{
    extern char _end;
    static char *top;
    if (!top) {
        top = &_end;
    }
    char *old = top;
    top += by;
    return old;
}

void _exit(int status)
{
    platform_data = (uint32_t)status;
    for (;;) {
    }
}
