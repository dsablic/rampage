/* SPDX-License-Identifier: Apache-2.0 */
/* Owned development firmware for the embedded signature set, written as a Raspberry Pi Pico project is: the SDK's
 * drivers, timers, second core and floating point from the boot ROM or the coprocessor. It is built with an SDK release
 * training does not use, and no library signature may name its own code. It is never run. */
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "hardware/adc.h"
#include "hardware/clocks.h"
#include "hardware/dma.h"
#include "hardware/flash.h"
#include "hardware/i2c.h"
#include "hardware/pio.h"
#include "hardware/pwm.h"
#include "hardware/spi.h"
#include "hardware/watchdog.h"
#include "pico/multicore.h"
#include "pico/stdlib.h"
#include "pico/unique_id.h"
#include "pico/util/queue.h"

struct reading {
    uint32_t when;
    uint16_t raw[4];
    float level;
};

static queue_t readings;
static mutex_t output;
static critical_section_t counters;
static volatile uint32_t overruns;
static struct reading window[32];

float meter_level(const uint16_t *raw, unsigned count)
{
    float sum = 0;
    for (unsigned i = 0; i < count; i++) {
        float volts = (float)raw[i] * 3.3f / 4095.0f;
        sum += volts * volts;
    }
    return 20.0f * log10f(sqrtf(sum / (float)count) + 1e-6f);
}

double meter_trend(const struct reading *history, unsigned count)
{
    double sx = 0, sy = 0, sxy = 0, sxx = 0;
    for (unsigned i = 0; i < count; i++) {
        double x = history[i].when / 1e6, y = history[i].level;
        sx += x;
        sy += y;
        sxy += x * y;
        sxx += x * x;
    }
    double spread = count * sxx - sx * sx;
    return fabs(spread) < 1e-12 ? 0 : (count * sxy - sx * sy) / spread;
}

static bool sample(repeating_timer_t *timer)
{
    struct reading next = {.when = time_us_32()};
    for (unsigned i = 0; i < 4; i++) {
        adc_select_input(i & 3);
        next.raw[i] = adc_read();
    }
    if (!queue_try_add(&readings, &next)) {
        critical_section_enter_blocking(&counters);
        overruns++;
        critical_section_exit(&counters);
    }
    return *(volatile bool *)timer->user_data;
}

static void button(uint gpio, uint32_t events)
{
    if (events & GPIO_IRQ_EDGE_FALL) {
        multicore_fifo_push_timeout_us(gpio, 100);
    }
}

static void report(void)
{
    unsigned used = 0;
    multicore_lockout_victim_init();
    for (;;) {
        struct reading next;
        queue_remove_blocking(&readings, &next);
        next.level = meter_level(next.raw, 4);
        window[used++ % 32] = next;
        mutex_enter_blocking(&output);
        printf("%lu %.2f dB, trend %.4f\n", (unsigned long)next.when, next.level, meter_trend(window, 32));
        mutex_exit(&output);
        if (multicore_fifo_rvalid()) {
            printf("button %lu\n", (unsigned long)multicore_fifo_pop_blocking());
        }
    }
}

static void store(const uint8_t *page)
{
    uint32_t state = save_and_disable_interrupts();
    flash_range_erase(0x1f0000, FLASH_SECTOR_SIZE);
    flash_range_program(0x1f0000, page, FLASH_PAGE_SIZE);
    restore_interrupts(state);
}

int main(void)
{
    static volatile bool running = true;
    static uint8_t page[FLASH_PAGE_SIZE];
    char board[2 * PICO_UNIQUE_BOARD_ID_SIZE_BYTES + 1];
    repeating_timer_t timer;
    stdio_init_all();
    set_sys_clock_khz(120000, true);
    pico_get_unique_board_id_string(board, sizeof board);
    queue_init(&readings, sizeof(struct reading), 16);
    mutex_init(&output);
    critical_section_init(&counters);
    adc_init();
    adc_gpio_init(26);
    spi_init(spi0, 8 * 1000 * 1000);
    i2c_init(i2c1, 400 * 1000);
    gpio_set_function(18, GPIO_FUNC_SPI);
    gpio_init(15);
    gpio_pull_up(15);
    gpio_set_irq_enabled_with_callback(15, GPIO_IRQ_EDGE_FALL, true, button);
    int channel = dma_claim_unused_channel(true);
    dma_channel_config config = dma_channel_get_default_config(channel);
    dma_channel_configure(channel, &config, page, window, sizeof page / 4, true);
    dma_channel_wait_for_finish_blocking(channel);
    uint slice = pwm_gpio_to_slice_num(25);
    pwm_set_wrap(slice, 999);
    pio_sm_claim(pio0, 1);
    multicore_launch_core1(report);
    add_repeating_timer_ms(-10, sample, (void *)&running, &timer);
    watchdog_enable(2000, true);
    for (;;) {
        uint8_t command[2] = {0x0f, (uint8_t)overruns}, reply[6];
        if (i2c_write_timeout_us(i2c1, 0x1d, command, 2, true, 1000) == 2) {
            i2c_read_blocking(i2c1, 0x1d, reply, sizeof reply, false);
            memcpy(page, reply, sizeof reply);
        }
        spi_write_blocking(spi0, page, 16);
        if (strtoul(board, NULL, 16) % 3 == 0 && overruns > 1000) {
            store(page);
        }
        pwm_set_gpio_level(25, (uint16_t)(500 * (1 + sinf((float)to_ms_since_boot(get_absolute_time()) / 300.0f))));
        watchdog_update();
        sleep_ms(50);
    }
}
