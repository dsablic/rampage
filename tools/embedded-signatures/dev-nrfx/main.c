/* SPDX-License-Identifier: Apache-2.0 */
/* Owned development firmware for the embedded signature set, written as a program over Nordic's nrfx drivers is: a
 * sensor logger with a serial port, two buses, the converter, timers, PWM, flash and the watchdog. It is built with
 * nrfx releases training does not use, and no library signature may name its own code. It is never run. */
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <nrfx.h>
#include <nrfx_clock.h>
#include <nrfx_gpiote.h>
#include <nrfx_nvmc.h>
#include <nrfx_rtc.h>
#include <nrfx_timer.h>
#include <nrfx_wdt.h>
#if defined(NRF51)
#include <nrfx_adc.h>
#include <nrfx_rng.h>
#include <nrfx_spi.h>
#include <nrfx_twi.h>
#include <nrfx_uart.h>
#else
#include <nrfx_pwm.h>
#include <nrfx_saadc.h>
#include <nrfx_spim.h>
#include <nrfx_twim.h>
#include <nrfx_uarte.h>
#endif
#if defined(TEMP_PRESENT)
#include <nrfx_temp.h>
#endif
#if defined(DPPI_PRESENT)
#include <nrfx_dppi.h>
#else
#include <nrfx_ppi.h>
#endif

/* The interrupts' names differ between chips. */
#if defined(NRF51)
#define SERIAL_IRQ UART0_IRQn
#define SENSOR_IRQ SPI0_TWI0_IRQn
#define MEMORY_IRQ SPI1_TWI1_IRQn
#define LEVEL_IRQ ADC_IRQn
#define PIN_IRQ GPIOTE_IRQn
#define CLOCK_IRQ POWER_CLOCK_IRQn
#define DOG_IRQ WDT_IRQn
#elif defined(NRF5340_XXAA_APPLICATION)
#define SERIAL_IRQ SERIAL0_IRQn
#define SENSOR_IRQ SERIAL1_IRQn
#define MEMORY_IRQ SERIAL2_IRQn
#define LEVEL_IRQ SAADC_IRQn
#define PIN_IRQ GPIOTE0_IRQn
#define CLOCK_IRQ CLOCK_POWER_IRQn
#define DOG_IRQ WDT0_IRQn
#else
#define SERIAL_IRQ UARTE0_UART0_IRQn
#define SENSOR_IRQ SPIM1_SPIS1_TWIM1_TWIS1_SPI1_TWI1_IRQn
#define MEMORY_IRQ SPIM2_SPIS2_SPI2_IRQn
#define LEVEL_IRQ SAADC_IRQn
#define PIN_IRQ GPIOTE_IRQn
#define CLOCK_IRQ POWER_CLOCK_IRQn
#define DOG_IRQ WDT_IRQn
#endif

#define SETTINGS_ADDRESS 0x0003f000u
#define SENSOR_ADDRESS 0x48
#define CHANNELS 2
#define WINDOW 16

struct settings {
    uint32_t magic;
    uint32_t period_ms;
    float gain[CHANNELS];
    char name[16];
};

struct reading {
    uint32_t tick;
    int16_t raw[CHANNELS];
    float level;
};

static struct settings settings;
static struct reading window[WINDOW];
static unsigned filled;
static volatile uint32_t ticks, presses, faults;
static volatile bool sent = true, moved, measured;
static uint8_t frame[96];
static uint8_t bus_buffer[32];
static int16_t levels[CHANNELS];

static const nrfx_timer_t sampler = NRFX_TIMER_INSTANCE(1);
static const nrfx_rtc_t calendar = NRFX_RTC_INSTANCE(0);
static const nrfx_wdt_t dog = NRFX_WDT_INSTANCE(0);
static nrfx_wdt_channel_id dog_channel;

void board_delay_us(uint32_t microseconds)
{
    for (volatile uint32_t left = microseconds * 16; left; left--) {
    }
}

static void check(nrfx_err_t result)
{
    if (result != NRFX_SUCCESS) {
        faults++;
    }
}

float window_level(const struct reading *readings, unsigned count)
{
    float sum = 0;
    for (unsigned i = 0; i < count; i++) {
        for (unsigned channel = 0; channel < CHANNELS; channel++) {
            float volts = settings.gain[channel] * (float)readings[i].raw[channel] * 0.6f / 1024.0f;
            sum += volts * volts;
        }
    }
    return 10.0f * log10f(sum / (float)(count * CHANNELS) + 1e-9f);
}

#if defined(NRF51)
static const nrfx_uart_t serial = NRFX_UART_INSTANCE(0);
static const nrfx_twi_t sensor = NRFX_TWI_INSTANCE(0);
static const nrfx_spi_t memory = NRFX_SPI_INSTANCE(1);

static void serial_event(nrfx_uart_event_t const *event, void *context)
{
    if (event->type == NRFX_UART_EVT_TX_DONE) {
        sent = true;
    } else if (event->type == NRFX_UART_EVT_ERROR) {
        faults++;
    }
}

static void sensor_event(nrfx_twi_evt_t const *event, void *context)
{
    moved = event->type == NRFX_TWI_EVT_DONE;
}

static void memory_event(nrfx_spi_evt_t const *event, void *context)
{
    *(volatile bool *)context = event->type == NRFX_SPI_EVENT_DONE;
}

static void level_event(nrfx_adc_evt_t const *event)
{
    if (event->type == NRFX_ADC_EVT_DONE) {
        measured = true;
    }
}

static void buses_open(void)
{
    static nrfx_adc_channel_t channel = NRFX_ADC_DEFAULT_CHANNEL(NRF_ADC_CONFIG_INPUT_2);
    static nrfx_adc_channel_t battery = NRFX_ADC_DEFAULT_CHANNEL(NRF_ADC_CONFIG_INPUT_3);
    nrfx_uart_config_t port = NRFX_UART_DEFAULT_CONFIG(9, 11);
    nrfx_twi_config_t wires = NRFX_TWI_DEFAULT_CONFIG(7, 30);
    nrfx_spi_config_t chain = NRFX_SPI_DEFAULT_CONFIG(25, 24, 23, 22);
    nrfx_adc_config_t converter = NRFX_ADC_DEFAULT_CONFIG;
    check(nrfx_uart_init(&serial, &port, serial_event));
    check(nrfx_twi_init(&sensor, &wires, sensor_event, NULL));
    nrfx_twi_enable(&sensor);
    check(nrfx_spi_init(&memory, &chain, memory_event, (void *)&moved));
    check(nrfx_adc_init(&converter, level_event));
    nrfx_adc_channel_enable(&channel);
    nrfx_adc_channel_enable(&battery);
}

static void serial_write(size_t length)
{
    sent = false;
    check(nrfx_uart_tx(&serial, frame, length));
}

static void sensor_read(uint8_t from, size_t length)
{
    bus_buffer[0] = from;
    nrfx_twi_xfer_desc_t transfer = NRFX_TWI_XFER_DESC_TXRX(SENSOR_ADDRESS, bus_buffer, 1, bus_buffer + 1, length);
    moved = false;
    check(nrfx_twi_xfer(&sensor, &transfer, 0));
}

static void memory_write(const void *data, size_t length)
{
    nrfx_spi_xfer_desc_t transfer = NRFX_SPI_XFER_TX(data, length);
    check(nrfx_spi_xfer(&memory, &transfer, 0));
}

static void levels_start(void)
{
    measured = false;
    check(nrfx_adc_buffer_convert((nrf_adc_value_t *)levels, CHANNELS));
    nrfx_adc_sample();
}
#else
static const nrfx_uarte_t serial = NRFX_UARTE_INSTANCE(0);
static const nrfx_twim_t sensor = NRFX_TWIM_INSTANCE(1);
static const nrfx_spim_t memory = NRFX_SPIM_INSTANCE(2);
static const nrfx_pwm_t lamp = NRFX_PWM_INSTANCE(0);

static void serial_event(nrfx_uarte_event_t const *event, void *context)
{
    if (event->type == NRFX_UARTE_EVT_TX_DONE) {
        sent = true;
    } else if (event->type == NRFX_UARTE_EVT_ERROR) {
        faults++;
    }
}

static void sensor_event(nrfx_twim_evt_t const *event, void *context)
{
    moved = event->type == NRFX_TWIM_EVT_DONE;
}

static void memory_event(nrfx_spim_evt_t const *event, void *context)
{
    *(volatile bool *)context = event->type == NRFX_SPIM_EVENT_DONE;
}

static void level_event(nrfx_saadc_evt_t const *event)
{
    if (event->type == NRFX_SAADC_EVT_DONE) {
        measured = true;
    } else if (event->type == NRFX_SAADC_EVT_LIMIT) {
        faults++;
    }
}

static void lamp_breathe(void)
{
    static nrf_pwm_values_common_t steps[32];
    for (unsigned i = 0; i < 32; i++) {
        steps[i] = (uint16_t)(500.0f - 500.0f * cosf((float)i * 0.19635f));
    }
    nrfx_pwm_config_t config = NRFX_PWM_DEFAULT_CONFIG(13, NRF_PWM_PIN_NOT_CONNECTED, NRF_PWM_PIN_NOT_CONNECTED,
                                                       NRF_PWM_PIN_NOT_CONNECTED);
    nrf_pwm_sequence_t sequence = {.values.p_common = steps, .length = 32, .repeats = 4, .end_delay = 0};
    check(nrfx_pwm_init(&lamp, &config, NULL, NULL));
    nrfx_pwm_simple_playback(&lamp, &sequence, 1, NRFX_PWM_FLAG_LOOP);
}

static void buses_open(void)
{
    nrfx_uarte_config_t port = NRFX_UARTE_DEFAULT_CONFIG(6, 8);
    nrfx_twim_config_t wires = NRFX_TWIM_DEFAULT_CONFIG(27, 26);
    nrfx_spim_config_t chain = NRFX_SPIM_DEFAULT_CONFIG(19, 20, 21, 17);
    nrfx_saadc_channel_t inputs[CHANNELS] = {NRFX_SAADC_DEFAULT_CHANNEL_SE(NRF_SAADC_INPUT_AIN1, 0),
                                             NRFX_SAADC_DEFAULT_CHANNEL_SE(NRF_SAADC_INPUT_AIN2, 1)};
    check(nrfx_uarte_init(&serial, &port, serial_event));
    check(nrfx_twim_init(&sensor, &wires, sensor_event, NULL));
    nrfx_twim_enable(&sensor);
    check(nrfx_spim_init(&memory, &chain, memory_event, (void *)&moved));
    check(nrfx_saadc_init(5));
    check(nrfx_saadc_offset_calibrate(NULL));
    check(nrfx_saadc_channels_config(inputs, CHANNELS));
    check(nrfx_saadc_simple_mode_set(3, NRF_SAADC_RESOLUTION_12BIT, NRF_SAADC_OVERSAMPLE_DISABLED, level_event));
    check(nrfx_saadc_limits_set(0, -100, 4000));
    lamp_breathe();
}

static void serial_write(size_t length)
{
    sent = false;
#if NRFX_RELEASE_VER_MAJOR >= 3
    check(nrfx_uarte_tx(&serial, frame, length, 0));
#else
    check(nrfx_uarte_tx(&serial, frame, length));
#endif
}

static void sensor_read(uint8_t from, size_t length)
{
    bus_buffer[0] = from;
    nrfx_twim_xfer_desc_t transfer = NRFX_TWIM_XFER_DESC_TXRX(SENSOR_ADDRESS, bus_buffer, 1, bus_buffer + 1, length);
    moved = false;
    check(nrfx_twim_xfer(&sensor, &transfer, 0));
}

static void memory_write(const void *data, size_t length)
{
    nrfx_spim_xfer_desc_t transfer = NRFX_SPIM_XFER_TX(data, length);
    check(nrfx_spim_xfer(&memory, &transfer, 0));
}

static void levels_start(void)
{
    measured = false;
    check(nrfx_saadc_buffer_set(levels, CHANNELS));
    check(nrfx_saadc_mode_trigger());
}
#endif

static void sampler_event(nrf_timer_event_t event, void *context)
{
    if (event == NRF_TIMER_EVENT_COMPARE0) {
        levels_start();
    }
}

static void calendar_event(nrfx_rtc_int_type_t type)
{
    if (type == NRFX_RTC_INT_TICK) {
        ticks++;
    }
}

static void clock_event(nrfx_clock_evt_type_t event)
{
    if (event == NRFX_CLOCK_EVT_LFCLK_STARTED) {
        nrfx_rtc_enable(&calendar);
    }
}

#if NRFX_RELEASE_VER_MAJOR >= 3
static void dog_event(nrf_wdt_event_t event, uint32_t requests, void *context)
#else
static void dog_event(void)
#endif
{
    faults |= 0x80000000u;
}

#if NRFX_RELEASE_VER_MAJOR >= 3
static void button_event(nrfx_gpiote_pin_t pin, nrfx_gpiote_trigger_t trigger, void *context)
{
    presses++;
}

static void button_open(uint32_t pin)
{
    static const nrfx_gpiote_t pins = NRFX_GPIOTE_INSTANCE(0);
    static const nrf_gpio_pin_pull_t pull = NRF_GPIO_PIN_PULLUP;
    static const nrfx_gpiote_trigger_config_t edge = {.trigger = NRFX_GPIOTE_TRIGGER_HITOLO, .p_in_channel = NULL};
    static const nrfx_gpiote_handler_config_t handler = {.handler = button_event, .p_context = NULL};
    nrfx_gpiote_input_pin_config_t config = {
        .p_pull_config = &pull, .p_trigger_config = &edge, .p_handler_config = &handler};
    check(nrfx_gpiote_init(&pins, 6));
    check(nrfx_gpiote_input_configure(&pins, pin, &config));
    nrfx_gpiote_trigger_enable(&pins, pin, true);
}
#else
static void button_event(nrfx_gpiote_pin_t pin, nrf_gpiote_polarity_t action)
{
    presses++;
}

static void button_open(uint32_t pin)
{
    nrfx_gpiote_in_config_t config = NRFX_GPIOTE_CONFIG_IN_SENSE_HITOLO(true);
    config.pull = NRF_GPIO_PIN_PULLUP;
    check(nrfx_gpiote_init(6));
    check(nrfx_gpiote_in_init(pin, &config, button_event));
    nrfx_gpiote_in_event_enable(pin, true);
}
#endif

static void timers_open(void)
{
#if NRFX_RELEASE_VER_MAJOR >= 3
    nrfx_timer_config_t timer = NRFX_TIMER_DEFAULT_CONFIG(1000000);
    nrfx_wdt_config_t watch = NRFX_WDT_DEFAULT_CONFIG;
    check(nrfx_wdt_init(&dog, &watch, dog_event, NULL));
#else
    nrfx_timer_config_t timer = NRFX_TIMER_DEFAULT_CONFIG;
    nrfx_wdt_config_t watch = NRFX_WDT_DEFAULT_CONFIG;
    check(nrfx_wdt_init(&dog, &watch, dog_event));
#endif
    nrfx_rtc_config_t rtc = NRFX_RTC_DEFAULT_CONFIG;
    rtc.prescaler = 4095;
    check(nrfx_rtc_init(&calendar, &rtc, calendar_event));
    nrfx_rtc_tick_enable(&calendar, true);
    check(nrfx_rtc_cc_set(&calendar, 0, 8 * 60, true));
    check(nrfx_timer_init(&sampler, &timer, sampler_event));
    nrfx_timer_extended_compare(&sampler, NRF_TIMER_CC_CHANNEL0, nrfx_timer_ms_to_ticks(&sampler, 10),
                                NRF_TIMER_SHORT_COMPARE0_CLEAR_MASK, true);
    check(nrfx_wdt_channel_alloc(&dog, &dog_channel));
    nrfx_wdt_enable(&dog);
}

static void route_open(void)
{
#if defined(DPPI_PRESENT)
    uint8_t channel;
    check(nrfx_dppi_channel_alloc(&channel));
    check(nrfx_dppi_channel_enable(channel));
#else
    nrf_ppi_channel_t channel;
    check(nrfx_ppi_channel_alloc(&channel));
    check(nrfx_ppi_channel_assign(channel, (uint32_t)&NRF_TIMER1->EVENTS_COMPARE[1],
                                  (uint32_t)&NRF_TIMER1->TASKS_CAPTURE[2]));
    check(nrfx_ppi_channel_enable(channel));
#endif
}

static void settings_load(void)
{
    memcpy(&settings, (const void *)SETTINGS_ADDRESS, sizeof settings);
    if (settings.magic != 0x4e52464c || settings.period_ms < 10 || settings.period_ms > 60000) {
        settings = (struct settings){.magic = 0x4e52464c, .period_ms = 1000, .gain = {1.0f, 0.25f}, .name = "logger"};
        check(nrfx_nvmc_page_erase(SETTINGS_ADDRESS));
        nrfx_nvmc_words_write(SETTINGS_ADDRESS, &settings, sizeof settings / 4);
        while (!nrfx_nvmc_write_done_check()) {
        }
    }
}

static float board_temperature(void)
{
#if defined(TEMP_PRESENT)
    static bool open;
    if (!open) {
        nrfx_temp_config_t config = NRFX_TEMP_DEFAULT_CONFIG;
        check(nrfx_temp_init(&config, NULL));
        open = true;
    }
    check(nrfx_temp_measure());
    return (float)nrfx_temp_calculate(nrfx_temp_result_get()) / 100.0f;
#else
    return 25.0f;
#endif
}

static void report(void)
{
    char *end;
    int16_t temperature = (int16_t)(bus_buffer[1] << 8 | bus_buffer[2]);
    int length = snprintf((char *)frame, sizeof frame, "%s,%lu,%.2f,%.1f,%d,%lu\r\n", settings.name,
                          (unsigned long)ticks, (double)window_level(window, filled), (double)board_temperature(),
                          temperature, (unsigned long)presses);
    if (length > 0 && (size_t)length < sizeof frame) {
        serial_write((size_t)length);
    }
    if (strtod(settings.name, &end) > 0.5 && end != settings.name) {
        faults++;
    }
}

int main(void)
{
    settings_load();
    check(nrfx_clock_init(clock_event));
    nrfx_clock_enable();
    nrfx_clock_lfclk_start();
    timers_open();
    buses_open();
    button_open(14);
    route_open();
    nrfx_timer_enable(&sampler);
    uint32_t reported = 0;
    for (;;) {
        if (measured) {
            struct reading *reading = &window[filled++ % WINDOW];
            reading->tick = ticks;
            memcpy(reading->raw, levels, sizeof levels);
            measured = false;
            memory_write(reading, sizeof *reading);
        }
        if (filled >= WINDOW && ticks - reported > settings.period_ms / 125 && sent) {
            sensor_read(0, 2);
            report();
            reported = ticks;
            filled = 0;
        }
        nrfx_wdt_channel_feed(&dog, dog_channel);
        __WFE();
    }
}

extern uint32_t _sidata, _sdata, _edata, _sbss, _ebss, _estack;

void Reset_Handler(void)
{
    uint32_t *source = &_sidata;
    for (uint32_t *destination = &_sdata; destination < &_edata;) {
        *destination++ = *source++;
    }
    for (uint32_t *destination = &_sbss; destination < &_ebss;) {
        *destination++ = 0;
    }
    SystemInit();
    main();
    for (;;) {
    }
}

void Default_Handler(void)
{
    for (;;) {
    }
}

typedef void (*vector)(void);
#define IRQ(number) [16 + (number)]
__attribute__((section(".isr_vector"), used)) const vector vectors[16 + 48] = {
    (vector)&_estack, Reset_Handler, Default_Handler, Default_Handler, Default_Handler, Default_Handler,
    Default_Handler, 0, 0, 0, 0, Default_Handler, 0, 0, Default_Handler, Default_Handler,
    IRQ(CLOCK_IRQ) = nrfx_clock_irq_handler,
    IRQ(RTC0_IRQn) = nrfx_rtc_0_irq_handler,
    IRQ(TIMER1_IRQn) = nrfx_timer_1_irq_handler,
#if NRFX_RELEASE_VER_MAJOR >= 3
    IRQ(PIN_IRQ) = nrfx_gpiote_0_irq_handler,
#else
    IRQ(PIN_IRQ) = nrfx_gpiote_irq_handler,
#endif
    IRQ(DOG_IRQ) = nrfx_wdt_0_irq_handler,
#if defined(NRF51)
    IRQ(SERIAL_IRQ) = nrfx_uart_0_irq_handler,
    IRQ(SENSOR_IRQ) = nrfx_twi_0_irq_handler,
    IRQ(MEMORY_IRQ) = nrfx_spi_1_irq_handler,
    IRQ(LEVEL_IRQ) = nrfx_adc_irq_handler,
#else
    IRQ(SERIAL_IRQ) = nrfx_uarte_0_irq_handler,
    IRQ(SENSOR_IRQ) = nrfx_twim_1_irq_handler,
    IRQ(MEMORY_IRQ) = nrfx_spim_2_irq_handler,
    IRQ(LEVEL_IRQ) = nrfx_saadc_irq_handler,
    IRQ(PWM0_IRQn) = nrfx_pwm_0_irq_handler,
#endif
};
