/* SPDX-License-Identifier: Apache-2.0 */
/* Owned development firmware for the embedded signature set, written as a program over NXP's MCUXpresso drivers is: a
 * meter with a serial port, a sensor on I2C, a memory chip on SPI, the converter, timers, DMA and the watchdog. It is
 * built with an SDK release training does not use, and no library signature may name its own code. It is never run. */
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "fsl_clock.h"
#include "fsl_common.h"
#include "fsl_gpio.h"
#include "fsl_i2c.h"

/* The chip families have drivers of their own, some under one name. */
#if defined(METER_KINETIS)
#include "fsl_adc16.h"
#include "fsl_crc.h"
#include "fsl_dmamux.h"
#include "fsl_dspi.h"
#include "fsl_edma.h"
#include "fsl_flash.h"
#include "fsl_ftm.h"
#include "fsl_pit.h"
#include "fsl_port.h"
#include "fsl_rtc.h"
#include "fsl_uart.h"
#include "fsl_uart_edma.h"
#include "fsl_wdog.h"
#define SERIAL(name) UART_##name
#define SERIAL_BASE UART1
#define METER_SERIAL_TYPE UART_Type
#define METER_CRC CRC0
typedef uart_config_t serial_config_t;
typedef uart_handle_t serial_handle_t;
typedef uart_transfer_t serial_transfer_t;
#elif defined(METER_LPC55)
#include "fsl_crc.h"
#include "fsl_ctimer.h"
#include "fsl_dma.h"
#include "fsl_iocon.h"
#include "fsl_lpadc.h"
#include "fsl_mrt.h"
#include "fsl_reset.h"
#include "fsl_rtc.h"
#include "fsl_sctimer.h"
#include "fsl_spi.h"
#include "fsl_spi_dma.h"
#include "fsl_usart.h"
#include "fsl_utick.h"
#include "fsl_wwdt.h"
#define SERIAL(name) USART_##name
#define SERIAL_BASE USART0
#define METER_SERIAL_TYPE USART_Type
#define METER_CRC CRC_ENGINE
typedef usart_config_t serial_config_t;
typedef usart_handle_t serial_handle_t;
typedef usart_transfer_t serial_transfer_t;
#else
#include "fsl_adc.h"
#include "fsl_crc.h"
#include "fsl_ctimer.h"
#include "fsl_dma.h"
#include "fsl_iap.h"
#include "fsl_mrt.h"
#include "fsl_reset.h"
#include "fsl_sctimer.h"
#include "fsl_spi.h"
#include "fsl_usart.h"
#include "fsl_wwdt.h"
#define SERIAL(name) USART_##name
#define SERIAL_BASE USART0
#define METER_SERIAL_TYPE USART_Type
#define METER_CRC CRC
typedef usart_config_t serial_config_t;
typedef usart_handle_t serial_handle_t;
typedef usart_transfer_t serial_transfer_t;
#endif

#define METER_SENSOR 0x48u
#define METER_POINTS 32u
#define METER_PAGE 256u
#define METER_CLOCK 12000000u

struct reading {
    uint32_t when;
    float level;
    float warmth;
    uint16_t raw;
    uint8_t flags;
};

struct meter {
    struct reading ring[METER_POINTS];
    uint32_t head, sent, faults;
    float mean, spread;
    volatile bool serial_busy, memory_busy, sensor_busy;
    volatile uint32_t ticks;
    char line[96];
    char word[24];
    uint32_t letters;
};

static struct meter meter;
static serial_handle_t serial_handle;
static i2c_master_handle_t sensor_handle;
static uint8_t page[METER_PAGE + 4];
static uint8_t inbox[METER_PAGE + 4];

static void meter_fault(uint32_t code)
{
    meter.faults = (meter.faults << 4) ^ code;
    if ((meter.faults & 0xf0000000u) != 0u) {
        NVIC_SystemReset();
    }
}

static void meter_expect(status_t status, uint32_t code)
{
    if (status != kStatus_Success) {
        meter_fault(code);
    }
}

static void serial_done(METER_SERIAL_TYPE *base, serial_handle_t *handle, status_t status, void *user);
static void sensor_done(I2C_Type *base, i2c_master_handle_t *handle, status_t status, void *user)
{
    (void)base;
    (void)handle;
    struct meter *owner = user;
    owner->sensor_busy = false;
    if (status != kStatus_Success) {
        owner->faults++;
    }
}

static void serial_open(void)
{
    serial_config_t config;
    SERIAL(GetDefaultConfig)(&config);
    config.baudRate_Bps = 230400u;
    config.enableTx = true;
    config.enableRx = true;
    meter_expect(SERIAL(Init)(SERIAL_BASE, &config, METER_CLOCK), 1);
    SERIAL(TransferCreateHandle)(SERIAL_BASE, &serial_handle, serial_done, &meter);
    static uint8_t ring[64];
    SERIAL(TransferStartRingBuffer)(SERIAL_BASE, &serial_handle, ring, sizeof ring);
}

static void serial_say(const char *text, size_t length)
{
    serial_transfer_t transfer = {.data = (uint8_t *)(uintptr_t)text, .dataSize = length};
    while (meter.serial_busy) {
        __WFI();
    }
    meter.serial_busy = true;
    if (SERIAL(TransferSendNonBlocking)(SERIAL_BASE, &serial_handle, &transfer) != kStatus_Success) {
        meter.serial_busy = false;
        meter_expect(SERIAL(WriteBlocking)(SERIAL_BASE, transfer.data, length), 2);
    }
}

static bool serial_letter(uint8_t *letter)
{
    size_t got = 0;
    serial_transfer_t transfer = {.data = letter, .dataSize = 1};
    status_t status = SERIAL(TransferReceiveNonBlocking)(SERIAL_BASE, &serial_handle, &transfer, &got);
    if (got == 0u && status == kStatus_Success) {
        SERIAL(TransferAbortReceive)(SERIAL_BASE, &serial_handle);
    }
    return got != 0u;
}

static void sensor_open(void)
{
    i2c_master_config_t config;
    I2C_MasterGetDefaultConfig(&config);
    config.baudRate_Bps = 400000u;
    I2C_MasterInit(I2C1, &config, METER_CLOCK);
    I2C_MasterTransferCreateHandle(I2C1, &sensor_handle, sensor_done, &meter);
    uint8_t setup[3] = {0x01u, 0xc3u, 0x83u};
    i2c_master_transfer_t write = {
        .slaveAddress = METER_SENSOR, .direction = kI2C_Write, .data = setup, .dataSize = sizeof setup};
    meter_expect(I2C_MasterTransferBlocking(I2C1, &write), 3);
}

static float sensor_read(uint8_t which)
{
    static uint8_t answer[2];
    i2c_master_transfer_t read = {.slaveAddress = METER_SENSOR,
                                  .direction = kI2C_Read,
                                  .subaddress = which,
                                  .subaddressSize = 1,
                                  .data = answer,
                                  .dataSize = sizeof answer};
    meter.sensor_busy = true;
    if (I2C_MasterTransferNonBlocking(I2C1, &sensor_handle, &read) != kStatus_Success) {
        meter_fault(4);
        return NAN;
    }
    for (uint32_t spin = 0; meter.sensor_busy; spin++) {
        if (spin > 200000u) {
            I2C_MasterTransferAbort(I2C1, &sensor_handle);
            meter_fault(5);
            return NAN;
        }
    }
    int16_t raw = (int16_t)((answer[0] << 8) | answer[1]);
    return (float)raw * 0.0078125f;
}

#if defined(METER_KINETIS)
static dspi_master_handle_t memory_handle;
static edma_handle_t serial_dma;
static flash_config_t storage;

static void serial_done(UART_Type *base, uart_handle_t *handle, status_t status, void *user)
{
    (void)base;
    (void)handle;
    if (status == kStatus_UART_TxIdle) {
        ((struct meter *)user)->serial_busy = false;
    }
}

static void memory_done(SPI_Type *base, dspi_master_handle_t *handle, status_t status, void *user)
{
    (void)base;
    (void)handle;
    (void)status;
    ((struct meter *)user)->memory_busy = false;
}

static void memory_open(void)
{
    dspi_master_config_t config;
    DSPI_MasterGetDefaultConfig(&config);
    config.ctarConfig.baudRate = 8000000u;
    config.ctarConfig.pcsToSckDelayInNanoSec = 60;
    DSPI_MasterInit(SPI0, &config, METER_CLOCK);
    DSPI_MasterTransferCreateHandle(SPI0, &memory_handle, memory_done, &meter);
}

static void memory_move(uint8_t *out, uint8_t *in, size_t length)
{
    dspi_transfer_t transfer = {
        .txData = out, .rxData = in, .dataSize = length, .configFlags = kDSPI_MasterCtar0 | kDSPI_MasterPcs0};
    if (length < 8u) {
        meter_expect(DSPI_MasterTransferBlocking(SPI0, &transfer), 6);
        return;
    }
    meter.memory_busy = true;
    meter_expect(DSPI_MasterTransferNonBlocking(SPI0, &memory_handle, &transfer), 7);
    while (meter.memory_busy) {
        __WFI();
    }
}

static void level_open(void)
{
    adc16_config_t config;
    ADC16_GetDefaultConfig(&config);
    config.resolution = kADC16_ResolutionSE16Bit;
    ADC16_Init(ADC0, &config);
    ADC16_EnableHardwareTrigger(ADC0, false);
    ADC16_SetHardwareAverage(ADC0, kADC16_HardwareAverageCount16);
    meter_expect(ADC16_DoAutoCalibration(ADC0), 8);
}

static uint16_t level_read(uint32_t channel)
{
    adc16_channel_config_t config = {.channelNumber = channel, .enableInterruptOnConversionCompleted = false};
    ADC16_SetChannelConfig(ADC0, 0, &config);
    while ((ADC16_GetChannelStatusFlags(ADC0, 0) & kADC16_ChannelConversionDoneFlag) == 0u) {
    }
    return (uint16_t)ADC16_GetChannelConversionValue(ADC0, 0);
}

static void clocks_open(void)
{
    pit_config_t tick;
    PIT_GetDefaultConfig(&tick);
    PIT_Init(PIT, &tick);
    PIT_SetTimerPeriod(PIT, kPIT_Chnl_0, METER_CLOCK / 100u);
    PIT_EnableInterrupts(PIT, kPIT_Chnl_0, kPIT_TimerInterruptEnable);
    PIT_StartTimer(PIT, kPIT_Chnl_0);
    EnableIRQ(PIT0_IRQn);

    rtc_config_t calendar;
    rtc_datetime_t start = {.year = 2026, .month = 12, .day = 28, .hour = 1};
    RTC_GetDefaultConfig(&calendar);
    RTC_Init(RTC, &calendar);
    meter_expect(RTC_SetDatetime(RTC, &start), 9);
    start.hour += 6;
    meter_expect(RTC_SetAlarm(RTC, &start), 9);
    RTC_StartTimer(RTC);

    ftm_config_t light;
    ftm_chnl_pwm_signal_param_t shade = {.chnlNumber = kFTM_Chnl_2, .level = kFTM_HighTrue, .dutyCyclePercent = 25};
    FTM_GetDefaultConfig(&light);
    light.prescale = kFTM_Prescale_Divide_4;
    meter_expect(FTM_Init(FTM0, &light), 10);
    meter_expect(FTM_SetupPwm(FTM0, &shade, 1, kFTM_CenterAlignedPwm, 24000u, METER_CLOCK), 10);
    FTM_StartTimer(FTM0, kFTM_SystemClock);

    wdog_config_t dog;
    WDOG_GetDefaultConfig(&dog);
    dog.timeoutValue = 0x7ffffu;
    WDOG_Init(WDOG, &dog);

    edma_config_t dma;
    EDMA_GetDefaultConfig(&dma);
    DMAMUX_Init(DMAMUX);
    EDMA_Init(DMA0, &dma);
    EDMA_CreateHandle(&serial_dma, DMA0, 3);
    static uart_edma_handle_t bulk;
    UART_TransferCreateHandleEDMA(SERIAL_BASE, &bulk, NULL, &meter, &serial_dma, NULL);
}

static void light_set(float share)
{
    FTM_UpdatePwmDutycycle(FTM0, kFTM_Chnl_2, kFTM_CenterAlignedPwm, (uint8_t)(share * 100.0f));
    FTM_SetSoftwareTrigger(FTM0, true);
}

static void dog_feed(void)
{
    WDOG_Refresh(WDOG);
}

static uint32_t now(void)
{
    rtc_datetime_t date;
    RTC_GetDatetime(RTC, &date);
    return ((date.day * 24u + date.hour) * 60u + date.minute) * 60u + date.second;
}

static void settings_keep(void)
{
    uint32_t base = 0, size = 0, sector = 0;
    meter_expect(FLASH_Init(&storage), 11);
    FLASH_GetProperty(&storage, kFLASH_PropertyPflash0BlockBaseAddr, &base);
    FLASH_GetProperty(&storage, kFLASH_PropertyPflash0TotalSize, &size);
    FLASH_GetProperty(&storage, kFLASH_PropertyPflash0SectorSize, &sector);
    uint32_t at = base + size - sector;
    if (FLASH_Erase(&storage, at, sector, kFTFx_ApiEraseKey) == kStatus_FTFx_Success) {
        FLASH_Program(&storage, at, (uint8_t *)&meter.mean, 8);
    }
}

void PIT0_IRQHandler(void)
{
    PIT_ClearStatusFlags(PIT, kPIT_Chnl_0, kPIT_TimerFlag);
    meter.ticks++;
}

extern void UART1_RX_TX_DriverIRQHandler(void);
extern void I2C1_DriverIRQHandler(void);
extern void SPI0_DriverIRQHandler(void);
extern void DMA3_DriverIRQHandler(void);
#define METER_VECTORS \
    PIT0_IRQHandler, UART1_RX_TX_DriverIRQHandler, I2C1_DriverIRQHandler, SPI0_DriverIRQHandler, DMA3_DriverIRQHandler

#else /* The two LPC families share most drivers' interfaces. */
static spi_master_handle_t memory_handle;
static dma_handle_t memory_dma;

static void serial_done(USART_Type *base, usart_handle_t *handle, status_t status, void *user)
{
    (void)base;
    (void)handle;
    if (status == kStatus_USART_TxIdle) {
        ((struct meter *)user)->serial_busy = false;
    }
}

static void memory_done(SPI_Type *base, spi_master_handle_t *handle, status_t status, void *user)
{
    (void)base;
    (void)handle;
    (void)status;
    ((struct meter *)user)->memory_busy = false;
}

#if defined(METER_LPC55)
#define MEMORY_BASE SPI2
#define MEMORY_LAST kSPI_FrameAssert
#else
#define MEMORY_BASE SPI0
#define MEMORY_LAST kSPI_EndOfTransfer
#endif

static void memory_open(void)
{
    spi_master_config_t config;
    SPI_MasterGetDefaultConfig(&config);
    config.baudRate_Bps = 4000000u;
    meter_expect(SPI_MasterInit(MEMORY_BASE, &config, METER_CLOCK), 6);
    meter_expect(SPI_MasterTransferCreateHandle(MEMORY_BASE, &memory_handle, memory_done, &meter), 6);
}

static void memory_move(uint8_t *out, uint8_t *in, size_t length)
{
    spi_transfer_t transfer = {.txData = out, .rxData = in, .dataSize = length, .configFlags = MEMORY_LAST};
    if (length < 8u) {
        meter_expect(SPI_MasterTransferBlocking(MEMORY_BASE, &transfer), 6);
        return;
    }
    meter.memory_busy = true;
    meter_expect(SPI_MasterTransferNonBlocking(MEMORY_BASE, &memory_handle, &transfer), 7);
    while (meter.memory_busy) {
        __WFI();
    }
}

#if defined(METER_LPC55)
static void level_open(void)
{
    lpadc_config_t config;
    lpadc_conv_command_config_t command;
    lpadc_conv_trigger_config_t trigger;
    LPADC_GetDefaultConfig(&config);
    config.enableAnalogPreliminary = true;
    LPADC_Init(ADC0, &config);
    LPADC_DoOffsetCalibration(ADC0);
    LPADC_DoAutoCalibration(ADC0);
    LPADC_GetDefaultConvCommandConfig(&command);
    command.channelNumber = 3;
    LPADC_SetConvCommandConfig(ADC0, 1, &command);
    LPADC_GetDefaultConvTriggerConfig(&trigger);
    trigger.targetCommandId = 1;
    LPADC_SetConvTriggerConfig(ADC0, 0, &trigger);
}

static uint16_t level_read(uint32_t channel)
{
    lpadc_conv_result_t result;
    (void)channel;
    LPADC_DoSoftwareTrigger(ADC0, 1);
    while (!LPADC_GetConvResult(ADC0, &result, 0)) {
    }
    return result.convValue;
}

static uint32_t now(void)
{
    rtc_datetime_t date;
    RTC_GetDatetime(RTC, &date);
    return ((date.day * 24u + date.hour) * 60u + date.minute) * 60u + date.second;
}

static void settings_keep(void)
{
    rtc_datetime_t date = {.year = 2026, .month = 12, .day = 28};
    RTC_Init(RTC);
    meter_expect(RTC_SetDatetime(RTC, &date), 11);
    date.day = 29;
    meter_expect(RTC_SetAlarm(RTC, &date), 11);
    UTICK_Init(UTICK0);
    UTICK_SetTick(UTICK0, kUTICK_Repeat, 50000u, NULL);
}
#else
static void level_open(void)
{
    adc_config_t config;
    adc_conv_seq_config_t sequence = {.channelMask = 1u << 3,
                                      .triggerMask = 0,
                                      .triggerPolarity = kADC_TriggerPolarityPositiveEdge,
                                      .enableSingleStep = true,
                                      .enableSyncBypass = false,
                                      .interruptMode = kADC_InterruptForEachSequence};
    meter_expect(ADC_DoSelfCalibration(ADC0, METER_CLOCK) ? kStatus_Success : kStatus_Fail, 8);
    ADC_GetDefaultConfig(&config);
    ADC_Init(ADC0, &config);
    ADC_SetConvSeqAConfig(ADC0, &sequence);
    ADC_EnableConvSeqA(ADC0, true);
}

static uint16_t level_read(uint32_t channel)
{
    adc_result_info_t result;
    ADC_DoSoftwareTriggerConvSeqA(ADC0);
    while (!ADC_GetChannelConversionResult(ADC0, channel, &result)) {
    }
    return (uint16_t)result.result;
}

static uint32_t now(void)
{
    return meter.ticks / 100u;
}

static void settings_keep(void)
{
    static uint32_t row[16];
    memcpy(row, &meter.mean, 8);
    if (IAP_PrepareSectorForWrite(30, 30) == kStatus_IAP_Success) {
        IAP_ErasePage(480, 480, METER_CLOCK);
        IAP_CopyRamToFlash(480u * 64u, row, sizeof row, METER_CLOCK);
    }
}
#endif

static void clocks_open(void)
{
    mrt_config_t tick;
    MRT_GetDefaultConfig(&tick);
    MRT_Init(MRT0, &tick);
    MRT_SetupChannelMode(MRT0, kMRT_Channel_0, kMRT_RepeatMode);
    MRT_EnableInterrupts(MRT0, kMRT_Channel_0, kMRT_TimerInterruptEnable);
    MRT_StartTimer(MRT0, kMRT_Channel_0, METER_CLOCK / 100u);
    EnableIRQ(MRT0_IRQn);

    ctimer_config_t count;
    ctimer_match_config_t match = {
        .enableCounterReset = true, .matchValue = 9999, .outControl = kCTIMER_Output_Toggle, .enableInterrupt = true};
    CTIMER_GetDefaultConfig(&count);
    CTIMER_Init(CTIMER0, &count);
    CTIMER_SetupMatch(CTIMER0, kCTIMER_Match_1, &match);
    CTIMER_StartTimer(CTIMER0);

    sctimer_config_t light;
    sctimer_pwm_signal_param_t shade = {
        .output = kSCTIMER_Out_1, .level = kSCTIMER_HighTrue, .dutyCyclePercent = 25};
    uint32_t event;
    SCTIMER_GetDefaultConfig(&light);
    meter_expect(SCTIMER_Init(SCT0, &light), 10);
    meter_expect(SCTIMER_SetupPwm(SCT0, &shade, kSCTIMER_CenterAlignedPwm, 24000u, METER_CLOCK, &event), 10);
    SCTIMER_StartTimer(SCT0, kSCTIMER_Counter_L);

    wwdt_config_t dog;
    WWDT_GetDefaultConfig(&dog);
    dog.timeoutValue = 0x7ffffu;
    WWDT_Init(WWDT, &dog);

    DMA_Init(DMA0);
    DMA_EnableChannel(DMA0, 6);
    DMA_CreateHandle(&memory_dma, DMA0, 6);
    dma_transfer_config_t copy;
    DMA_PrepareTransfer(&copy, page, inbox, 4, 64, kDMA_MemoryToMemory, NULL);
    meter_expect(DMA_SubmitTransfer(&memory_dma, &copy), 9);
    DMA_StartTransfer(&memory_dma);
}

static void light_set(float share)
{
    SCTIMER_UpdatePwmDutycycle(SCT0, kSCTIMER_Out_1, (uint8_t)(share * 100.0f), 0);
}

static void dog_feed(void)
{
    WWDT_Refresh(WWDT);
}

void MRT0_IRQHandler(void)
{
    MRT_ClearStatusFlags(MRT0, kMRT_Channel_0, kMRT_TimerInterruptFlag);
    meter.ticks++;
}

extern void CTIMER0_DriverIRQHandler(void);
extern void DMA0_DriverIRQHandler(void);
extern void SCT0_DriverIRQHandler(void);
#if defined(METER_LPC55)
extern void FLEXCOMM0_DriverIRQHandler(void);
extern void FLEXCOMM1_DriverIRQHandler(void);
extern void FLEXCOMM2_DriverIRQHandler(void);
#define METER_SERIAL_VECTORS FLEXCOMM0_DriverIRQHandler, FLEXCOMM1_DriverIRQHandler, FLEXCOMM2_DriverIRQHandler
#else
extern void USART0_DriverIRQHandler(void);
extern void I2C1_DriverIRQHandler(void);
extern void SPI0_DriverIRQHandler(void);
#define METER_SERIAL_VECTORS USART0_DriverIRQHandler, I2C1_DriverIRQHandler, SPI0_DriverIRQHandler
#endif
#define METER_VECTORS \
    MRT0_IRQHandler, CTIMER0_DriverIRQHandler, DMA0_DriverIRQHandler, SCT0_DriverIRQHandler, METER_SERIAL_VECTORS
#endif

static uint32_t page_sum(const uint8_t *data, size_t length)
{
    crc_config_t config;
    CRC_GetDefaultConfig(&config);
    CRC_Init(METER_CRC, &config);
    CRC_WriteData(METER_CRC, data, length);
    return CRC_Get32bitResult(METER_CRC);
}

static void memory_store(uint32_t number)
{
    uint8_t enable = 0x06u;
    memory_move(&enable, NULL, 1);
    page[0] = 0x02u;
    page[1] = (uint8_t)(number >> 8);
    page[2] = (uint8_t)number;
    page[3] = 0u;
    memcpy(&page[4], meter.ring, METER_PAGE - 4u);
    uint32_t sum = page_sum(&page[4], METER_PAGE - 4u);
    memcpy(&page[METER_PAGE], &sum, sizeof sum);
    memory_move(page, inbox, sizeof page);
    for (uint32_t tries = 0; tries < 1000u; tries++) {
        uint8_t ask[2] = {0x05u, 0u}, state[2] = {0};
        memory_move(ask, state, 2);
        if ((state[1] & 1u) == 0u) {
            return;
        }
        SDK_DelayAtLeastUs(50, METER_CLOCK);
    }
    meter_fault(12);
}

static void meter_measure(void)
{
    struct reading *slot = &meter.ring[meter.head % METER_POINTS];
    slot->when = now();
    slot->raw = level_read(3);
    slot->level = (float)slot->raw * (3.3f / 65536.0f);
    slot->warmth = sensor_read(0);
    slot->flags = isnan(slot->warmth) ? 1u : 0u;
    float step = slot->level - meter.mean;
    meter.mean += step / 16.0f;
    meter.spread += (step * step - meter.spread) / 16.0f;
    if (fabsf(step) > 4.0f * sqrtf(meter.spread)) {
        slot->flags |= 2u;
    }
    meter.head++;
    light_set(fminf(1.0f, fmaxf(0.0f, slot->level / 3.3f)));
}

static void meter_report(const struct reading *point)
{
    int length = snprintf(meter.line, sizeof meter.line, "%lu,%.3f,%.2f,%u,%02x\r\n", (unsigned long)point->when,
                          (double)point->level, (double)point->warmth, point->raw, point->flags);
    if (length > 0) {
        serial_say(meter.line, (size_t)length < sizeof meter.line ? (size_t)length : sizeof meter.line - 1u);
    }
}

static int by_level(const void *left, const void *right)
{
    float a = ((const struct reading *)left)->level, b = ((const struct reading *)right)->level;
    return (a > b) - (a < b);
}

static void meter_command(const char *word)
{
    if (strncmp(word, "mean=", 5) == 0) {
        meter.mean = strtof(word + 5, NULL);
    } else if (strcmp(word, "save") == 0) {
        settings_keep();
    } else if (strcmp(word, "median") == 0) {
        struct reading *copy = malloc(sizeof meter.ring);
        if (copy != NULL) {
            memcpy(copy, meter.ring, sizeof meter.ring);
            qsort(copy, METER_POINTS, sizeof *copy, by_level);
            meter_report(&copy[METER_POINTS / 2u]);
            free(copy);
        }
    } else {
        serial_say("?\r\n", 3);
    }
}

static void meter_listen(void)
{
    uint8_t letter;
    while (serial_letter(&letter)) {
        if (letter == '\r' || letter == '\n') {
            meter.word[meter.letters] = '\0';
            if (meter.letters != 0u) {
                meter_command(meter.word);
            }
            meter.letters = 0;
        } else if (meter.letters < sizeof meter.word - 1u) {
            meter.word[meter.letters++] = (char)letter;
        }
    }
}

int main(void)
{
    SystemInit();
    SystemCoreClockUpdate();
    clocks_open();
    serial_open();
    sensor_open();
    memory_open();
    level_open();
    for (uint32_t last = 0;;) {
        if (meter.ticks - last >= 10u) {
            last = meter.ticks;
            meter_measure();
            if (meter.head % METER_POINTS == 0u) {
                memory_store(meter.head / METER_POINTS);
            }
        }
        while (meter.sent != meter.head) {
            meter_report(&meter.ring[meter.sent++ % METER_POINTS]);
        }
        meter_listen();
        dog_feed();
    }
}

extern uint32_t _sidata, _sdata, _edata, _sbss, _ebss, _estack;

void Reset_Handler(void)
{
    uint32_t *from = &_sidata;
    for (uint32_t *to = &_sdata; to < &_edata;) {
        *to++ = *from++;
    }
    for (uint32_t *to = &_sbss; to < &_ebss;) {
        *to++ = 0;
    }
    main();
    for (;;) {
    }
}

static void meter_halt(void)
{
    for (;;) {
        __NOP();
    }
}

typedef void (*vector_t)(void);
__attribute__((section(".isr_vector"), used)) const vector_t __Vectors[] = {
    (vector_t)&_estack, Reset_Handler, meter_halt, meter_halt, 0, 0, 0, 0, 0, 0, 0, meter_halt, 0, 0, meter_halt,
    meter_halt, METER_VECTORS};
