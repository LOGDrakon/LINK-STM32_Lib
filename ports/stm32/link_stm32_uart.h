/*
 * LINK — transport UART STM32 (réception DMA circulaire + IDLE).
 *
 * Convient aussi aux modules BLE « UART transparent » (HM-10, RN4870,
 * nRF52 Nordic UART Service...) : le module relaie simplement le flux d'octets.
 *
 *   static link_stm32_uart_t uart;
 *   link_stm32_uart_init(&uart, &huart2, &dev, "UART");
 *   // dans HAL_UARTEx_RxEventCallback(huart, size) :
 *   link_stm32_uart_rx_event(&uart, huart, size);
 *   // dans la boucle principale :
 *   link_stm32_uart_poll(&uart);
 */
#ifndef LINK_STM32_UART_H
#define LINK_STM32_UART_H

#include "main.h"

#include "link/link.h"
#include "link_stm32_ringbuf.h"

#ifndef LINK_UART_DMA_SIZE
#define LINK_UART_DMA_SIZE 256u
#endif

typedef struct {
    UART_HandleTypeDef *huart;
    link_channel_t ch;
    link_ring_t ring;
    uint8_t dma[LINK_UART_DMA_SIZE];
    uint16_t dma_pos;
} link_stm32_uart_t;

HAL_StatusTypeDef link_stm32_uart_init(link_stm32_uart_t *u, UART_HandleTypeDef *huart,
                                       link_device_t *dev, const char *name);
/* À appeler depuis HAL_UARTEx_RxEventCallback (contexte interruption). */
void link_stm32_uart_rx_event(link_stm32_uart_t *u, UART_HandleTypeDef *huart, uint16_t size);
/* À appeler depuis HAL_UART_ErrorCallback : relance la réception. */
void link_stm32_uart_error(link_stm32_uart_t *u, UART_HandleTypeDef *huart);
/* À appeler régulièrement depuis la boucle principale. */
void link_stm32_uart_poll(link_stm32_uart_t *u);

#endif
