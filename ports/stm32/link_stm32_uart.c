#include "link_stm32_uart.h"

#ifndef LINK_UART_TX_TIMEOUT_MS
#define LINK_UART_TX_TIMEOUT_MS 200u
#endif

static int uart_write(void *ctx, const uint8_t *data, size_t len)
{
    link_stm32_uart_t *u = ctx;
    /* Émission bloquante : simple et sûre (les réponses sont courtes).
     * Remplacer par HAL_UART_Transmit_DMA + file d'attente pour un débit élevé. */
    while (len) {
        uint16_t n = len > 0xFFFFu ? 0xFFFFu : (uint16_t)len;
        if (HAL_UART_Transmit(u->huart, (uint8_t *)data, n, LINK_UART_TX_TIMEOUT_MS) != HAL_OK)
            return -1;
        data += n;
        len -= n;
    }
    return 0;
}

static HAL_StatusTypeDef start_rx(link_stm32_uart_t *u)
{
    u->dma_pos = 0;
    HAL_StatusTypeDef st = HAL_UARTEx_ReceiveToIdle_DMA(u->huart, u->dma, sizeof u->dma);
    /* Pas besoin de l'interruption « demi-transfert » : IDLE + TC suffisent. */
    if (st == HAL_OK && u->huart->hdmarx)
        __HAL_DMA_DISABLE_IT(u->huart->hdmarx, DMA_IT_HT);
    return st;
}

HAL_StatusTypeDef link_stm32_uart_init(link_stm32_uart_t *u, UART_HandleTypeDef *huart,
                                       link_device_t *dev, const char *name)
{
    link_transport_t t = {name ? name : "UART", uart_write, u};
    u->huart = huart;
    u->ring.head = u->ring.tail = u->ring.dropped = 0;
    link_channel_init(&u->ch, dev, &t);
    return start_rx(u);
}

void link_stm32_uart_rx_event(link_stm32_uart_t *u, UART_HandleTypeDef *huart, uint16_t size)
{
    if (huart != u->huart)
        return;
    /* En mode circulaire, 'size' est la position courante d'écriture du DMA. */
    if (size > u->dma_pos) {
        link_ring_push(&u->ring, &u->dma[u->dma_pos], size - u->dma_pos);
    } else if (size < u->dma_pos) {
        link_ring_push(&u->ring, &u->dma[u->dma_pos], sizeof u->dma - u->dma_pos);
        link_ring_push(&u->ring, u->dma, size);
    }
    u->dma_pos = size == sizeof u->dma ? 0 : size;
    /* En mode DMA normal (non circulaire), il faut relancer la réception. */
    if (u->huart->hdmarx && u->huart->hdmarx->Init.Mode != DMA_CIRCULAR)
        start_rx(u);
}

void link_stm32_uart_error(link_stm32_uart_t *u, UART_HandleTypeDef *huart)
{
    if (huart != u->huart)
        return;
    HAL_UART_AbortReceive(huart);
    start_rx(u);
}

void link_stm32_uart_poll(link_stm32_uart_t *u)
{
    uint8_t buf[64];
    size_t n;
    while ((n = link_ring_pop(&u->ring, buf, sizeof buf)) > 0)
        link_channel_input(&u->ch, buf, n);
}
