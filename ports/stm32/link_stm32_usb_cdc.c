#include "link_stm32_usb_cdc.h"

#include "main.h"
#include "usbd_cdc_if.h"

#include "link_stm32_ringbuf.h"

#ifndef LINK_USB_TX_TIMEOUT_MS
#define LINK_USB_TX_TIMEOUT_MS 100u
#endif
#ifndef LINK_USB_PACKET
#define LINK_USB_PACKET 64u /* USB Full-Speed */
#endif

extern USBD_HandleTypeDef hUsbDeviceFS;

static link_channel_t s_ch;
static link_ring_t s_ring;
static volatile bool s_reset_pending;

static int usb_write(void *ctx, const uint8_t *data, size_t len)
{
    (void)ctx;
    while (len) {
        uint16_t n = len > LINK_USB_PACKET ? LINK_USB_PACKET : (uint16_t)len;
        uint32_t start = HAL_GetTick();
        uint8_t st;
        /* CDC_Transmit_FS ne copie pas le tampon : il doit rester valide
         * jusqu'à la fin du transfert, d'où l'attente de l'état « libre ». */
        while ((st = CDC_Transmit_FS((uint8_t *)data, n)) == USBD_BUSY) {
            if (HAL_GetTick() - start > LINK_USB_TX_TIMEOUT_MS)
                return -1; /* hôte absent ou port fermé */
        }
        if (st != USBD_OK)
            return -1;
        USBD_CDC_HandleTypeDef *hcdc = (USBD_CDC_HandleTypeDef *)hUsbDeviceFS.pClassData;
        start = HAL_GetTick();
        while (hcdc && hcdc->TxState != 0) {
            if (HAL_GetTick() - start > LINK_USB_TX_TIMEOUT_MS)
                return -1;
        }
        data += n;
        len -= n;
    }
    return 0;
}

void link_stm32_usb_cdc_init(link_device_t *dev)
{
    link_transport_t t = {"USB", usb_write, NULL};
    link_channel_init(&s_ch, dev, &t);
}

void link_stm32_usb_cdc_on_receive(const uint8_t *buf, uint32_t len)
{
    link_ring_push(&s_ring, buf, len);
}

void link_stm32_usb_cdc_on_line_state(bool dtr)
{
    /* Port COM fermé côté hôte : on oublie la session. */
    if (!dtr)
        s_reset_pending = true;
}

void link_stm32_usb_cdc_poll(void)
{
    uint8_t buf[64];
    size_t n;
    if (s_reset_pending) {
        s_reset_pending = false;
        link_channel_reset(&s_ch);
    }
    while ((n = link_ring_pop(&s_ring, buf, sizeof buf)) > 0)
        link_channel_input(&s_ch, buf, n);
}

link_channel_t *link_stm32_usb_cdc_channel(void)
{
    return &s_ch;
}
