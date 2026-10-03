/*
 * LINK — transport USB CDC (Virtual COM Port) STM32 (middleware USB Device ST).
 *
 * Intégration dans USB_DEVICE/App/usbd_cdc_if.c :
 *
 *   static int8_t CDC_Receive_FS(uint8_t *Buf, uint32_t *Len)
 *   {
 *       link_stm32_usb_cdc_on_receive(Buf, *Len);      // <-- ajouter
 *       USBD_CDC_SetRxBuffer(&hUsbDeviceFS, &Buf[0]);
 *       USBD_CDC_ReceivePacket(&hUsbDeviceFS);
 *       return (USBD_OK);
 *   }
 *
 *   // Optionnel, dans CDC_Control_FS, cas CDC_SET_CONTROL_LINE_STATE :
 *   //   link_stm32_usb_cdc_on_line_state((pbuf[0] & 0x01) != 0);  // DTR
 *
 * Puis : link_stm32_usb_cdc_init(&dev) au démarrage et
 * link_stm32_usb_cdc_poll() dans la boucle principale.
 */
#ifndef LINK_STM32_USB_CDC_H
#define LINK_STM32_USB_CDC_H

#include <stdbool.h>
#include <stdint.h>

#include "link/link.h"

void link_stm32_usb_cdc_init(link_device_t *dev);
void link_stm32_usb_cdc_on_receive(const uint8_t *buf, uint32_t len); /* ISR */
void link_stm32_usb_cdc_on_line_state(bool dtr);                      /* ISR */
void link_stm32_usb_cdc_poll(void);
link_channel_t *link_stm32_usb_cdc_channel(void);

#endif
