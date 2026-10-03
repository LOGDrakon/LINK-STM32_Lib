/*
 * LINK — transport BLE natif pour STM32WB (pile BLE ST, CPU2).
 *
 * Service GATT LINK (cf. docs/LINK_Protocol_v2.md §6) :
 *   service 6c696e6b-0200-4c4b-a000-000000000001
 *   RX      6c696e6b-0200-4c4b-a000-000000000002  (Write / Write Without Response)
 *   TX      6c696e6b-0200-4c4b-a000-000000000003  (Notify)
 *
 * Intégration (projet CubeMX STM32WB, application BLE « Custom » ou « P2P ») :
 *   1. Après l'initialisation GATT/GAP (ex. dans Custom_APP_Init) :
 *        link_stm32wb_ble_init(&dev);
 *   2. Dans le gestionnaire d'évènements GATT (Custom_STM_Event_Handler),
 *      cas ACI_GATT_ATTRIBUTE_MODIFIED_VSEVT_CODE :
 *        link_stm32wb_ble_on_attribute_modified(attr->Attr_Handle,
 *                                               attr->Attr_Data, attr->Attr_Data_Length);
 *   3. Dans SVCCTL_App_Notification :
 *        HCI_LE_CONNECTION_COMPLETE  -> link_stm32wb_ble_on_connect(handle)
 *        HCI_DISCONNECTION_COMPLETE  -> link_stm32wb_ble_on_disconnect()
 *        ACI_ATT_EXCHANGE_MTU_RESP   -> link_stm32wb_ble_on_mtu(server_rx_mtu)
 *   4. Publicité : ajoutez l'UUID 128 bits du service et le nom "LINK-<APP-ID>".
 *   5. Boucle / tâche séquenceur : link_stm32wb_ble_poll();
 *
 * Alternative sans STM32WB : n'importe quel module BLE « UART transparent »
 * branché sur un UART + link_stm32_uart.c (le client choisit le profil NUS/HM-10).
 *
 * CODE DE BASE : à valider sur cible (les noms de champs d'évènements varient
 * légèrement selon la version du firmware STM32WB).
 */
#ifndef LINK_STM32WB_BLE_H
#define LINK_STM32WB_BLE_H

#include <stdint.h>

#include "link/link.h"

extern const uint8_t LINK_BLE_SERVICE_UUID[16]; /* octets poids faible en premier */
extern const uint8_t LINK_BLE_RX_UUID[16];
extern const uint8_t LINK_BLE_TX_UUID[16];

int link_stm32wb_ble_init(link_device_t *dev);
void link_stm32wb_ble_on_attribute_modified(uint16_t attr_handle, const uint8_t *data, uint16_t len);
void link_stm32wb_ble_on_connect(uint16_t conn_handle);
void link_stm32wb_ble_on_disconnect(void);
void link_stm32wb_ble_on_mtu(uint16_t mtu);
void link_stm32wb_ble_poll(void);
link_channel_t *link_stm32wb_ble_channel(void);

#endif
