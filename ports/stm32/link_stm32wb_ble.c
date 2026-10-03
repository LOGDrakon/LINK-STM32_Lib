#include "link_stm32wb_ble.h"

#include <stdbool.h>
#include <string.h>

#include "main.h"
#include "ble.h" /* pile BLE STM32WB (Middlewares/ST/STM32_WPAN) */

#include "link_stm32_ringbuf.h"

#ifndef LINK_BLE_TX_TIMEOUT_MS
#define LINK_BLE_TX_TIMEOUT_MS 500u
#endif
#define LINK_BLE_MAX_ATT 244u /* MTU 247 - 3 */

/* 6c696e6b-0200-4c4b-a000-00000000000X, ordre little-endian attendu par la pile ST */
#define LINK_UUID(x) {(x), 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xa0, 0x4b, 0x4c, 0x00, 0x02, 0x6b, 0x6e, 0x69, 0x6c}
const uint8_t LINK_BLE_SERVICE_UUID[16] = LINK_UUID(0x01);
const uint8_t LINK_BLE_RX_UUID[16] = LINK_UUID(0x02);
const uint8_t LINK_BLE_TX_UUID[16] = LINK_UUID(0x03);

static link_channel_t s_ch;
static link_ring_t s_ring;
static uint16_t s_svc, s_rx_char, s_tx_char;
static uint16_t s_conn = 0xFFFF;
static uint16_t s_payload = 20; /* MTU par défaut 23 - 3 */
static volatile bool s_reset_pending;

static int ble_write(void *ctx, const uint8_t *data, size_t len)
{
    (void)ctx;
    if (s_conn == 0xFFFF)
        return -1;
    while (len) {
        uint8_t n = (uint8_t)(len > s_payload ? s_payload : len);
        uint32_t start = HAL_GetTick();
        tBleStatus st;
        /* File d'émission pleine : on réessaie jusqu'au délai (cf. ACI_GATT_TX_POOL_AVAILABLE). */
        while ((st = aci_gatt_update_char_value(s_svc, s_tx_char, 0, n, data)) ==
               BLE_STATUS_INSUFFICIENT_RESOURCES) {
            if (HAL_GetTick() - start > LINK_BLE_TX_TIMEOUT_MS)
                return -1;
        }
        if (st != BLE_STATUS_SUCCESS)
            return -1;
        data += n;
        len -= n;
    }
    return 0;
}

int link_stm32wb_ble_init(link_device_t *dev)
{
    link_transport_t t = {"BLE", ble_write, NULL};
    tBleStatus st;

    st = aci_gatt_add_service(UUID_TYPE_128, (Service_UUID_t *)LINK_BLE_SERVICE_UUID, PRIMARY_SERVICE,
                              1 + 2 + 3, &s_svc);
    if (st == BLE_STATUS_SUCCESS)
        st = aci_gatt_add_char(s_svc, UUID_TYPE_128, (Char_UUID_t *)LINK_BLE_RX_UUID, LINK_BLE_MAX_ATT,
                               CHAR_PROP_WRITE_WITHOUT_RESP | CHAR_PROP_WRITE, ATTR_PERMISSION_NONE,
                               GATT_NOTIFY_ATTRIBUTE_WRITE, 16, 1, &s_rx_char);
    if (st == BLE_STATUS_SUCCESS)
        st = aci_gatt_add_char(s_svc, UUID_TYPE_128, (Char_UUID_t *)LINK_BLE_TX_UUID, LINK_BLE_MAX_ATT,
                               CHAR_PROP_NOTIFY, ATTR_PERMISSION_NONE, GATT_DONT_NOTIFY_EVENTS, 16, 1,
                               &s_tx_char);
    if (st != BLE_STATUS_SUCCESS)
        return -1;

    link_channel_init(&s_ch, dev, &t);
    return 0;
}

void link_stm32wb_ble_on_attribute_modified(uint16_t attr_handle, const uint8_t *data, uint16_t len)
{
    /* Valeur de la caractéristique = handle de déclaration + 1 */
    if (attr_handle == s_rx_char + 1)
        link_ring_push(&s_ring, data, len);
}

void link_stm32wb_ble_on_connect(uint16_t conn_handle)
{
    s_conn = conn_handle;
    s_payload = 20;
    s_reset_pending = true;
}

void link_stm32wb_ble_on_disconnect(void)
{
    s_conn = 0xFFFF;
    s_reset_pending = true; /* la session LINK meurt avec la connexion BLE */
}

void link_stm32wb_ble_on_mtu(uint16_t mtu)
{
    uint16_t p = (uint16_t)(mtu > 3 ? mtu - 3 : 20);
    s_payload = p > LINK_BLE_MAX_ATT ? LINK_BLE_MAX_ATT : p;
}

void link_stm32wb_ble_poll(void)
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

link_channel_t *link_stm32wb_ble_channel(void)
{
    return &s_ch;
}
