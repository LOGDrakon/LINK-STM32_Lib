#include <stdint.h>
typedef uint8_t tBleStatus;
typedef struct { uint8_t u[16]; } Service_UUID_t;
typedef struct { uint8_t u[16]; } Char_UUID_t;
#define BLE_STATUS_SUCCESS 0
#define BLE_STATUS_INSUFFICIENT_RESOURCES 0x64
#define UUID_TYPE_128 2
#define PRIMARY_SERVICE 1
#define CHAR_PROP_WRITE_WITHOUT_RESP 0x04
#define CHAR_PROP_WRITE 0x08
#define CHAR_PROP_NOTIFY 0x10
#define ATTR_PERMISSION_NONE 0
#define GATT_NOTIFY_ATTRIBUTE_WRITE 1
#define GATT_DONT_NOTIFY_EVENTS 0
tBleStatus aci_gatt_add_service(uint8_t, const Service_UUID_t *, uint8_t, uint8_t, uint16_t *);
tBleStatus aci_gatt_add_char(uint16_t, uint8_t, const Char_UUID_t *, uint16_t, uint8_t, uint8_t, uint8_t, uint8_t, uint8_t, uint16_t *);
tBleStatus aci_gatt_update_char_value(uint16_t, uint16_t, uint8_t, uint8_t, const uint8_t *);
