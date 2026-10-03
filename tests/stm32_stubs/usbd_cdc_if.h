#include <stdint.h>
typedef struct { void *pClassData; } USBD_HandleTypeDef;
typedef struct { volatile uint32_t TxState; } USBD_CDC_HandleTypeDef;
enum { USBD_OK = 0, USBD_BUSY, USBD_FAIL };
uint8_t CDC_Transmit_FS(uint8_t *, uint16_t);
