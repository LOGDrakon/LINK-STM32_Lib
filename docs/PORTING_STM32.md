# Portage STM32

## 1. Projet CubeMX / CubeIDE

1. Activez les périphériques nécessaires :
   - **RNG** (absent sur F401/F411/F030… → voir §4) ;
   - **USART** avec DMA RX en mode *Circular* + interruption globale USART
     (transport UART, module BLE-UART ou module Wi-Fi ESP-AT) ;
   - **USB_DEVICE** classe *CDC* (transport USB) ;
   - **STM32_WPAN / BLE** (STM32WB uniquement).
2. Ajoutez au projet :
   - `link/src/*.c`, `link/crypto/*.c`, `link/include` (chemin d'include) ;
   - les fichiers de `ports/stm32/` correspondant aux transports utilisés ;
   - mbedTLS (*Middlewares → Third_Party → mbedTLS* dans CubeMX, ou sources
     officielles) avec `MBEDTLS_CONFIG_FILE="mbedtls_config_link.h"`.
3. Copiez `examples/stm32_nucleo/link_user_config.h` dans `Core/Inc`, adaptez
   l'adresse flash, et définissez `LINK_USER_CONFIG` dans les symboles du préprocesseur.
4. Appelez `link_app_init()` après les `MX_*_Init()` et `link_app_poll()`
   dans la boucle principale (voir `examples/stm32_nucleo/link_app.c`).

## 2. Mémoire

| Élément | RAM (LINK_MAX_FRAME = 512) | RAM (1024) |
|---|---|---|
| Tampons partagés du device | ≈ 2,6 Ko | ≈ 5,2 Ko |
| Par canal (réception + émission) | ≈ 1,1 Ko | ≈ 2,1 Ko |
| Tas mbedTLS pendant `HELLO` | ≈ 6 Ko | ≈ 6 Ko |
| Pile (pic pendant `HELLO`) | ≈ 2,5 Ko | ≈ 2,5 Ko |

Flash : ≈ 8 Ko (LINK) + ≈ 45 Ko (mbedTLS minimal). Cibles recommandées :
STM32L4, G4, F4 (avec RNG), WB55, U5, H7.

**Augmentez la pile** (`_Min_Stack_Size` = 0x1000 dans le `.ld`) : la valeur
CubeMX par défaut (1 Ko) est insuffisante pour la cryptographie ECC.

Pour utiliser un tas statique avec mbedTLS :

```c
#include "mbedtls/memory_buffer_alloc.h"
static uint8_t mbed_heap[8 * 1024];
mbedtls_memory_buffer_alloc_init(mbed_heap, sizeof mbed_heap);  // avant link_device_init
```

## 3. Stockage flash

Le port écrit un bloc unique (≈ 172 octets) dans une page/secteur réservé :

- F2/F4/F7 : `LINK_STM32_FLASH_SECTOR` (secteurs de 16 à 128 Ko — choisissez le plus petit libre) ;
- L4/G4/WB/WL/G0/U5 : `LINK_STM32_FLASH_PAGE` (+ `LINK_STM32_FLASH_BANK` si besoin).

L'écriture n'a lieu qu'au provisioning, au changement de mot de passe et
lors des échecs d'authentification (bornés par la temporisation).
Pour un MCU sans flash adaptée, implémentez `link_port_storage_read/write`
sur une EEPROM I²C ou un élément sécurisé.

## 4. Entropie sans RNG matériel

La sécurité de la session repose sur la qualité de l'aléa. Sans RNG,
définissez `LINK_STM32_NO_RNG` et fournissez `link_stm32_user_entropy()` à
partir d'un élément sécurisé (ATECC608, SE050, OPTIGA) — solution recommandée,
qui permet aussi de stocker la clé d'identité hors de la flash du MCU.

## 5. Transports

| Transport | Fichier | Notes |
|---|---|---|
| UART / RS-485 | `link_stm32_uart.c` | DMA circulaire + IDLE ; émission bloquante |
| BLE via module UART | `link_stm32_uart.c` | HM-10, RN4870, nRF52 NUS… le client choisit le profil |
| USB CDC | `link_stm32_usb_cdc.c` | crochets dans `usbd_cdc_if.c` ; session réinitialisée à la fermeture du port (DTR) |
| Wi-Fi | `link_esp_at.c` | ESP32-C3/ESP8266 firmware ESP-AT ; 4 clients TCP, découverte UDP, mDNS |
| BLE natif | `link_stm32wb_ble.c` | service GATT LINK sur STM32WB |

Les fichiers ESP-AT et STM32WB sont du **code de base** vérifié en
compilation (stubs HAL) mais pas encore sur cible : validez-les sur votre carte.

## 6. RTOS

La pile n'est pas réentrante : appelez toutes les fonctions `link_*` depuis
une seule tâche (« tâche LINK »). Les callbacks d'interruption n'écrivent que
dans les tampons circulaires (`link_ring_push`).
