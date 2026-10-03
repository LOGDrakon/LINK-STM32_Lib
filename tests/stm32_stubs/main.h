/* Stubs HAL minimaux : vérification de compilation des ports STM32 sur l'hôte. */
#ifndef STUB_MAIN_H
#define STUB_MAIN_H
#include <stdint.h>
typedef enum { HAL_OK = 0, HAL_ERROR, HAL_BUSY, HAL_TIMEOUT } HAL_StatusTypeDef;
typedef enum { GPIO_PIN_RESET = 0, GPIO_PIN_SET } GPIO_PinState;
typedef struct { uint32_t Mode; } DMA_InitTypeDef;
typedef struct { DMA_InitTypeDef Init; } DMA_HandleTypeDef;
typedef struct { DMA_HandleTypeDef *hdmarx; } UART_HandleTypeDef;
typedef struct { int x; } RNG_HandleTypeDef;
typedef struct { int x; } GPIO_TypeDef;
typedef struct { uint32_t TypeErase, Sector, NbSectors, VoltageRange, Page, NbPages, Banks; } FLASH_EraseInitTypeDef;
#define DMA_CIRCULAR 0x20u
#define DMA_IT_HT 0x08u
#define __HAL_DMA_DISABLE_IT(h, it) ((void)(h), (void)(it))
#define FLASH_TYPEERASE_PAGES 0u
#define FLASH_TYPEPROGRAM_DOUBLEWORD 1u
#define FLASH_TYPEPROGRAM_WORD 2u
#define FLASH_BANK_2 2u
extern GPIO_TypeDef *LD2_GPIO_Port;
#define LD2_Pin 32u
extern GPIO_TypeDef *B1_GPIO_Port;
#define B1_Pin 8192u
uint32_t HAL_GetTick(void);
void HAL_Delay(uint32_t);
HAL_StatusTypeDef HAL_RNG_GenerateRandomNumber(RNG_HandleTypeDef *, uint32_t *);
uint32_t HAL_GetUIDw0(void), HAL_GetUIDw1(void), HAL_GetUIDw2(void);
HAL_StatusTypeDef HAL_FLASH_Unlock(void), HAL_FLASH_Lock(void);
HAL_StatusTypeDef HAL_FLASHEx_Erase(FLASH_EraseInitTypeDef *, uint32_t *);
HAL_StatusTypeDef HAL_FLASH_Program(uint32_t, uint32_t, uint64_t);
HAL_StatusTypeDef HAL_UART_Transmit(UART_HandleTypeDef *, uint8_t *, uint16_t, uint32_t);
HAL_StatusTypeDef HAL_UARTEx_ReceiveToIdle_DMA(UART_HandleTypeDef *, uint8_t *, uint16_t);
HAL_StatusTypeDef HAL_UART_AbortReceive(UART_HandleTypeDef *);
void HAL_GPIO_WritePin(GPIO_TypeDef *, uint16_t, GPIO_PinState);
void HAL_GPIO_TogglePin(GPIO_TypeDef *, uint16_t);
GPIO_PinState HAL_GPIO_ReadPin(GPIO_TypeDef *, uint16_t);
void Error_Handler(void);
#endif
