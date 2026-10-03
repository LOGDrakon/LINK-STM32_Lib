/*
 * Exemple d'application LINK sur STM32 (ex. NUCLEO-L476RG / NUCLEO-F429ZI / NUCLEO-WB55).
 *
 * Dans main.c (généré par CubeMX) :
 *
 *   #include "link_app.h"
 *   ...
 *   MX_GPIO_Init(); MX_DMA_Init(); MX_RNG_Init(); MX_USART2_UART_Init(); MX_USB_DEVICE_Init();
 *   link_app_init();
 *   while (1) {
 *       link_app_poll();
 *   }
 *
 * Activez les transports voulus avec LINK_APP_USE_UART / _USB / _WIFI / _BLE.
 */
#include <string.h>

#include "main.h"

#include "link/link.h"
#include "link_app.h"

#if LINK_APP_USE_UART
#include "link_stm32_uart.h"
extern UART_HandleTypeDef huart2;
static link_stm32_uart_t s_uart;
#endif
#if LINK_APP_USE_USB
#include "link_stm32_usb_cdc.h"
#endif
#if LINK_APP_USE_WIFI
#include "link_esp_at.h"
extern UART_HandleTypeDef huart1;
static link_esp_at_t s_wifi;
#endif
#if LINK_APP_USE_BLE
#include "link_stm32wb_ble.h"
#endif

static link_device_t s_dev;

/* ---- Commandes applicatives -------------------------------------------- */

static void on_gettemp(link_request_t *req, void *user)
{
    (void)user;
    link_reply_begin(req);
    link_reply_argf(req, "%.1f", (double)link_app_read_temperature());
    link_reply_end(req);
}

static void on_setled(link_request_t *req, void *user)
{
    (void)user;
    if (req->argc < 1) {
        link_reply_err(req, "BAD_ARGS");
        return;
    }
    HAL_GPIO_WritePin(LD2_GPIO_Port, LD2_Pin, strcmp(req->argv[0], "ON") == 0 ? GPIO_PIN_SET : GPIO_PIN_RESET);
    link_reply_ok(req);
}

static const link_command_t s_commands[] = {
    {"GETTEMP", on_gettemp, LINK_CMD_PUBLIC}, /* lisible sans mot de passe */
    {"SETLED", on_setled, 0},                 /* nécessite AUTH */
};

static const link_device_config_t s_cfg = {
    .app_id = "DRAGON",
    .model = "Dragon-STM32",
    .fw_version = "2.0.0",
    .name = "Dragon",
    .transports = LINK_APP_TRANSPORTS,
    .commands = s_commands,
    .command_count = sizeof s_commands / sizeof s_commands[0],
};

__attribute__((weak)) float link_app_read_temperature(void)
{
    return 24.6f; /* à remplacer par la lecture du capteur */
}

/* Réinitialisation usine : bouton utilisateur maintenu 5 s au démarrage. */
static void check_factory_reset_button(void)
{
#ifdef B1_Pin
    uint32_t start = HAL_GetTick();
    while (HAL_GPIO_ReadPin(B1_GPIO_Port, B1_Pin) == LINK_APP_BUTTON_PRESSED) {
        if (HAL_GetTick() - start > 5000u) {
            link_device_factory_reset(&s_dev, false);
            for (int i = 0; i < 6; i++) {
                HAL_GPIO_TogglePin(LD2_GPIO_Port, LD2_Pin);
                HAL_Delay(100);
            }
            return;
        }
    }
#endif
}

void link_app_init(void)
{
    if (link_device_init(&s_dev, &s_cfg) != 0)
        Error_Handler(); /* RNG ou flash indisponible */

    check_factory_reset_button();

#if LINK_APP_USE_UART
    link_stm32_uart_init(&s_uart, &huart2, &s_dev, "UART");
#endif
#if LINK_APP_USE_USB
    link_stm32_usb_cdc_init(&s_dev);
#endif
#if LINK_APP_USE_BLE
    link_stm32wb_ble_init(&s_dev);
#endif
#if LINK_APP_USE_WIFI
    link_esp_at_init(&s_wifi, &huart1, &s_dev);
    link_esp_at_connect(&s_wifi, LINK_APP_WIFI_SSID, LINK_APP_WIFI_PASSWORD, "link-dragon");
#endif
}

void link_app_poll(void)
{
#if LINK_APP_USE_UART
    link_stm32_uart_poll(&s_uart);
#endif
#if LINK_APP_USE_USB
    link_stm32_usb_cdc_poll();
#endif
#if LINK_APP_USE_BLE
    link_stm32wb_ble_poll();
#endif
#if LINK_APP_USE_WIFI
    link_esp_at_poll(&s_wifi);
#endif
}

/* ---- Callbacks HAL (réception UART par DMA + IDLE) ------------------------ */

void HAL_UARTEx_RxEventCallback(UART_HandleTypeDef *huart, uint16_t size)
{
#if LINK_APP_USE_UART
    link_stm32_uart_rx_event(&s_uart, huart, size);
#endif
#if LINK_APP_USE_WIFI
    link_esp_at_rx_event(&s_wifi, huart, size);
#endif
    (void)huart;
    (void)size;
}

void HAL_UART_ErrorCallback(UART_HandleTypeDef *huart)
{
#if LINK_APP_USE_UART
    link_stm32_uart_error(&s_uart, huart);
#endif
    (void)huart;
}
