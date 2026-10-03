#ifndef LINK_APP_H
#define LINK_APP_H

#ifndef LINK_APP_USE_UART
#define LINK_APP_USE_UART 1
#endif
#ifndef LINK_APP_USE_USB
#define LINK_APP_USE_USB 0
#endif
#ifndef LINK_APP_USE_WIFI
#define LINK_APP_USE_WIFI 0
#endif
#ifndef LINK_APP_USE_BLE
#define LINK_APP_USE_BLE 0
#endif
#ifndef LINK_APP_TRANSPORTS
#define LINK_APP_TRANSPORTS "UART"
#endif
#ifndef LINK_APP_BUTTON_PRESSED
#define LINK_APP_BUTTON_PRESSED GPIO_PIN_RESET /* B1 des Nucleo-64 : actif bas */
#endif
#ifndef LINK_APP_WIFI_SSID
#define LINK_APP_WIFI_SSID "ssid"
#define LINK_APP_WIFI_PASSWORD "password"
#endif

void link_app_init(void);
void link_app_poll(void);
float link_app_read_temperature(void);

#endif
