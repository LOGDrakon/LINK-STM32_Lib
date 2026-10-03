/*
 * LINK — transport Wi-Fi via un module ESP32 / ESP8266 en firmware ESP-AT,
 * relié à un UART du STM32.
 *
 * Fonctionnalités :
 *   - serveur TCP (LINK_DEFAULT_TCP_PORT), jusqu'à 4 clients simultanés,
 *     une session LINK indépendante par client ;
 *   - réponse à la découverte UDP (LINK\x1fDISCOVER, port 47800) ;
 *   - annonce mDNS "_link._tcp" (si le firmware ESP-AT la supporte).
 *
 * Câblage : UART (TX/RX croisés) 115200 8N1, alimentation 3,3 V >= 500 mA.
 * Testé sur la syntaxe ESP-AT v2.x / v3.x. CODE DE BASE : à valider sur cible.
 *
 *   static link_esp_at_t wifi;
 *   link_esp_at_init(&wifi, &huart3, &dev);           // DMA RX démarré
 *   link_esp_at_connect(&wifi, "MonSSID", "motdepasse", "link-dragon");
 *   // HAL_UARTEx_RxEventCallback : link_esp_at_rx_event(&wifi, huart, size);
 *   // boucle principale          : link_esp_at_poll(&wifi);
 */
#ifndef LINK_ESP_AT_H
#define LINK_ESP_AT_H

#include <stdbool.h>
#include <stdint.h>

#include "main.h"

#include "link/link.h"
#include "link_stm32_ringbuf.h"

#define LINK_ESP_MAX_LINKS 4  /* identifiants 0..3 : clients TCP */
#define LINK_ESP_UDP_LINK 4   /* identifiant 4 : socket UDP de découverte */

#ifndef LINK_ESP_DMA_SIZE
#define LINK_ESP_DMA_SIZE 512u
#endif
#ifndef LINK_ESP_DEFER_SIZE
#define LINK_ESP_DEFER_SIZE 1536u
#endif

typedef struct link_esp_at link_esp_at_t;

typedef struct {
    link_esp_at_t *esp;
    uint8_t id;
    bool connected;
    link_channel_t ch;
} link_esp_link_t;

struct link_esp_at {
    UART_HandleTypeDef *huart;
    link_device_t *dev;
    uint16_t tcp_port;
    bool ready;
    /* réception */
    link_ring_t ring;
    uint8_t dma[LINK_ESP_DMA_SIZE];
    uint16_t dma_pos;
    /* analyseur */
    char line[128];
    uint16_t line_len;
    int ipd_id;
    uint16_t ipd_remaining;
    char ipd_ip[40];
    uint16_t ipd_port;
    uint8_t udp_buf[64];
    uint16_t udp_len;
    volatile bool got_ok, got_error, got_prompt, got_send_ok, got_ip;
    /* émission */
    bool in_send;
    uint8_t defer[LINK_ESP_DEFER_SIZE];
    uint16_t defer_len;
    bool discover_pending;
    char discover_ip[40];
    uint16_t discover_port;
    link_esp_link_t links[LINK_ESP_MAX_LINKS];
};

HAL_StatusTypeDef link_esp_at_init(link_esp_at_t *e, UART_HandleTypeDef *huart, link_device_t *dev);
/* Bloquant (jusqu'à ~20 s) : configure le module, rejoint le réseau, ouvre les sockets. */
int link_esp_at_connect(link_esp_at_t *e, const char *ssid, const char *password, const char *hostname);
void link_esp_at_rx_event(link_esp_at_t *e, UART_HandleTypeDef *huart, uint16_t size);
void link_esp_at_poll(link_esp_at_t *e);

#endif
