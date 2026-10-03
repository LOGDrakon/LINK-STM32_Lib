#include "link_esp_at.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void raw_write(link_esp_at_t *e, const void *data, size_t len)
{
    HAL_UART_Transmit(e->huart, (uint8_t *)data, (uint16_t)len, 1000);
}

/* ---- Analyseur des réponses ESP-AT -------------------------------------- */

static void deliver(link_esp_at_t *e, int id, const uint8_t *data, size_t len);

static void on_line(link_esp_at_t *e, char *s)
{
    int id;
    if (!strcmp(s, "OK"))
        e->got_ok = true;
    else if (!strcmp(s, "ERROR") || !strcmp(s, "FAIL") || !strcmp(s, "SEND FAIL"))
        e->got_error = true;
    else if (!strcmp(s, "SEND OK"))
        e->got_send_ok = true;
    else if (!strcmp(s, "WIFI GOT IP"))
        e->got_ip = true;
    else if (sscanf(s, "%d,CONNECT", &id) == 1 && strstr(s, ",CONNECT") && id >= 0 && id < LINK_ESP_MAX_LINKS) {
        e->links[id].connected = true;
        link_channel_reset(&e->links[id].ch);
    } else if (sscanf(s, "%d,CLOSED", &id) == 1 && strstr(s, ",CLOSED") && id >= 0 && id < LINK_ESP_MAX_LINKS) {
        e->links[id].connected = false;
        link_channel_reset(&e->links[id].ch); /* détruit la session */
    }
}

/* "+IPD,<id>,<len>[,<ip>,<port>]:" */
static void on_ipd_header(link_esp_at_t *e)
{
    char *p = e->line + 5;
    e->ipd_id = (int)strtol(p, &p, 10);
    if (*p == ',')
        p++;
    e->ipd_remaining = (uint16_t)strtoul(p, &p, 10);
    e->ipd_ip[0] = 0;
    e->ipd_port = 0;
    if (*p == ',') {
        char *ip = ++p, *comma = strchr(p, ',');
        if (comma) {
            size_t n = (size_t)(comma - ip);
            if (n >= sizeof e->ipd_ip)
                n = sizeof e->ipd_ip - 1;
            memcpy(e->ipd_ip, ip, n);
            e->ipd_ip[n] = 0;
            e->ipd_port = (uint16_t)strtoul(comma + 1, NULL, 10);
        }
    }
    e->udp_len = 0;
}

static void feed(link_esp_at_t *e, uint8_t b)
{
    if (e->ipd_remaining) {
        deliver(e, e->ipd_id, &b, 1);
        if (--e->ipd_remaining == 0 && e->ipd_id == LINK_ESP_UDP_LINK) {
            if (link_is_discover_request(e->udp_buf, e->udp_len) && e->ipd_ip[0]) {
                e->discover_pending = true;
                strcpy(e->discover_ip, e->ipd_ip);
                e->discover_port = e->ipd_port;
            }
        }
        return;
    }
    if (e->line_len == 0 && b == '>') {
        e->got_prompt = true;
        return;
    }
    if (b == '\r')
        return;
    if (b == '\n') {
        e->line[e->line_len] = 0;
        if (e->line_len)
            on_line(e, e->line);
        e->line_len = 0;
        return;
    }
    if (e->line_len < sizeof e->line - 1)
        e->line[e->line_len++] = (char)b;
    if (b == ':' && e->line_len > 5 && !memcmp(e->line, "+IPD,", 5)) {
        e->line[e->line_len] = 0;
        on_ipd_header(e);
        e->line_len = 0;
    }
}

static void pump(link_esp_at_t *e)
{
    uint8_t buf[64];
    size_t n;
    while ((n = link_ring_pop(&e->ring, buf, sizeof buf)) > 0)
        for (size_t i = 0; i < n; i++)
            feed(e, buf[i]);
}

static bool wait_flag(link_esp_at_t *e, volatile bool *flag, uint32_t timeout_ms)
{
    uint32_t start = HAL_GetTick();
    while (!*flag && !e->got_error) {
        pump(e);
        if (HAL_GetTick() - start > timeout_ms)
            return false;
    }
    return *flag;
}

static bool at_cmd(link_esp_at_t *e, const char *cmd, uint32_t timeout_ms)
{
    e->got_ok = e->got_error = false;
    raw_write(e, cmd, strlen(cmd));
    raw_write(e, "\r\n", 2);
    return wait_flag(e, &e->got_ok, timeout_ms);
}

/* ---- Émission ------------------------------------------------------------ */

static int esp_send(link_esp_at_t *e, int id, const char *ip, uint16_t port, const uint8_t *data, size_t len)
{
    char cmd[96];
    int ret = 0;

    e->in_send = true;
    while (len && ret == 0) {
        size_t n = len > 2048 ? 2048 : len;
        if (ip)
            snprintf(cmd, sizeof cmd, "AT+CIPSEND=%d,%u,\"%s\",%u", id, (unsigned)n, ip, (unsigned)port);
        else
            snprintf(cmd, sizeof cmd, "AT+CIPSEND=%d,%u", id, (unsigned)n);
        e->got_ok = e->got_error = e->got_prompt = e->got_send_ok = false;
        raw_write(e, cmd, strlen(cmd));
        raw_write(e, "\r\n", 2);
        if (!wait_flag(e, &e->got_prompt, 2000)) {
            ret = -1;
            break;
        }
        raw_write(e, data, n);
        if (!wait_flag(e, &e->got_send_ok, 5000))
            ret = -1;
        data += n;
        len -= n;
    }
    e->in_send = false;
    return ret;
}

static int link_write(void *ctx, const uint8_t *data, size_t len)
{
    link_esp_link_t *l = ctx;
    if (!l->connected)
        return -1;
    return esp_send(l->esp, l->id, NULL, 0, data, len);
}

/* ---- Réception ----------------------------------------------------------- */

static void deliver(link_esp_at_t *e, int id, const uint8_t *data, size_t len)
{
    if (id == LINK_ESP_UDP_LINK) {
        if (e->udp_len + len <= sizeof e->udp_buf) {
            memcpy(e->udp_buf + e->udp_len, data, len);
            e->udp_len = (uint16_t)(e->udp_len + len);
        }
        return;
    }
    if (id < 0 || id >= LINK_ESP_MAX_LINKS)
        return;
    if (e->in_send) {
        /* Pas de traitement réentrant pendant un envoi : on met de côté
         * (format : id, octet). Traité au prochain link_esp_at_poll(). */
        for (size_t i = 0; i < len && (size_t)e->defer_len + 2u <= sizeof e->defer; i++) {
            e->defer[e->defer_len++] = (uint8_t)id;
            e->defer[e->defer_len++] = data[i];
        }
        return;
    }
    link_channel_input(&e->links[id].ch, data, len);
}

/* ---- API ----------------------------------------------------------------- */

static HAL_StatusTypeDef start_rx(link_esp_at_t *e)
{
    e->dma_pos = 0;
    HAL_StatusTypeDef st = HAL_UARTEx_ReceiveToIdle_DMA(e->huart, e->dma, sizeof e->dma);
    if (st == HAL_OK && e->huart->hdmarx)
        __HAL_DMA_DISABLE_IT(e->huart->hdmarx, DMA_IT_HT);
    return st;
}

HAL_StatusTypeDef link_esp_at_init(link_esp_at_t *e, UART_HandleTypeDef *huart, link_device_t *dev)
{
    memset(e, 0, sizeof *e);
    e->huart = huart;
    e->dev = dev;
    e->tcp_port = LINK_DEFAULT_TCP_PORT;
    for (uint8_t i = 0; i < LINK_ESP_MAX_LINKS; i++) {
        link_transport_t t = {"WIFI", link_write, &e->links[i]};
        e->links[i].esp = e;
        e->links[i].id = i;
        link_channel_init(&e->links[i].ch, dev, &t);
    }
    return start_rx(e);
}

int link_esp_at_connect(link_esp_at_t *e, const char *ssid, const char *password, const char *hostname)
{
    char cmd[160];

    HAL_Delay(500);
    if (!at_cmd(e, "AT", 1000) && !at_cmd(e, "AT", 1000))
        return -1;
    at_cmd(e, "ATE0", 1000);
    if (!at_cmd(e, "AT+CWMODE=1", 2000))
        return -2;
    snprintf(cmd, sizeof cmd, "AT+CWJAP=\"%s\",\"%s\"", ssid, password);
    if (!at_cmd(e, cmd, 20000))
        return -3;
    if (!at_cmd(e, "AT+CIPMUX=1", 2000) || !at_cmd(e, "AT+CIPDINFO=1", 2000))
        return -4;
    at_cmd(e, "AT+CIPSERVERMAXCONN=4", 2000);
    snprintf(cmd, sizeof cmd, "AT+CIPSERVER=1,%u", (unsigned)e->tcp_port);
    if (!at_cmd(e, cmd, 2000))
        return -5;
    /* Délai d'inactivité TCP : 180 s. */
    at_cmd(e, "AT+CIPSTO=180", 2000);
    /* Socket UDP de découverte, mode 2 : le pair distant peut changer. */
    snprintf(cmd, sizeof cmd, "AT+CIPSTART=%d,\"UDP\",\"255.255.255.255\",%u,%u,2", LINK_ESP_UDP_LINK,
             (unsigned)LINK_DISCOVERY_UDP_PORT, (unsigned)LINK_DISCOVERY_UDP_PORT);
    at_cmd(e, cmd, 3000);
    if (hostname) {
        snprintf(cmd, sizeof cmd, "AT+MDNS=1,\"%s\",\"_link\",%u", hostname, (unsigned)e->tcp_port);
        at_cmd(e, cmd, 3000); /* facultatif */
    }
    e->ready = true;
    return 0;
}

void link_esp_at_rx_event(link_esp_at_t *e, UART_HandleTypeDef *huart, uint16_t size)
{
    if (huart != e->huart)
        return;
    if (size > e->dma_pos) {
        link_ring_push(&e->ring, &e->dma[e->dma_pos], size - e->dma_pos);
    } else if (size < e->dma_pos) {
        link_ring_push(&e->ring, &e->dma[e->dma_pos], sizeof e->dma - e->dma_pos);
        link_ring_push(&e->ring, e->dma, size);
    }
    e->dma_pos = size == sizeof e->dma ? 0 : size;
    if (e->huart->hdmarx && e->huart->hdmarx->Init.Mode != DMA_CIRCULAR)
        start_rx(e);
}

void link_esp_at_poll(link_esp_at_t *e)
{
    pump(e);

    if (e->defer_len) {
        /* Recopie locale : de nouvelles données peuvent être différées pendant le traitement. */
        static uint8_t local[LINK_ESP_DEFER_SIZE]; /* hors pile (pile CubeMX = 1 Ko) */
        uint16_t n = e->defer_len;
        memcpy(local, e->defer, n);
        e->defer_len = 0;
        for (uint16_t i = 0; i + 1 < n; i += 2)
            link_channel_input(&e->links[local[i]].ch, &local[i + 1], 1);
    }

    if (e->discover_pending) {
        uint8_t resp[192];
        size_t len = link_build_discover_response(e->dev, e->tcp_port, resp, sizeof resp);
        e->discover_pending = false;
        if (len)
            esp_send(e, LINK_ESP_UDP_LINK, e->discover_ip, e->discover_port, resp, len);
    }
}
