/*
 * LINK Device — API publique.
 *
 * Usage minimal :
 *
 *   static const link_command_t cmds[] = {
 *       { "GETTEMP", on_gettemp, 0 },
 *   };
 *   static const link_device_config_t cfg = {
 *       .app_id = "DRAGON", .model = "Dragon-Sensor", .fw_version = "1.0.0",
 *       .commands = cmds, .command_count = 1,
 *   };
 *   static link_device_t dev;
 *   static link_channel_t usb;
 *
 *   link_device_init(&dev, &cfg);
 *   link_channel_init(&usb, &dev, &(link_transport_t){ "USB", usb_write, NULL });
 *   ...
 *   // à chaque réception d'octets (hors interruption) :
 *   link_channel_input(&usb, data, len);
 *
 * La pile n'utilise aucune allocation dynamique (hors backend crypto).
 * Les fonctions ne sont pas réentrantes : appelez-les depuis la boucle
 * principale (ou une seule tâche RTOS), jamais depuis une interruption.
 */
#ifndef LINK_H
#define LINK_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "link_config.h"
#include "link_crypto.h"

#ifdef __cplusplus
extern "C" {
#endif

#define LINK_PROTOCOL_STRING "LINKv2.0"
#define LINK_V2_MAGIC 0xB2u

#define LINK_FLAG_ENC 0x01u
#define LINK_FLAG_RESP 0x02u
#define LINK_FLAG_EVENT 0x04u

#define LINK_V2_HEADER_LEN 6u
#define LINK_V2_CRC_LEN 2u
#define LINK_V2_ENC_OVERHEAD (4u + LINK_GCM_TAG_LEN)
/* Taille maximale encodée en COBS (+ délimiteur). */
#define LINK_MAX_WIRE (LINK_MAX_FRAME + LINK_MAX_FRAME / 254u + 2u)

#define LINK_SALT_LEN 16u
#define LINK_VERIFIER_LEN 32u
#define LINK_NONCE_LEN 16u
#define LINK_FP_HEX_LEN 16u

typedef struct link_device link_device_t;
typedef struct link_channel link_channel_t;
typedef struct link_request link_request_t;

/* Transport : une fonction d'écriture d'octets bruts. */
typedef struct {
    const char *name; /* "USB", "UART", "BLE", "WIFI"... */
    int (*write)(void *ctx, const uint8_t *data, size_t len); /* 0 = OK */
    void *ctx;
} link_transport_t;

typedef void (*link_cmd_handler_t)(link_request_t *req, void *user);

/* Drapeaux de commande applicative. */
#define LINK_CMD_PUBLIC 0x01u /* exécutable sans authentification */

typedef struct {
    const char *name;
    link_cmd_handler_t handler;
    uint8_t flags;
} link_command_t;

typedef struct {
    const char *app_id;      /* ex. "DRAGON" */
    const char *model;       /* ex. "Dragon-Sensor" */
    const char *fw_version;  /* ex. "1.0.0" */
    const char *name;        /* nom convivial (découverte), optionnel */
    const char *transports;  /* ex. "USB,BLE,WIFI", optionnel */
    const link_command_t *commands;
    size_t command_count;
    void *user;              /* passé aux handlers */
} link_device_config_t;

/* Données persistantes (identité, mot de passe, compteur d'échecs). */
typedef struct {
    uint32_t magic;
    uint16_t version;
    uint16_t size;
    uint8_t id_priv[LINK_EC_PRIV_LEN];
    uint8_t id_pub[LINK_EC_PUB_LEN];
    uint8_t provisioned;
    uint8_t salt[LINK_SALT_LEN];
    uint8_t reserved[2];
    uint32_t iterations;
    uint8_t verifier[LINK_VERIFIER_LEN];
    uint32_t auth_failures;
    uint32_t crc32;
} link_persist_t;

typedef enum {
    LINK_SESSION_NONE = 0,
    LINK_SESSION_SECURE = 1,
} link_session_state_t;

typedef struct {
    link_session_state_t state;
    bool authenticated;
    uint8_t th[LINK_SHA256_LEN];
    uint8_t k_rx[LINK_AES_KEY_LEN], k_tx[LINK_AES_KEY_LEN];
    uint8_t iv_rx[LINK_GCM_IV_LEN], iv_tx[LINK_GCM_IV_LEN];
    uint32_t ctr_rx, ctr_tx;
} link_session_t;

struct link_request {
    link_channel_t *ch;
    uint8_t version;      /* 1 = texte, 2 = binaire */
    uint16_t seq;
    bool encrypted;
    uint8_t argc;         /* nombre d'arguments (hors APP-ID et commande) */
    const char *app_id;
    const char *command;
    const char *argv[LINK_MAX_FIELDS];
    uint16_t arg_len[LINK_MAX_FIELDS];
    bool replied;
};

struct link_channel {
    link_device_t *dev;
    link_transport_t transport;
    link_session_t session;
    bool peer_v2;          /* le pair a déjà parlé v2 */
    uint16_t event_seq;
    /* Réception */
    uint8_t rx[LINK_MAX_WIRE];
    size_t rx_len;
    bool rx_overflow;
    /* Émission : corps en construction (format champs v2) */
    uint8_t tx_body[LINK_MAX_FRAME];
    size_t tx_body_len;
    bool tx_error;
    link_channel_t *next;
};

struct link_device {
    const link_device_config_t *cfg;
    link_persist_t persist;
    char uid[40];
    char fingerprint[LINK_FP_HEX_LEN + 1];
    uint32_t auth_next_allowed_ms;
    link_channel_t *channels;
    /* Tampons de travail partagés (la pile n'est pas réentrante) */
    uint8_t work[LINK_MAX_FRAME];
    uint8_t plain[LINK_MAX_FRAME];
    char fields[LINK_MAX_FRAME + LINK_MAX_FIELDS];
    uint8_t tx_frame[LINK_MAX_FRAME];
    uint8_t tx_wire[LINK_MAX_WIRE];
};

/* ---- Initialisation ---------------------------------------------------- */

/* Charge l'état persistant (ou génère l'identité au premier démarrage). */
int link_device_init(link_device_t *dev, const link_device_config_t *cfg);

/* Provisioning usine : injecte un vérificateur PBKDF2 (salt/itérations/K_pwd). */
int link_device_set_password_verifier(link_device_t *dev, const uint8_t salt[LINK_SALT_LEN],
                                      uint32_t iterations,
                                      const uint8_t verifier[LINK_VERIFIER_LEN]);

/* Réinitialisation usine (bouton physique...). */
int link_device_factory_reset(link_device_t *dev, bool new_identity);

void link_channel_init(link_channel_t *ch, link_device_t *dev, const link_transport_t *transport);

/* Termine la session du canal (déconnexion TCP/BLE, câble USB retiré...). */
void link_channel_reset(link_channel_t *ch);

/* Injecte des octets reçus ; traite et répond aux trames complètes. */
void link_channel_input(link_channel_t *ch, const uint8_t *data, size_t len);

/* ---- Réponses (dans un handler) ---------------------------------------- */

void link_reply_begin(link_request_t *req);
void link_reply_arg(link_request_t *req, const char *arg);
void link_reply_arg_bin(link_request_t *req, const uint8_t *data, size_t len);
void link_reply_arg_hex(link_request_t *req, const uint8_t *data, size_t len);
void link_reply_argf(link_request_t *req, const char *fmt, ...);
int link_reply_end(link_request_t *req);

/* Raccourcis : RETURN <cmd> OK  /  RETURN <cmd> ERR <code> */
int link_reply_ok(link_request_t *req);
int link_reply_err(link_request_t *req, const char *code);

/* ---- Évènements non sollicités ----------------------------------------- */

/* Envoie "<APP-ID> <event> <args...>" avec le drapeau EVENT (v2) ou en texte (v1).
 * Sur un canal sécurisé, l'évènement est chiffré et n'est envoyé que si le
 * canal est authentifié (ou le device non provisionné). */
int link_send_event(link_channel_t *ch, const char *event, size_t argc, const char *const *argv);

/* ---- Découverte réseau ------------------------------------------------- */

/* Construit la réponse texte à "LINK\x1fDISCOVER\0" (UDP). Retourne la longueur. */
size_t link_build_discover_response(link_device_t *dev, uint16_t tcp_port, uint8_t *out, size_t cap);

/* Retourne true si le datagramme est une requête DISCOVER. */
bool link_is_discover_request(const uint8_t *data, size_t len);

/* ---- Utilitaires (exposés pour les tests et les ports) ----------------- */

size_t link_cobs_encode(const uint8_t *in, size_t len, uint8_t *out, size_t cap);
/* Retourne la longueur décodée ou (size_t)-1 en cas d'erreur. */
size_t link_cobs_decode(const uint8_t *in, size_t len, uint8_t *out, size_t cap);
uint16_t link_crc16(const uint8_t *data, size_t len);
uint32_t link_crc32(const uint8_t *data, size_t len);
bool link_channel_is_authenticated(const link_channel_t *ch);
bool link_device_is_provisioned(const link_device_t *dev);

#ifdef __cplusplus
}
#endif

#endif /* LINK_H */
