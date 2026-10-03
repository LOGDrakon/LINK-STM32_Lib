/*
 * LINK Device — configuration de compilation.
 *
 * Toutes les valeurs peuvent être surchargées dans un fichier
 * "link_user_config.h" (activé avec -DLINK_USER_CONFIG) ou par -D.
 */
#ifndef LINK_CONFIG_H
#define LINK_CONFIG_H

#ifdef LINK_USER_CONFIG
#include "link_user_config.h"
#endif

/* Taille maximale d'une trame décodée (en-tête + corps + CRC). */
#ifndef LINK_MAX_FRAME
#define LINK_MAX_FRAME 1024
#endif

/* Nombre maximal de champs (APP-ID + commande + arguments). */
#ifndef LINK_MAX_FIELDS
#define LINK_MAX_FIELDS 16
#endif

/* Nombre maximal de canaux simultanés (USB, UART, BLE, clients TCP...). */
#ifndef LINK_MAX_CHANNELS
#define LINK_MAX_CHANNELS 4
#endif

/* Itérations PBKDF2 minimales acceptées pour SETPWD / CHPWD. */
#ifndef LINK_MIN_KDF_ITERATIONS
#define LINK_MIN_KDF_ITERATIONS 10000u
#endif

/* Essais AUTH sans pénalité avant la temporisation exponentielle. */
#ifndef LINK_AUTH_FREE_ATTEMPTS
#define LINK_AUTH_FREE_ATTEMPTS 3u
#endif

/* Plafond de la temporisation anti force brute (secondes). */
#ifndef LINK_AUTH_MAX_DELAY_S
#define LINK_AUTH_MAX_DELAY_S 3600u
#endif

/* Autorise les commandes applicatives en trame v1 (texte) tant que le
 * device n'est pas provisionné. Mettre à 0 pour imposer v2. */
#ifndef LINK_V1_APP_COMMANDS
#define LINK_V1_APP_COMMANDS 1
#endif

/* Port TCP et port UDP de découverte (informatif, utilisé par les ports). */
#ifndef LINK_DEFAULT_TCP_PORT
#define LINK_DEFAULT_TCP_PORT 5000
#endif
#ifndef LINK_DISCOVERY_UDP_PORT
#define LINK_DISCOVERY_UDP_PORT 47800
#endif

/* Journalisation : définir LINK_LOG(fmt, ...) pour l'activer. */
#ifndef LINK_LOG
#define LINK_LOG(...) ((void)0)
#endif

#endif /* LINK_CONFIG_H */
