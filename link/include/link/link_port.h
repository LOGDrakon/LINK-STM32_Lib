/*
 * LINK Device — fonctions à fournir par la plateforme (port).
 *
 * Implémentations fournies : ports/stm32 (HAL STM32Cube) et ports/posix (hôte).
 */
#ifndef LINK_PORT_H
#define LINK_PORT_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Horloge monotone en millisecondes (HAL_GetTick sur STM32). */
uint32_t link_port_millis(void);

/* Entropie matérielle (TRNG). Doit retourner 0 en cas de succès.
 * Sert uniquement à amorcer le DRBG : une source réellement aléatoire
 * est indispensable à la sécurité de la session. */
int link_port_entropy(uint8_t *out, size_t len);

/* Stockage persistant d'un bloc unique (flash, EEPROM, fichier).
 * read : retourne 0 si un bloc de 'len' octets a été lu, <0 sinon.
 * write: retourne 0 en cas de succès. */
int link_port_storage_read(void *buf, size_t len);
int link_port_storage_write(const void *buf, size_t len);

/* Identifiant unique du device (ex. UID 96 bits STM32 en hexadécimal). */
void link_port_get_uid(char *out, size_t cap);

#ifdef __cplusplus
}
#endif

#endif /* LINK_PORT_H */
