/*
 * Configuration LINK pour la cible (compiler avec -DLINK_USER_CONFIG).
 * Valeurs d'exemple pour une NUCLEO-L476RG (1 Mo de flash, pages de 2 Ko).
 */
#ifndef LINK_USER_CONFIG_H
#define LINK_USER_CONFIG_H

/* Dernière page de la banque 2 : réservez-la dans STM32L476RGTX_FLASH.ld. */
#define LINK_STM32_FLASH_ADDR 0x080FF800u
#define LINK_STM32_FLASH_PAGE 255u
#define LINK_STM32_FLASH_BANK FLASH_BANK_2

/* Exemple STM32F4 (secteur 7 de 128 Ko d'un F411/F446 512 Ko) :
 * #define LINK_STM32_FLASH_ADDR   0x08060000u
 * #define LINK_STM32_FLASH_SECTOR FLASH_SECTOR_7
 * Les F401/F411 n'ont pas de RNG : définir LINK_STM32_NO_RNG. */

/* RAM : chaque canal ≈ 2 x LINK_MAX_FRAME, plus ≈ 5 x LINK_MAX_FRAME partagés. */
#define LINK_MAX_FRAME 512

#endif
