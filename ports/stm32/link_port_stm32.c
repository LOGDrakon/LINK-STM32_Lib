/*
 * LINK Device — port STM32 (HAL STM32Cube).
 *
 * Fournit : horloge (HAL_GetTick), entropie (périphérique RNG), UID 96 bits,
 * stockage persistant dans une page/secteur flash dédié.
 *
 * Configuration (link_user_config.h ou -D) :
 *   LINK_STM32_FLASH_ADDR    adresse de la zone réservée (ex. 0x0807F800)
 *   LINK_STM32_FLASH_SECTOR  (F2/F4/F7) numéro de secteur à effacer
 *   LINK_STM32_FLASH_PAGE    (L4/G0/G4/WB/WL/U5) numéro de page
 *   LINK_STM32_FLASH_BANK    (si double banque) FLASH_BANK_1 / FLASH_BANK_2
 *   LINK_STM32_NO_RNG        à définir si le MCU n'a pas de RNG (F401/F411...) :
 *                            fournissez alors link_stm32_user_entropy().
 *
 * Réservez la zone dans le script de liaison (.ld) pour que le firmware ne
 * l'occupe jamais, et activez la protection en lecture (RDP niveau 1 ou 2)
 * en production pour protéger la clé d'identité et le vérificateur.
 */
#include <stdio.h>
#include <string.h>

#include "main.h" /* généré par STM32CubeMX : inclut le HAL de la famille */

#include "link/link_config.h"
#include "link/link_port.h"

#ifndef LINK_STM32_FLASH_ADDR
#error "Définissez LINK_STM32_FLASH_ADDR (zone flash réservée au stockage LINK)"
#endif

uint32_t link_port_millis(void)
{
    return HAL_GetTick();
}

/* ---- Entropie ---------------------------------------------------------- */

#ifndef LINK_STM32_NO_RNG
extern RNG_HandleTypeDef hrng;

int link_port_entropy(uint8_t *out, size_t len)
{
    while (len) {
        uint32_t v;
        if (HAL_RNG_GenerateRandomNumber(&hrng, &v) != HAL_OK)
            return -1;
        size_t n = len < 4 ? len : 4;
        memcpy(out, &v, n);
        out += n;
        len -= n;
    }
    return 0;
}
#else
/* À fournir par l'application (ex. ATECC608 / SE050, bruit ADC conditionné...). */
extern int link_stm32_user_entropy(uint8_t *out, size_t len);

int link_port_entropy(uint8_t *out, size_t len)
{
    return link_stm32_user_entropy(out, len);
}
#endif

/* ---- UID ---------------------------------------------------------------- */

void link_port_get_uid(char *out, size_t cap)
{
    snprintf(out, cap, "%08lX%08lX%08lX", (unsigned long)HAL_GetUIDw2(),
             (unsigned long)HAL_GetUIDw1(), (unsigned long)HAL_GetUIDw0());
}

/* ---- Stockage flash ------------------------------------------------------ */

int link_port_storage_read(void *buf, size_t len)
{
    const uint8_t *src = (const uint8_t *)LINK_STM32_FLASH_ADDR;
    size_t blank = 0;
    for (size_t i = 0; i < len; i++)
        blank += src[i] == 0xFF;
    if (blank == len)
        return -1; /* zone vierge */
    memcpy(buf, src, len);
    return 0;
}

static HAL_StatusTypeDef flash_erase(void)
{
    FLASH_EraseInitTypeDef erase = {0};
    uint32_t error = 0;

#if defined(LINK_STM32_FLASH_SECTOR)
    erase.TypeErase = FLASH_TYPEERASE_SECTORS;
    erase.Sector = LINK_STM32_FLASH_SECTOR;
    erase.NbSectors = 1;
#if defined(FLASH_VOLTAGE_RANGE_3)
    erase.VoltageRange = FLASH_VOLTAGE_RANGE_3;
#endif
#elif defined(LINK_STM32_FLASH_PAGE)
    erase.TypeErase = FLASH_TYPEERASE_PAGES;
    erase.Page = LINK_STM32_FLASH_PAGE;
    erase.NbPages = 1;
#else
#error "Définissez LINK_STM32_FLASH_SECTOR (F2/F4/F7) ou LINK_STM32_FLASH_PAGE (L4/G4/WB...)"
#endif
#if defined(LINK_STM32_FLASH_BANK)
    erase.Banks = LINK_STM32_FLASH_BANK;
#endif
    return HAL_FLASHEx_Erase(&erase, &error);
}

int link_port_storage_write(const void *buf, size_t len)
{
    const uint8_t *src = buf;
    HAL_StatusTypeDef st;
    uint32_t addr = LINK_STM32_FLASH_ADDR;

    HAL_FLASH_Unlock();
    st = flash_erase();

#if defined(FLASH_TYPEPROGRAM_DOUBLEWORD) && !defined(LINK_STM32_FLASH_SECTOR)
    /* Familles à programmation par double mot (L4, G4, WB, WL...) */
    for (size_t off = 0; st == HAL_OK && off < len; off += 8, addr += 8) {
        uint64_t dw = UINT64_MAX;
        memcpy(&dw, src + off, len - off < 8 ? len - off : 8);
        st = HAL_FLASH_Program(FLASH_TYPEPROGRAM_DOUBLEWORD, addr, dw);
    }
#else
    /* F2 / F4 / F7 : programmation par mot de 32 bits */
    for (size_t off = 0; st == HAL_OK && off < len; off += 4, addr += 4) {
        uint32_t w = UINT32_MAX;
        memcpy(&w, src + off, len - off < 4 ? len - off : 4);
        st = HAL_FLASH_Program(FLASH_TYPEPROGRAM_WORD, addr, w);
    }
#endif

    HAL_FLASH_Lock();
    if (st != HAL_OK)
        return -1;
    return memcmp((const void *)LINK_STM32_FLASH_ADDR, buf, len) == 0 ? 0 : -1;
}
