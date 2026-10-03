/*
 * Configuration mbedTLS minimale pour LINK (mbedTLS 2.28, STM32Cube
 * Middlewares/Third_Party/mbedTLS). Utilisation : -DMBEDTLS_CONFIG_FILE='"mbedtls_config_link.h"'
 *
 * Empreinte indicative (Cortex-M4, -Os) : ~45 Ko flash, ~6 Ko de tas pendant HELLO.
 * Pour mbedTLS 3.x, retirez les directives marquées [2.x].
 */
#ifndef MBEDTLS_CONFIG_LINK_H
#define MBEDTLS_CONFIG_LINK_H

/* Plateforme */
#define MBEDTLS_PLATFORM_C
#define MBEDTLS_NO_PLATFORM_ENTROPY      /* entropie fournie via link_port_entropy() */
#define MBEDTLS_HAVE_ASM

/* Hachage / MAC */
#define MBEDTLS_MD_C
#define MBEDTLS_SHA256_C
#define MBEDTLS_SHA256_SMALLER

/* Aléa */
#define MBEDTLS_CTR_DRBG_C
#define MBEDTLS_AES_C
#define MBEDTLS_AES_ROM_TABLES
#define MBEDTLS_AES_FEWER_TABLES

/* AEAD */
#define MBEDTLS_CIPHER_C
#define MBEDTLS_GCM_C

/* ECC P-256 */
#define MBEDTLS_BIGNUM_C
#define MBEDTLS_ECP_C
#define MBEDTLS_ECP_DP_SECP256R1_ENABLED
#define MBEDTLS_ECP_NIST_OPTIM
#define MBEDTLS_ECDH_C
#define MBEDTLS_ECDSA_C
#define MBEDTLS_ECP_WINDOW_SIZE 2        /* compromis RAM / vitesse */
#define MBEDTLS_ECP_FIXED_POINT_OPTIM 0
#define MBEDTLS_MPI_MAX_SIZE 48

/* Allocation : tas statique dédié (appeler mbedtls_memory_buffer_alloc_init
 * avec un tableau de ~8 Ko avant link_device_init) */
#define MBEDTLS_MEMORY_BUFFER_ALLOC_C
#define MBEDTLS_PLATFORM_MEMORY

#include "mbedtls/check_config.h" /* [2.x] */

#endif
