/*
 * LINK Device — interface cryptographique.
 *
 * Implémentation par défaut : link/crypto/link_crypto_mbedtls.c (mbedTLS 2.28 / 3.x,
 * fourni par STM32Cube dans Middlewares/Third_Party/mbedTLS).
 * Peut être remplacée par une implémentation matérielle (PKA/AES STM32, cmox, SE050...).
 *
 * Toutes les fonctions retournent 0 en cas de succès.
 */
#ifndef LINK_CRYPTO_H
#define LINK_CRYPTO_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define LINK_EC_PRIV_LEN 32
#define LINK_EC_PUB_LEN 65 /* 0x04 || X || Y (P-256 non compressée) */
#define LINK_EC_SIG_LEN 64 /* r || s */
#define LINK_SHA256_LEN 32
#define LINK_AES_KEY_LEN 16
#define LINK_GCM_IV_LEN 12
#define LINK_GCM_TAG_LEN 16

int link_crypto_init(void);
int link_random(uint8_t *out, size_t len);

void link_sha256(const uint8_t *data, size_t len, uint8_t out[LINK_SHA256_LEN]);
void link_hmac_sha256(const uint8_t *key, size_t key_len,
                      const uint8_t *data, size_t len,
                      uint8_t out[LINK_SHA256_LEN]);

int link_ec_keygen(uint8_t priv[LINK_EC_PRIV_LEN], uint8_t pub[LINK_EC_PUB_LEN]);
int link_ecdh(const uint8_t priv[LINK_EC_PRIV_LEN],
              const uint8_t peer_pub[LINK_EC_PUB_LEN],
              uint8_t shared[32]);
int link_ecdsa_sign(const uint8_t priv[LINK_EC_PRIV_LEN],
                    const uint8_t hash[LINK_SHA256_LEN],
                    uint8_t sig[LINK_EC_SIG_LEN]);
int link_ecdsa_verify(const uint8_t pub[LINK_EC_PUB_LEN],
                      const uint8_t hash[LINK_SHA256_LEN],
                      const uint8_t sig[LINK_EC_SIG_LEN]);

int link_aes_gcm_encrypt(const uint8_t key[LINK_AES_KEY_LEN],
                         const uint8_t iv[LINK_GCM_IV_LEN],
                         const uint8_t *aad, size_t aad_len,
                         const uint8_t *in, size_t len, uint8_t *out,
                         uint8_t tag[LINK_GCM_TAG_LEN]);
/* Retourne 0 uniquement si le tag est valide. */
int link_aes_gcm_decrypt(const uint8_t key[LINK_AES_KEY_LEN],
                         const uint8_t iv[LINK_GCM_IV_LEN],
                         const uint8_t *aad, size_t aad_len,
                         const uint8_t *in, size_t len, uint8_t *out,
                         const uint8_t tag[LINK_GCM_TAG_LEN]);

/* Utilisé par les outils / tests (côté device on ne fait jamais de PBKDF2). */
int link_pbkdf2_sha256(const uint8_t *pwd, size_t pwd_len,
                       const uint8_t *salt, size_t salt_len,
                       uint32_t iterations, uint8_t *out, size_t out_len);

/* Fonctions génériques (link_crypto_common.c). */
void link_hkdf_sha256(const uint8_t *salt, size_t salt_len,
                      const uint8_t *ikm, size_t ikm_len,
                      const uint8_t *info, size_t info_len,
                      uint8_t *out, size_t out_len);
int link_ct_equal(const uint8_t *a, const uint8_t *b, size_t len);
void link_zeroize(void *p, size_t len);

#ifdef __cplusplus
}
#endif

#endif /* LINK_CRYPTO_H */
