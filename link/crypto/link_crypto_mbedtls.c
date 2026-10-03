/*
 * LINK Device — backend cryptographique mbedTLS (2.28.x et 3.x).
 *
 * Modules mbedTLS requis : ECP (SECP256R1), ECDH, ECDSA, BIGNUM, SHA256, MD,
 * GCM, AES, CTR_DRBG, ENTROPY (désactivable, on amorce via link_port_entropy),
 * PKCS5 (uniquement pour link_pbkdf2_sha256, tests/outils).
 */
#include <string.h>

#include "link/link_crypto.h"
#include "link/link_port.h"

#include "mbedtls/version.h"
#include "mbedtls/ctr_drbg.h"
#include "mbedtls/ecdh.h"
#include "mbedtls/ecdsa.h"
#include "mbedtls/ecp.h"
#include "mbedtls/gcm.h"
#include "mbedtls/md.h"
#include "mbedtls/sha256.h"
#if defined(MBEDTLS_PKCS5_C)
#include "mbedtls/pkcs5.h"
#endif


static mbedtls_ctr_drbg_context s_drbg;
static int s_ready;

static int entropy_cb(void *ctx, unsigned char *out, size_t len)
{
    (void)ctx;
    return link_port_entropy(out, len) == 0 ? 0 : -1;
}

int link_crypto_init(void)
{
    static const unsigned char pers[] = "LINKv2-device";

    if (s_ready)
        return 0;
    mbedtls_ctr_drbg_init(&s_drbg);
    if (mbedtls_ctr_drbg_seed(&s_drbg, entropy_cb, NULL, pers, sizeof pers - 1) != 0)
        return -1;
    mbedtls_ctr_drbg_set_prediction_resistance(&s_drbg, MBEDTLS_CTR_DRBG_PR_OFF);
    s_ready = 1;
    return 0;
}

static int rng(void *ctx, unsigned char *out, size_t len)
{
    (void)ctx;
    return mbedtls_ctr_drbg_random(&s_drbg, out, len);
}

int link_random(uint8_t *out, size_t len)
{
    if (!s_ready && link_crypto_init() != 0)
        return -1;
    return mbedtls_ctr_drbg_random(&s_drbg, out, len) == 0 ? 0 : -1;
}

void link_sha256(const uint8_t *data, size_t len, uint8_t out[LINK_SHA256_LEN])
{
#if MBEDTLS_VERSION_MAJOR >= 3
    mbedtls_sha256(data, len, out, 0);
#else
    mbedtls_sha256_ret(data, len, out, 0);
#endif
}

void link_hmac_sha256(const uint8_t *key, size_t key_len,
                      const uint8_t *data, size_t len,
                      uint8_t out[LINK_SHA256_LEN])
{
    mbedtls_md_hmac(mbedtls_md_info_from_type(MBEDTLS_MD_SHA256), key, key_len, data, len, out);
}

int link_pbkdf2_sha256(const uint8_t *pwd, size_t pwd_len,
                       const uint8_t *salt, size_t salt_len,
                       uint32_t iterations, uint8_t *out, size_t out_len)
{
#if defined(MBEDTLS_PKCS5_C)
#if MBEDTLS_VERSION_MAJOR >= 3
    return mbedtls_pkcs5_pbkdf2_hmac_ext(MBEDTLS_MD_SHA256, pwd, pwd_len, salt, salt_len,
                                         iterations, (uint32_t)out_len, out);
#else
    mbedtls_md_context_t md;
    int ret;
    mbedtls_md_init(&md);
    ret = mbedtls_md_setup(&md, mbedtls_md_info_from_type(MBEDTLS_MD_SHA256), 1);
    if (ret == 0)
        ret = mbedtls_pkcs5_pbkdf2_hmac(&md, pwd, pwd_len, salt, salt_len, iterations,
                                        (uint32_t)out_len, out);
    mbedtls_md_free(&md);
    return ret;
#endif
#else
    (void)pwd; (void)pwd_len; (void)salt; (void)salt_len; (void)iterations; (void)out; (void)out_len;
    return -1;
#endif
}

/* ---- ECC P-256 -------------------------------------------------------- */

static int load_group(mbedtls_ecp_group *grp)
{
    mbedtls_ecp_group_init(grp);
    return mbedtls_ecp_group_load(grp, MBEDTLS_ECP_DP_SECP256R1);
}

int link_ec_keygen(uint8_t priv[LINK_EC_PRIV_LEN], uint8_t pub[LINK_EC_PUB_LEN])
{
    mbedtls_ecp_group grp;
    mbedtls_mpi d;
    mbedtls_ecp_point q;
    size_t olen = 0;
    int ret;

    if (!s_ready && link_crypto_init() != 0)
        return -1;
    mbedtls_mpi_init(&d);
    mbedtls_ecp_point_init(&q);
    ret = load_group(&grp);
    if (ret == 0)
        ret = mbedtls_ecp_gen_keypair(&grp, &d, &q, rng, NULL);
    if (ret == 0)
        ret = mbedtls_mpi_write_binary(&d, priv, LINK_EC_PRIV_LEN);
    if (ret == 0)
        ret = mbedtls_ecp_point_write_binary(&grp, &q, MBEDTLS_ECP_PF_UNCOMPRESSED, &olen,
                                             pub, LINK_EC_PUB_LEN);
    if (ret == 0 && olen != LINK_EC_PUB_LEN)
        ret = -1;
    mbedtls_mpi_free(&d);
    mbedtls_ecp_point_free(&q);
    mbedtls_ecp_group_free(&grp);
    return ret == 0 ? 0 : -1;
}

int link_ecdh(const uint8_t priv[LINK_EC_PRIV_LEN], const uint8_t peer_pub[LINK_EC_PUB_LEN],
              uint8_t shared[32])
{
    mbedtls_ecp_group grp;
    mbedtls_mpi d, z;
    mbedtls_ecp_point q;
    int ret;

    if (!s_ready && link_crypto_init() != 0)
        return -1;
    mbedtls_mpi_init(&d);
    mbedtls_mpi_init(&z);
    mbedtls_ecp_point_init(&q);
    ret = load_group(&grp);
    if (ret == 0)
        ret = mbedtls_mpi_read_binary(&d, priv, LINK_EC_PRIV_LEN);
    if (ret == 0)
        ret = mbedtls_ecp_point_read_binary(&grp, &q, peer_pub, LINK_EC_PUB_LEN);
    if (ret == 0)
        ret = mbedtls_ecp_check_pubkey(&grp, &q); /* rejette les points invalides */
    if (ret == 0)
        ret = mbedtls_ecdh_compute_shared(&grp, &z, &q, &d, rng, NULL);
    if (ret == 0)
        ret = mbedtls_mpi_write_binary(&z, shared, 32);
    mbedtls_mpi_free(&d);
    mbedtls_mpi_free(&z);
    mbedtls_ecp_point_free(&q);
    mbedtls_ecp_group_free(&grp);
    return ret == 0 ? 0 : -1;
}

int link_ecdsa_sign(const uint8_t priv[LINK_EC_PRIV_LEN], const uint8_t hash[LINK_SHA256_LEN],
                    uint8_t sig[LINK_EC_SIG_LEN])
{
    mbedtls_ecp_group grp;
    mbedtls_mpi d, r, s;
    int ret;

    if (!s_ready && link_crypto_init() != 0)
        return -1;
    mbedtls_mpi_init(&d);
    mbedtls_mpi_init(&r);
    mbedtls_mpi_init(&s);
    ret = load_group(&grp);
    if (ret == 0)
        ret = mbedtls_mpi_read_binary(&d, priv, LINK_EC_PRIV_LEN);
    if (ret == 0)
        ret = mbedtls_ecdsa_sign(&grp, &r, &s, &d, hash, LINK_SHA256_LEN, rng, NULL);
    if (ret == 0)
        ret = mbedtls_mpi_write_binary(&r, sig, 32);
    if (ret == 0)
        ret = mbedtls_mpi_write_binary(&s, sig + 32, 32);
    mbedtls_mpi_free(&d);
    mbedtls_mpi_free(&r);
    mbedtls_mpi_free(&s);
    mbedtls_ecp_group_free(&grp);
    return ret == 0 ? 0 : -1;
}

int link_ecdsa_verify(const uint8_t pub[LINK_EC_PUB_LEN], const uint8_t hash[LINK_SHA256_LEN],
                      const uint8_t sig[LINK_EC_SIG_LEN])
{
    mbedtls_ecp_group grp;
    mbedtls_mpi r, s;
    mbedtls_ecp_point q;
    int ret;

    mbedtls_mpi_init(&r);
    mbedtls_mpi_init(&s);
    mbedtls_ecp_point_init(&q);
    ret = load_group(&grp);
    if (ret == 0)
        ret = mbedtls_ecp_point_read_binary(&grp, &q, pub, LINK_EC_PUB_LEN);
    if (ret == 0)
        ret = mbedtls_mpi_read_binary(&r, sig, 32);
    if (ret == 0)
        ret = mbedtls_mpi_read_binary(&s, sig + 32, 32);
    if (ret == 0)
        ret = mbedtls_ecdsa_verify(&grp, hash, LINK_SHA256_LEN, &q, &r, &s);
    mbedtls_mpi_free(&r);
    mbedtls_mpi_free(&s);
    mbedtls_ecp_point_free(&q);
    mbedtls_ecp_group_free(&grp);
    return ret == 0 ? 0 : -1;
}

/* ---- AES-128-GCM ------------------------------------------------------ */

int link_aes_gcm_encrypt(const uint8_t key[LINK_AES_KEY_LEN], const uint8_t iv[LINK_GCM_IV_LEN],
                         const uint8_t *aad, size_t aad_len, const uint8_t *in, size_t len,
                         uint8_t *out, uint8_t tag[LINK_GCM_TAG_LEN])
{
    mbedtls_gcm_context gcm;
    int ret;

    mbedtls_gcm_init(&gcm);
    ret = mbedtls_gcm_setkey(&gcm, MBEDTLS_CIPHER_ID_AES, key, LINK_AES_KEY_LEN * 8);
    if (ret == 0)
        ret = mbedtls_gcm_crypt_and_tag(&gcm, MBEDTLS_GCM_ENCRYPT, len, iv, LINK_GCM_IV_LEN,
                                        aad, aad_len, in, out, LINK_GCM_TAG_LEN, tag);
    mbedtls_gcm_free(&gcm);
    return ret == 0 ? 0 : -1;
}

int link_aes_gcm_decrypt(const uint8_t key[LINK_AES_KEY_LEN], const uint8_t iv[LINK_GCM_IV_LEN],
                         const uint8_t *aad, size_t aad_len, const uint8_t *in, size_t len,
                         uint8_t *out, const uint8_t tag[LINK_GCM_TAG_LEN])
{
    mbedtls_gcm_context gcm;
    int ret;

    mbedtls_gcm_init(&gcm);
    ret = mbedtls_gcm_setkey(&gcm, MBEDTLS_CIPHER_ID_AES, key, LINK_AES_KEY_LEN * 8);
    if (ret == 0)
        ret = mbedtls_gcm_auth_decrypt(&gcm, len, iv, LINK_GCM_IV_LEN, aad, aad_len, tag,
                                       LINK_GCM_TAG_LEN, in, out);
    mbedtls_gcm_free(&gcm);
    return ret == 0 ? 0 : -1;
}
