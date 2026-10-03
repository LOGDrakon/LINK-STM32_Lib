/*
 * LINK Device — primitives génériques construites sur link_hmac_sha256.
 */
#include <string.h>

#include "link/link_crypto.h"

void link_hkdf_sha256(const uint8_t *salt, size_t salt_len,
                      const uint8_t *ikm, size_t ikm_len,
                      const uint8_t *info, size_t info_len,
                      uint8_t *out, size_t out_len)
{
    uint8_t prk[LINK_SHA256_LEN];
    uint8_t t[LINK_SHA256_LEN];
    uint8_t buf[LINK_SHA256_LEN + 64 + 1];
    size_t t_len = 0, done = 0;
    uint8_t counter = 1;

    /* info est court (constante) : on le borne à 64 octets. */
    if (info_len > 64)
        info_len = 64;

    link_hmac_sha256(salt, salt_len, ikm, ikm_len, prk);

    while (done < out_len) {
        size_t n = 0;
        memcpy(buf, t, t_len);
        n += t_len;
        memcpy(buf + n, info, info_len);
        n += info_len;
        buf[n++] = counter++;
        link_hmac_sha256(prk, sizeof prk, buf, n, t);
        t_len = sizeof t;
        size_t take = out_len - done < sizeof t ? out_len - done : sizeof t;
        memcpy(out + done, t, take);
        done += take;
    }

    link_zeroize(prk, sizeof prk);
    link_zeroize(t, sizeof t);
    link_zeroize(buf, sizeof buf);
}

int link_ct_equal(const uint8_t *a, const uint8_t *b, size_t len)
{
    uint8_t diff = 0;
    for (size_t i = 0; i < len; i++)
        diff |= (uint8_t)(a[i] ^ b[i]);
    return diff == 0;
}

void link_zeroize(void *p, size_t len)
{
    volatile uint8_t *v = (volatile uint8_t *)p;
    while (len--)
        *v++ = 0;
}
