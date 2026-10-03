/*
 * LINK Device — cœur du protocole : tramage v1/v2, session sécurisée,
 * commandes standard, répartition des commandes applicatives.
 *
 * Spécification : docs/LINK_Protocol_v2.md
 */
#include <stdarg.h>
#include <stdio.h>
#include <string.h>

#include "link/link.h"
#include "link/link_port.h"

#define PERSIST_MAGIC 0x324B4E4Cu /* "LNK2" */
#define PERSIST_VERSION 1u

#define KDF_NAME "PBKDF2-SHA256"
#define HS_LABEL "LINKv2/HS"
#define AUTH_LABEL "LINKv2/AUTH"
#define CHPWD_LABEL "LINKv2/CHPWD"
#define KEYS_INFO "LINKv2 session keys"

/* ------------------------------------------------------------------------ */
/* Utilitaires                                                              */
/* ------------------------------------------------------------------------ */

static const char HEX[] = "0123456789abcdef";

static void to_hex(const uint8_t *in, size_t len, char *out)
{
    for (size_t i = 0; i < len; i++) {
        out[2 * i] = HEX[in[i] >> 4];
        out[2 * i + 1] = HEX[in[i] & 0x0F];
    }
    out[2 * len] = '\0';
}

static int hex_val(char c)
{
    if (c >= '0' && c <= '9')
        return c - '0';
    if (c >= 'a' && c <= 'f')
        return c - 'a' + 10;
    if (c >= 'A' && c <= 'F')
        return c - 'A' + 10;
    return -1;
}

/* Décode exactement 'len' octets ; retourne 0 en cas de succès. */
static int from_hex(const char *s, size_t s_len, uint8_t *out, size_t len)
{
    if (s_len != 2 * len)
        return -1;
    for (size_t i = 0; i < len; i++) {
        int hi = hex_val(s[2 * i]), lo = hex_val(s[2 * i + 1]);
        if (hi < 0 || lo < 0)
            return -1;
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    return 0;
}

static int parse_u32(const char *s, uint32_t *out)
{
    uint64_t v = 0;
    if (!s || !*s)
        return -1;
    for (; *s; s++) {
        if (*s < '0' || *s > '9')
            return -1;
        v = v * 10u + (uint64_t)(*s - '0');
        if (v > 0xFFFFFFFFu)
            return -1;
    }
    *out = (uint32_t)v;
    return 0;
}

static void put_le16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
}

static uint16_t get_le16(const uint8_t *p)
{
    return (uint16_t)(p[0] | (p[1] << 8));
}

static void put_le32(uint8_t *p, uint32_t v)
{
    for (int i = 0; i < 4; i++)
        p[i] = (uint8_t)(v >> (8 * i));
}

static uint32_t get_le32(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

/* ------------------------------------------------------------------------ */
/* Persistance                                                              */
/* ------------------------------------------------------------------------ */

static uint32_t persist_crc(const link_persist_t *p)
{
    return link_crc32((const uint8_t *)p, offsetof(link_persist_t, crc32));
}

static int persist_save(link_device_t *dev)
{
    dev->persist.magic = PERSIST_MAGIC;
    dev->persist.version = PERSIST_VERSION;
    dev->persist.size = (uint16_t)sizeof(link_persist_t);
    dev->persist.crc32 = persist_crc(&dev->persist);
    return link_port_storage_write(&dev->persist, sizeof dev->persist);
}

static int persist_valid(const link_persist_t *p)
{
    return p->magic == PERSIST_MAGIC && p->version == PERSIST_VERSION &&
           p->size == sizeof(link_persist_t) && p->crc32 == persist_crc(p);
}

static void compute_fingerprint(link_device_t *dev)
{
    uint8_t h[LINK_SHA256_LEN];
    link_sha256(dev->persist.id_pub, LINK_EC_PUB_LEN, h);
    to_hex(h, LINK_FP_HEX_LEN / 2, dev->fingerprint);
}

static int generate_identity(link_device_t *dev)
{
    if (link_ec_keygen(dev->persist.id_priv, dev->persist.id_pub) != 0)
        return -1;
    compute_fingerprint(dev);
    return 0;
}

static uint32_t auth_delay_s(uint32_t failures)
{
    uint32_t shift;
    if (failures < LINK_AUTH_FREE_ATTEMPTS)
        return 0;
    shift = failures - LINK_AUTH_FREE_ATTEMPTS;
    if (shift >= 31)
        return LINK_AUTH_MAX_DELAY_S;
    return (1u << shift) < LINK_AUTH_MAX_DELAY_S ? (1u << shift) : LINK_AUTH_MAX_DELAY_S;
}

int link_device_init(link_device_t *dev, const link_device_config_t *cfg)
{
    memset(dev, 0, sizeof *dev);
    dev->cfg = cfg;

    if (link_crypto_init() != 0)
        return -1;

    link_port_get_uid(dev->uid, sizeof dev->uid);

    if (link_port_storage_read(&dev->persist, sizeof dev->persist) != 0 ||
        !persist_valid(&dev->persist)) {
        LINK_LOG("LINK: premier démarrage, génération de l'identité\n");
        memset(&dev->persist, 0, sizeof dev->persist);
        if (generate_identity(dev) != 0)
            return -2;
        dev->persist.iterations = LINK_MIN_KDF_ITERATIONS;
        if (link_random(dev->persist.salt, LINK_SALT_LEN) != 0)
            return -2;
        if (persist_save(dev) != 0)
            return -3;
    } else {
        compute_fingerprint(dev);
    }

    /* La temporisation repart du démarrage : couper l'alimentation ne la contourne pas. */
    dev->auth_next_allowed_ms = link_port_millis() + auth_delay_s(dev->persist.auth_failures) * 1000u;
    return 0;
}

bool link_device_is_provisioned(const link_device_t *dev)
{
    return dev->persist.provisioned != 0;
}

static void deauthenticate_all(link_device_t *dev, link_channel_t *except)
{
    for (link_channel_t *c = dev->channels; c; c = c->next)
        if (c != except)
            c->session.authenticated = false;
}

int link_device_set_password_verifier(link_device_t *dev, const uint8_t salt[LINK_SALT_LEN],
                                      uint32_t iterations, const uint8_t verifier[LINK_VERIFIER_LEN])
{
    if (iterations < LINK_MIN_KDF_ITERATIONS)
        return -1;
    memcpy(dev->persist.salt, salt, LINK_SALT_LEN);
    memcpy(dev->persist.verifier, verifier, LINK_VERIFIER_LEN);
    dev->persist.iterations = iterations;
    dev->persist.provisioned = 1;
    dev->persist.auth_failures = 0;
    return persist_save(dev);
}

int link_device_factory_reset(link_device_t *dev, bool new_identity)
{
    link_zeroize(dev->persist.verifier, LINK_VERIFIER_LEN);
    dev->persist.provisioned = 0;
    dev->persist.auth_failures = 0;
    dev->persist.iterations = LINK_MIN_KDF_ITERATIONS;
    dev->auth_next_allowed_ms = link_port_millis();
    link_random(dev->persist.salt, LINK_SALT_LEN);
    if (new_identity && generate_identity(dev) != 0)
        return -1;
    deauthenticate_all(dev, NULL);
    return persist_save(dev);
}

/* ------------------------------------------------------------------------ */
/* Canaux                                                                   */
/* ------------------------------------------------------------------------ */

void link_channel_init(link_channel_t *ch, link_device_t *dev, const link_transport_t *transport)
{
    memset(ch, 0, sizeof *ch);
    ch->dev = dev;
    ch->transport = *transport;
    ch->next = dev->channels;
    dev->channels = ch;
}

void link_channel_reset(link_channel_t *ch)
{
    link_zeroize(&ch->session, sizeof ch->session);
    ch->rx_len = 0;
    ch->rx_overflow = false;
    ch->peer_v2 = false;
}

bool link_channel_is_authenticated(const link_channel_t *ch)
{
    return ch->session.state == LINK_SESSION_SECURE && ch->session.authenticated;
}

/* ------------------------------------------------------------------------ */
/* Émission                                                                 */
/* ------------------------------------------------------------------------ */

static size_t put_varint(uint8_t *out, size_t v)
{
    size_t n = 0;
    while (v >= 0x80) {
        out[n++] = (uint8_t)(v | 0x80);
        v >>= 7;
    }
    out[n++] = (uint8_t)v;
    return n;
}

static void body_reset(link_channel_t *ch)
{
    ch->tx_body_len = 0;
    ch->tx_error = false;
}

static void body_add(link_channel_t *ch, const uint8_t *data, size_t len)
{
    uint8_t hdr[3];
    size_t h = put_varint(hdr, len);
    if (ch->tx_error || ch->tx_body_len + h + len > sizeof ch->tx_body) {
        ch->tx_error = true;
        return;
    }
    memcpy(ch->tx_body + ch->tx_body_len, hdr, h);
    ch->tx_body_len += h;
    if (len)
        memcpy(ch->tx_body + ch->tx_body_len, data, len);
    ch->tx_body_len += len;
}

static void body_add_str(link_channel_t *ch, const char *s)
{
    body_add(ch, (const uint8_t *)s, s ? strlen(s) : 0);
}

static size_t read_varint(const uint8_t *p, size_t avail, size_t *value)
{
    size_t v = 0, n = 0;
    unsigned shift = 0;
    while (n < avail && n < 3) {
        uint8_t b = p[n++];
        v |= (size_t)(b & 0x7F) << shift;
        if (!(b & 0x80)) {
            *value = v;
            return n;
        }
        shift += 7;
    }
    return 0;
}

static int transport_write(link_channel_t *ch, const uint8_t *data, size_t len)
{
    if (!ch->transport.write)
        return -1;
    return ch->transport.write(ch->transport.ctx, data, len);
}

/* Sérialise le corps courant du canal en v1 (texte) ou v2 (binaire). */
static int send_body(link_channel_t *ch, uint8_t version, uint16_t seq, uint8_t flags, bool encrypt)
{
    link_device_t *dev = ch->dev;
    size_t n = 0;

    if (ch->tx_error)
        return -1;

    if (version == 1) {
        /* LINK [\x1f APP] \x1f CMD [\x1f ARG]... \0 */
        size_t off = 0;
        int index = 0;
        memcpy(dev->tx_wire, "LINK", 4);
        n = 4;
        while (off < ch->tx_body_len) {
            size_t flen;
            size_t h = read_varint(ch->tx_body + off, ch->tx_body_len - off, &flen);
            if (!h || off + h + flen > ch->tx_body_len)
                return -1;
            off += h;
            if (!(index == 0 && flen == 0)) {
                if (n + 1 + flen + 1 > sizeof dev->tx_wire)
                    return -1;
                dev->tx_wire[n++] = 0x1F;
                memcpy(dev->tx_wire + n, ch->tx_body + off, flen);
                n += flen;
            }
            off += flen;
            index++;
        }
        dev->tx_wire[n++] = 0;
        return transport_write(ch, dev->tx_wire, n);
    }

    uint8_t *f = dev->tx_frame;
    size_t body_len = ch->tx_body_len + (encrypt ? LINK_V2_ENC_OVERHEAD : 0);
    if (LINK_V2_HEADER_LEN + body_len + LINK_V2_CRC_LEN > sizeof dev->tx_frame)
        return -1;

    f[0] = LINK_V2_MAGIC;
    f[1] = (uint8_t)(flags | (encrypt ? LINK_FLAG_ENC : 0));
    put_le16(f + 2, seq);
    put_le16(f + 4, (uint16_t)body_len);

    if (encrypt) {
        link_session_t *s = &ch->session;
        uint8_t iv[LINK_GCM_IV_LEN];
        uint8_t aad[LINK_V2_HEADER_LEN + 4];
        uint32_t ctr;

        if (s->state != LINK_SESSION_SECURE || s->ctr_tx == 0xFFFFFFFFu)
            return -1;
        ctr = ++s->ctr_tx;
        put_le32(f + LINK_V2_HEADER_LEN, ctr);
        memcpy(iv, s->iv_tx, sizeof iv);
        iv[8] ^= (uint8_t)(ctr >> 24);
        iv[9] ^= (uint8_t)(ctr >> 16);
        iv[10] ^= (uint8_t)(ctr >> 8);
        iv[11] ^= (uint8_t)ctr;
        memcpy(aad, f, LINK_V2_HEADER_LEN + 4);
        if (link_aes_gcm_encrypt(s->k_tx, iv, aad, sizeof aad, ch->tx_body, ch->tx_body_len,
                                 f + LINK_V2_HEADER_LEN + 4,
                                 f + LINK_V2_HEADER_LEN + 4 + ch->tx_body_len) != 0)
            return -1;
    } else {
        memcpy(f + LINK_V2_HEADER_LEN, ch->tx_body, ch->tx_body_len);
    }

    n = LINK_V2_HEADER_LEN + body_len;
    put_le16(f + n, link_crc16(f, n));
    n += LINK_V2_CRC_LEN;

    size_t w = link_cobs_encode(f, n, dev->tx_wire, sizeof dev->tx_wire - 1);
    if (w == 0)
        return -1;
    dev->tx_wire[w++] = 0;
    return transport_write(ch, dev->tx_wire, w);
}

/* ------------------------------------------------------------------------ */
/* API de réponse                                                           */
/* ------------------------------------------------------------------------ */

void link_reply_begin(link_request_t *req)
{
    link_channel_t *ch = req->ch;
    body_reset(ch);
    body_add_str(ch, ch->dev->cfg->app_id);
    body_add_str(ch, "RETURN");
    body_add_str(ch, req->command);
}

void link_reply_arg(link_request_t *req, const char *arg)
{
    body_add_str(req->ch, arg);
}

void link_reply_arg_bin(link_request_t *req, const uint8_t *data, size_t len)
{
    body_add(req->ch, data, len);
}

void link_reply_arg_hex(link_request_t *req, const uint8_t *data, size_t len)
{
    char buf[2 * LINK_EC_PUB_LEN + 1];
    if (len > LINK_EC_PUB_LEN) {
        req->ch->tx_error = true;
        return;
    }
    to_hex(data, len, buf);
    body_add_str(req->ch, buf);
}

void link_reply_argf(link_request_t *req, const char *fmt, ...)
{
    char buf[128];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(buf, sizeof buf, fmt, ap);
    va_end(ap);
    if (n < 0 || (size_t)n >= sizeof buf) {
        req->ch->tx_error = true;
        return;
    }
    body_add_str(req->ch, buf);
}

int link_reply_end(link_request_t *req)
{
    req->replied = true;
    return send_body(req->ch, req->version, req->seq, LINK_FLAG_RESP, req->encrypted);
}

int link_reply_ok(link_request_t *req)
{
    link_reply_begin(req);
    link_reply_arg(req, "OK");
    return link_reply_end(req);
}

int link_reply_err(link_request_t *req, const char *code)
{
    link_reply_begin(req);
    link_reply_arg(req, "ERR");
    if (code)
        link_reply_arg(req, code);
    return link_reply_end(req);
}

int link_send_event(link_channel_t *ch, const char *event, size_t argc, const char *const *argv)
{
    link_device_t *dev = ch->dev;
    bool secure = ch->session.state == LINK_SESSION_SECURE;

    if (secure && dev->persist.provisioned && !ch->session.authenticated)
        return -1;
    if (!secure && dev->persist.provisioned)
        return -1; /* pas d'évènement en clair sur un device protégé */

    body_reset(ch);
    body_add_str(ch, dev->cfg->app_id);
    body_add_str(ch, event);
    for (size_t i = 0; i < argc; i++)
        body_add_str(ch, argv[i]);
    return send_body(ch, ch->peer_v2 ? 2 : 1, 0, LINK_FLAG_EVENT, secure);
}

/* ------------------------------------------------------------------------ */
/* Commandes standard                                                       */
/* ------------------------------------------------------------------------ */

static bool arg_is(const link_request_t *req, uint8_t i, const char *s)
{
    return i < req->argc && strcmp(req->argv[i], s) == 0;
}

static void cmd_getv(link_request_t *req)
{
    link_device_t *dev = req->ch->dev;
    bool locked = dev->persist.provisioned && !req->ch->session.authenticated;

    link_reply_begin(req);
    link_reply_arg(req, LINK_PROTOCOL_STRING);
    link_reply_argf(req, "UID=%s", dev->uid);
    link_reply_argf(req, "MODEL=%s", dev->cfg->model ? dev->cfg->model : "");
    link_reply_argf(req, "FW=%s", dev->cfg->fw_version ? dev->cfg->fw_version : "");
    link_reply_arg(req, "ENC=AES128GCM");
    link_reply_arg(req, "HASH=NONE");
    link_reply_argf(req, "LOCKED=%s", locked ? "true" : "false");
    link_reply_arg(req, "PROTO=1,2");
    link_reply_arg(req, "AUTH=" KDF_NAME);
    link_reply_argf(req, "PROV=%d", dev->persist.provisioned ? 1 : 0);
    link_reply_argf(req, "FP=%s", dev->fingerprint);
    if (dev->cfg->transports)
        link_reply_argf(req, "TRANSPORTS=%s", dev->cfg->transports);
    link_reply_argf(req, "MAXFRAME=%u", (unsigned)LINK_MAX_FRAME);
    link_reply_end(req);
}

static void cmd_discover(link_request_t *req)
{
    link_device_t *dev = req->ch->dev;
    link_reply_begin(req);
    link_reply_argf(req, "UID=%s", dev->uid);
    link_reply_argf(req, "MODEL=%s", dev->cfg->model ? dev->cfg->model : "");
    link_reply_argf(req, "NAME=%s", dev->cfg->name ? dev->cfg->name : dev->cfg->app_id);
    link_reply_arg(req, "PROTO=1,2");
    link_reply_argf(req, "FP=%s", dev->fingerprint);
    link_reply_end(req);
}

static size_t build_transcript(uint8_t *out, const char *app_id,
                               const uint8_t *ce_pub, const uint8_t *cn,
                               const uint8_t *de_pub, const uint8_t *dn,
                               const uint8_t *ds_pub, const uint8_t *salt,
                               uint32_t iterations, uint8_t prov)
{
    size_t n = 0, app_len = strlen(app_id);
    if (app_len > 64)
        app_len = 64;
    memcpy(out + n, HS_LABEL, sizeof HS_LABEL - 1);
    n += sizeof HS_LABEL - 1;
    out[n++] = (uint8_t)app_len;
    memcpy(out + n, app_id, app_len);
    n += app_len;
    memcpy(out + n, ce_pub, LINK_EC_PUB_LEN);
    n += LINK_EC_PUB_LEN;
    memcpy(out + n, cn, LINK_NONCE_LEN);
    n += LINK_NONCE_LEN;
    memcpy(out + n, de_pub, LINK_EC_PUB_LEN);
    n += LINK_EC_PUB_LEN;
    memcpy(out + n, dn, LINK_NONCE_LEN);
    n += LINK_NONCE_LEN;
    memcpy(out + n, ds_pub, LINK_EC_PUB_LEN);
    n += LINK_EC_PUB_LEN;
    out[n++] = (uint8_t)(sizeof KDF_NAME - 1);
    memcpy(out + n, KDF_NAME, sizeof KDF_NAME - 1);
    n += sizeof KDF_NAME - 1;
    memcpy(out + n, salt, LINK_SALT_LEN);
    n += LINK_SALT_LEN;
    out[n++] = (uint8_t)(iterations >> 24);
    out[n++] = (uint8_t)(iterations >> 16);
    out[n++] = (uint8_t)(iterations >> 8);
    out[n++] = (uint8_t)iterations;
    out[n++] = prov;
    return n;
}

static void cmd_hello(link_request_t *req)
{
    link_channel_t *ch = req->ch;
    link_device_t *dev = ch->dev;
    link_persist_t *p = &dev->persist;
    uint8_t ce_pub[LINK_EC_PUB_LEN], cn[LINK_NONCE_LEN];
    uint8_t de_priv[LINK_EC_PRIV_LEN], de_pub[LINK_EC_PUB_LEN], dn[LINK_NONCE_LEN];
    uint8_t th_buf[16 + 64 + 3 * LINK_EC_PUB_LEN + 2 * LINK_NONCE_LEN + 16 + LINK_SALT_LEN + 8];
    uint8_t th[LINK_SHA256_LEN], sig[LINK_EC_SIG_LEN], z[32], okm[56];
    uint8_t prov = p->provisioned ? 1 : 0;
    size_t th_len;

    if (req->version != 2) {
        link_reply_err(req, "UNSUPPORTED");
        return;
    }
    /* HELLO et sa réponse circulent toujours en clair (§4.2). */
    req->encrypted = false;
    if (req->argc < 3 || !arg_is(req, 0, "2") ||
        from_hex(req->argv[1], req->arg_len[1], ce_pub, sizeof ce_pub) != 0 ||
        from_hex(req->argv[2], req->arg_len[2], cn, sizeof cn) != 0) {
        link_reply_err(req, "BAD_ARGS");
        return;
    }

    if (link_ec_keygen(de_priv, de_pub) != 0 || link_random(dn, sizeof dn) != 0 ||
        link_ecdh(de_priv, ce_pub, z) != 0) {
        link_zeroize(de_priv, sizeof de_priv);
        link_reply_err(req, "BAD_KEY");
        return;
    }
    link_zeroize(de_priv, sizeof de_priv);

    th_len = build_transcript(th_buf, dev->cfg->app_id, ce_pub, cn, de_pub, dn, p->id_pub,
                              p->salt, p->iterations, prov);
    link_sha256(th_buf, th_len, th);

    if (link_ecdsa_sign(p->id_priv, th, sig) != 0) {
        link_zeroize(z, sizeof z);
        link_reply_err(req, "INTERNAL");
        return;
    }

    link_hkdf_sha256(th, sizeof th, z, sizeof z, (const uint8_t *)KEYS_INFO,
                     sizeof KEYS_INFO - 1, okm, sizeof okm);
    link_zeroize(z, sizeof z);

    /* Une nouvelle poignée de main remplace toute session existante.
     * La réponse HELLO part en clair (la requête l'était). */
    link_zeroize(&ch->session, sizeof ch->session);

    link_reply_begin(req);
    link_reply_arg(req, "2");
    link_reply_arg_hex(req, de_pub, sizeof de_pub);
    link_reply_arg_hex(req, dn, sizeof dn);
    link_reply_arg_hex(req, p->id_pub, sizeof p->id_pub);
    link_reply_arg(req, KDF_NAME);
    link_reply_arg_hex(req, p->salt, LINK_SALT_LEN);
    link_reply_argf(req, "%lu", (unsigned long)p->iterations);
    link_reply_arg(req, prov ? "1" : "0");
    link_reply_arg_hex(req, sig, sizeof sig);
    if (link_reply_end(req) != 0) {
        link_zeroize(okm, sizeof okm);
        return;
    }

    link_session_t *s = &ch->session;
    memcpy(s->th, th, sizeof th);
    memcpy(s->k_rx, okm, 16);      /* client -> device */
    memcpy(s->k_tx, okm + 16, 16); /* device -> client */
    memcpy(s->iv_rx, okm + 32, 12);
    memcpy(s->iv_tx, okm + 44, 12);
    s->ctr_rx = 0;
    s->ctr_tx = 0;
    s->authenticated = false;
    s->state = LINK_SESSION_SECURE;
    link_zeroize(okm, sizeof okm);
    LINK_LOG("LINK[%s]: session sécurisée établie\n", ch->transport.name);
}

static void session_proof(const link_device_t *dev, const link_session_t *s, const char *label,
                          size_t label_len, uint8_t out[LINK_SHA256_LEN])
{
    uint8_t msg[16 + LINK_SHA256_LEN];
    memcpy(msg, label, label_len);
    memcpy(msg + label_len, s->th, LINK_SHA256_LEN);
    link_hmac_sha256(dev->persist.verifier, LINK_VERIFIER_LEN, msg, label_len + LINK_SHA256_LEN, out);
}

static void cmd_auth(link_request_t *req)
{
    link_channel_t *ch = req->ch;
    link_device_t *dev = ch->dev;
    uint8_t proof[LINK_SHA256_LEN], expected[LINK_SHA256_LEN];
    uint32_t now = link_port_millis();

    if (!dev->persist.provisioned) {
        link_reply_err(req, "NOT_PROVISIONED");
        return;
    }
    if (dev->persist.auth_failures >= LINK_AUTH_FREE_ATTEMPTS &&
        (int32_t)(now - dev->auth_next_allowed_ms) < 0) {
        link_reply_begin(req);
        link_reply_arg(req, "ERR");
        link_reply_arg(req, "LOCKED");
        link_reply_argf(req, "%lu", (unsigned long)((dev->auth_next_allowed_ms - now + 999u) / 1000u));
        link_reply_end(req);
        return;
    }
    if (req->argc < 1 || from_hex(req->argv[0], req->arg_len[0], proof, sizeof proof) != 0) {
        link_reply_err(req, "BAD_ARGS");
        return;
    }

    session_proof(dev, &ch->session, AUTH_LABEL, sizeof AUTH_LABEL - 1, expected);
    if (link_ct_equal(proof, expected, sizeof proof)) {
        ch->session.authenticated = true;
        if (dev->persist.auth_failures != 0) {
            dev->persist.auth_failures = 0;
            persist_save(dev);
        }
        link_reply_ok(req);
        return;
    }

    dev->persist.auth_failures++;
    persist_save(dev);
    dev->auth_next_allowed_ms = now + auth_delay_s(dev->persist.auth_failures) * 1000u;
    LINK_LOG("LINK: AUTH refusé (%lu échecs)\n", (unsigned long)dev->persist.auth_failures);

    link_reply_begin(req);
    link_reply_arg(req, "ERR");
    link_reply_arg(req, "BAD_PWD");
    link_reply_argf(req, "%lu", (unsigned long)(dev->persist.auth_failures < LINK_AUTH_FREE_ATTEMPTS
                                                    ? LINK_AUTH_FREE_ATTEMPTS - dev->persist.auth_failures
                                                    : 0));
    link_reply_end(req);
}

/* Lit salt / itérations / vérificateur aux positions i, i+1, i+2. */
static int parse_verifier(const link_request_t *req, uint8_t i, uint8_t salt[LINK_SALT_LEN],
                          uint32_t *iterations, uint8_t verifier[LINK_VERIFIER_LEN])
{
    if (req->argc < i + 3)
        return -1;
    if (from_hex(req->argv[i], req->arg_len[i], salt, LINK_SALT_LEN) != 0 ||
        parse_u32(req->argv[i + 1], iterations) != 0 ||
        from_hex(req->argv[i + 2], req->arg_len[i + 2], verifier, LINK_VERIFIER_LEN) != 0)
        return -1;
    return 0;
}

static void cmd_setpwd(link_request_t *req)
{
    link_channel_t *ch = req->ch;
    link_device_t *dev = ch->dev;
    uint8_t salt[LINK_SALT_LEN], verifier[LINK_VERIFIER_LEN];
    uint32_t iterations;

    if (dev->persist.provisioned) {
        link_reply_err(req, "ALREADY_PROVISIONED");
        return;
    }
    if (parse_verifier(req, 0, salt, &iterations, verifier) != 0) {
        link_reply_err(req, "BAD_ARGS");
        return;
    }
    if (iterations < LINK_MIN_KDF_ITERATIONS) {
        link_reply_err(req, "WEAK_KDF");
        return;
    }
    if (link_device_set_password_verifier(dev, salt, iterations, verifier) != 0) {
        link_reply_err(req, "STORAGE");
        return;
    }
    link_zeroize(verifier, sizeof verifier);
    ch->session.authenticated = true;
    deauthenticate_all(dev, ch);
    link_reply_ok(req);
}

static void cmd_chpwd(link_request_t *req)
{
    link_channel_t *ch = req->ch;
    link_device_t *dev = ch->dev;
    uint8_t old_proof[LINK_SHA256_LEN], expected[LINK_SHA256_LEN];
    uint8_t salt[LINK_SALT_LEN], verifier[LINK_VERIFIER_LEN];
    uint32_t iterations;

    if (!ch->session.authenticated) {
        link_reply_err(req, "NOT_AUTH");
        return;
    }
    if (req->argc < 4 || from_hex(req->argv[0], req->arg_len[0], old_proof, sizeof old_proof) != 0 ||
        parse_verifier(req, 1, salt, &iterations, verifier) != 0) {
        link_reply_err(req, "BAD_ARGS");
        return;
    }
    session_proof(dev, &ch->session, CHPWD_LABEL, sizeof CHPWD_LABEL - 1, expected);
    if (!link_ct_equal(old_proof, expected, sizeof expected)) {
        link_reply_err(req, "BAD_OLD_PWD");
        return;
    }
    if (iterations < LINK_MIN_KDF_ITERATIONS) {
        link_reply_err(req, "WEAK_KDF");
        return;
    }
    if (link_device_set_password_verifier(dev, salt, iterations, verifier) != 0) {
        link_reply_err(req, "STORAGE");
        return;
    }
    link_zeroize(verifier, sizeof verifier);
    deauthenticate_all(dev, ch); /* les autres canaux doivent se ré-authentifier */
    link_reply_ok(req);
}

static void cmd_freset(link_request_t *req)
{
    link_channel_t *ch = req->ch;
    bool identity = arg_is(req, 0, "IDENTITY");

    if (!ch->session.authenticated) {
        link_reply_err(req, "NOT_AUTH");
        return;
    }
    link_reply_ok(req);
    link_device_factory_reset(ch->dev, identity);
    link_channel_reset(ch);
}

/* ------------------------------------------------------------------------ */
/* Répartition                                                              */
/* ------------------------------------------------------------------------ */

static const link_command_t *find_app_command(const link_device_t *dev, const char *name)
{
    for (size_t i = 0; i < dev->cfg->command_count; i++)
        if (strcmp(dev->cfg->commands[i].name, name) == 0)
            return &dev->cfg->commands[i];
    return NULL;
}

static void dispatch(link_request_t *req)
{
    link_channel_t *ch = req->ch;
    link_device_t *dev = ch->dev;
    const char *cmd = req->command;
    bool secure = ch->session.state == LINK_SESSION_SECURE;
    bool prov = dev->persist.provisioned != 0;

    /* Commandes sans APP-ID */
    if (strcmp(cmd, "GETAPP") == 0) {
        link_reply_begin(req);
        link_reply_arg(req, dev->cfg->app_id);
        link_reply_end(req);
        return;
    }
    if (strcmp(cmd, "DISCOVER") == 0) {
        cmd_discover(req);
        return;
    }

    if (strcmp(req->app_id, dev->cfg->app_id) != 0)
        return; /* pas pour nous : silence, comme en v1 */

    /* Sur un canal sécurisé, seul HELLO peut arriver en clair. */
    if (secure && !req->encrypted && strcmp(cmd, "HELLO") != 0) {
        link_reply_err(req, "NO_SESSION");
        return;
    }

    if (strcmp(cmd, "GETV") == 0) {
        cmd_getv(req);
        return;
    }
    if (strcmp(cmd, "PING") == 0) {
        link_reply_begin(req);
        link_reply_arg(req, "PONG");
        link_reply_end(req);
        return;
    }
    if (strcmp(cmd, "HELLO") == 0) {
        cmd_hello(req);
        return;
    }
    if (strcmp(cmd, "DONE") == 0) {
        link_reply_ok(req);
        link_zeroize(&ch->session, sizeof ch->session);
        return;
    }

    if (strcmp(cmd, "AUTH") == 0 || strcmp(cmd, "SETPWD") == 0 || strcmp(cmd, "CHPWD") == 0 ||
        strcmp(cmd, "FRESET") == 0) {
        if (!req->encrypted) {
            link_reply_err(req, "NO_SESSION");
            return;
        }
        if (cmd[0] == 'A')
            cmd_auth(req);
        else if (cmd[0] == 'S')
            cmd_setpwd(req);
        else if (cmd[0] == 'C')
            cmd_chpwd(req);
        else
            cmd_freset(req);
        return;
    }
    if (strcmp(cmd, "AUTH_INIT") == 0) {
        /* Authentification v1 abandonnée (mot de passe stocké en clair). */
        link_reply_err(req, "UNSUPPORTED");
        return;
    }

    const link_command_t *app = find_app_command(dev, cmd);
    if (!app) {
        link_reply_err(req, "UNKNOWN_COMMAND");
        return;
    }

    bool allowed = (app->flags & LINK_CMD_PUBLIC) || !prov || ch->session.authenticated;
    if (req->version == 1 && !(app->flags & LINK_CMD_PUBLIC) && (prov || !LINK_V1_APP_COMMANDS))
        allowed = false;
    if (!allowed) {
        link_reply_err(req, prov ? "NOT_AUTH" : "NO_SESSION");
        return;
    }

    app->handler(req, dev->cfg->user);
    if (!req->replied)
        link_reply_ok(req);
}

/* ------------------------------------------------------------------------ */
/* Réception                                                                */
/* ------------------------------------------------------------------------ */

static void handle_v1(link_channel_t *ch, const uint8_t *data, size_t len)
{
    link_device_t *dev = ch->dev;
    link_request_t req;
    const char *fields[LINK_MAX_FIELDS + 1];
    uint16_t lens[LINK_MAX_FIELDS + 1];
    size_t count = 0, start = 0;

    if (len >= sizeof dev->fields)
        return;
    memcpy(dev->fields, data, len);
    dev->fields[len] = '\0';

    for (size_t i = 0; i <= len; i++) {
        if (i == len || dev->fields[i] == 0x1F) {
            if (count > LINK_MAX_FIELDS)
                return;
            dev->fields[i] = '\0';
            fields[count] = &dev->fields[start];
            lens[count] = (uint16_t)(i - start);
            count++;
            start = i + 1;
        }
    }
    if (count < 2 || strcmp(fields[0], "LINK") != 0)
        return;

    memset(&req, 0, sizeof req);
    req.ch = ch;
    req.version = 1;
    if (count == 2) {
        req.app_id = "";
        req.command = fields[1];
    } else {
        req.app_id = fields[1];
        req.command = fields[2];
        req.argc = (uint8_t)(count - 3);
        for (size_t i = 0; i < req.argc; i++) {
            req.argv[i] = fields[3 + i];
            req.arg_len[i] = lens[3 + i];
        }
    }
    if (strcmp(req.command, "RETURN") == 0)
        return;
    dispatch(&req);
}

static void handle_v2(link_channel_t *ch, const uint8_t *block, size_t block_len)
{
    link_device_t *dev = ch->dev;
    link_session_t *s = &ch->session;
    link_request_t req;
    const uint8_t *body;
    size_t frame_len, body_len, off = 0, count = 0, out = 0;
    uint8_t *f = dev->work;

    frame_len = link_cobs_decode(block, block_len, f, sizeof dev->work);
    if (frame_len == (size_t)-1 || frame_len < LINK_V2_HEADER_LEN + LINK_V2_CRC_LEN)
        return;
    if (f[0] != LINK_V2_MAGIC)
        return;
    body_len = get_le16(f + 4);
    if (LINK_V2_HEADER_LEN + body_len + LINK_V2_CRC_LEN != frame_len)
        return;
    if (get_le16(f + LINK_V2_HEADER_LEN + body_len) != link_crc16(f, LINK_V2_HEADER_LEN + body_len))
        return;
    if (f[1] & (LINK_FLAG_RESP | LINK_FLAG_EVENT))
        return; /* le device ne traite que des requêtes */

    memset(&req, 0, sizeof req);
    req.ch = ch;
    req.version = 2;
    req.seq = get_le16(f + 2);
    ch->peer_v2 = true;

    if (f[1] & LINK_FLAG_ENC) {
        uint8_t iv[LINK_GCM_IV_LEN];
        uint8_t aad[LINK_V2_HEADER_LEN + 4];
        uint32_t ctr;
        size_t ct_len;

        if (s->state != LINK_SESSION_SECURE || body_len < LINK_V2_ENC_OVERHEAD)
            return;
        ctr = get_le32(f + LINK_V2_HEADER_LEN);
        if (ctr <= s->ctr_rx)
            return; /* rejeu ou désordre */
        ct_len = body_len - LINK_V2_ENC_OVERHEAD;
        memcpy(iv, s->iv_rx, sizeof iv);
        iv[8] ^= (uint8_t)(ctr >> 24);
        iv[9] ^= (uint8_t)(ctr >> 16);
        iv[10] ^= (uint8_t)(ctr >> 8);
        iv[11] ^= (uint8_t)ctr;
        memcpy(aad, f, sizeof aad);
        if (link_aes_gcm_decrypt(s->k_rx, iv, aad, sizeof aad, f + LINK_V2_HEADER_LEN + 4, ct_len,
                                 dev->plain, f + LINK_V2_HEADER_LEN + 4 + ct_len) != 0)
            return; /* tag invalide */
        s->ctr_rx = ctr;
        req.encrypted = true;
        body = dev->plain;
        body_len = ct_len;
    } else {
        body = f + LINK_V2_HEADER_LEN;
    }

    /* Champs : varint(len) || octets, copiés avec terminaison NUL. */
    const char *fields[LINK_MAX_FIELDS];
    uint16_t lens[LINK_MAX_FIELDS];
    while (off < body_len) {
        size_t flen, h = read_varint(body + off, body_len - off, &flen);
        if (!h || count >= LINK_MAX_FIELDS || off + h + flen > body_len ||
            out + flen + 1 > sizeof dev->fields)
            return;
        off += h;
        memcpy(dev->fields + out, body + off, flen);
        dev->fields[out + flen] = '\0';
        fields[count] = dev->fields + out;
        lens[count] = (uint16_t)flen;
        count++;
        out += flen + 1;
        off += flen;
    }
    if (count < 2)
        return;

    req.app_id = fields[0];
    req.command = fields[1];
    req.argc = (uint8_t)(count - 2);
    for (size_t i = 0; i < req.argc; i++) {
        req.argv[i] = fields[2 + i];
        req.arg_len[i] = lens[2 + i];
    }
    dispatch(&req);
}

static void handle_block(link_channel_t *ch, const uint8_t *data, size_t len)
{
    if (len >= 5 && memcmp(data, "LINK\x1f", 5) == 0)
        handle_v1(ch, data, len);
    else
        handle_v2(ch, data, len);
}

void link_channel_input(link_channel_t *ch, const uint8_t *data, size_t len)
{
    for (size_t i = 0; i < len; i++) {
        uint8_t b = data[i];
        if (b == 0) {
            if (!ch->rx_overflow && ch->rx_len > 0)
                handle_block(ch, ch->rx, ch->rx_len);
            ch->rx_len = 0;
            ch->rx_overflow = false;
        } else if (ch->rx_len < sizeof ch->rx) {
            ch->rx[ch->rx_len++] = b;
        } else {
            ch->rx_overflow = true; /* trame trop longue : ignorée jusqu'au prochain 0x00 */
        }
    }
}

/* ------------------------------------------------------------------------ */
/* Découverte UDP                                                           */
/* ------------------------------------------------------------------------ */

bool link_is_discover_request(const uint8_t *data, size_t len)
{
    static const char req[] = "LINK\x1f" "DISCOVER";
    if (len > 0 && data[len - 1] == 0)
        len--;
    return len == sizeof req - 1 && memcmp(data, req, len) == 0;
}

size_t link_build_discover_response(link_device_t *dev, uint16_t tcp_port, uint8_t *out, size_t cap)
{
    int n = snprintf((char *)out, cap,
                     "LINK\x1f%s\x1fRETURN\x1f" "DISCOVER\x1fUID=%s\x1fMODEL=%s\x1fNAME=%s"
                     "\x1fPORT=%u\x1fPROTO=1,2\x1f" "FP=%s",
                     dev->cfg->app_id, dev->uid, dev->cfg->model ? dev->cfg->model : "",
                     dev->cfg->name ? dev->cfg->name : dev->cfg->app_id, (unsigned)tcp_port,
                     dev->fingerprint);
    if (n < 0 || (size_t)n + 1 > cap)
        return 0;
    out[n] = 0;
    return (size_t)n + 1;
}
