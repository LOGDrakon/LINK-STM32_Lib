/*
 * Tests unitaires de la pile LINK Device (exécutés sur l'hôte).
 * Un mini-client v2 est implémenté ici avec le même backend crypto.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "link/link.h"
#include "link/link_port.h"
#include "link_port_posix.h"

static int s_failures, s_checks;
#define CHECK(cond)                                                              \
    do {                                                                         \
        s_checks++;                                                              \
        if (!(cond)) {                                                           \
            s_failures++;                                                        \
            fprintf(stderr, "ÉCHEC %s:%d : %s\n", __FILE__, __LINE__, #cond);    \
        }                                                                        \
    } while (0)

/* ---- Transport de capture ---------------------------------------------- */

static uint8_t s_out[8192];
static size_t s_out_len;

static int capture_write(void *ctx, const uint8_t *d, size_t n)
{
    (void)ctx;
    if (s_out_len + n > sizeof s_out)
        return -1;
    memcpy(s_out + s_out_len, d, n);
    s_out_len += n;
    return 0;
}

/* ---- Device de test ----------------------------------------------------- */

static double s_temp = 21.5;
static void on_gettemp(link_request_t *req, void *u)
{
    (void)u;
    link_reply_begin(req);
    link_reply_argf(req, "%.1f", s_temp);
    link_reply_end(req);
}
static void on_setled(link_request_t *req, void *u)
{
    (void)u;
    (void)req; /* réponse OK automatique */
}

static const link_command_t s_cmds[] = {
    {"GETTEMP", on_gettemp, LINK_CMD_PUBLIC},
    {"SETLED", on_setled, 0},
};
static const link_device_config_t s_cfg = {
    .app_id = "DRAGON", .model = "Test", .fw_version = "1.0", .commands = s_cmds, .command_count = 2,
};

static link_device_t dev;
static link_channel_t ch;

/* ---- Mini-client --------------------------------------------------------- */

typedef struct {
    bool secure;
    uint8_t th[32], k_tx[16], k_rx[16], iv_tx[12], iv_rx[12];
    uint32_t ctr_tx, ctr_rx;
    uint8_t salt[16];
    uint32_t iterations;
    uint8_t ds_pub[65];
    uint16_t seq;
} client_t;

static client_t cl;

typedef struct {
    int version;
    uint8_t flags;
    uint16_t seq;
    int count;
    char f[LINK_MAX_FIELDS][256];
} reply_t;

static size_t put_varint(uint8_t *o, size_t v)
{
    size_t n = 0;
    while (v >= 0x80) {
        o[n++] = (uint8_t)(v | 0x80);
        v >>= 7;
    }
    o[n++] = (uint8_t)v;
    return n;
}

static void make_iv(const uint8_t base[12], uint32_t ctr, uint8_t iv[12])
{
    memcpy(iv, base, 12);
    iv[8] ^= (uint8_t)(ctr >> 24);
    iv[9] ^= (uint8_t)(ctr >> 16);
    iv[10] ^= (uint8_t)(ctr >> 8);
    iv[11] ^= (uint8_t)ctr;
}

/* Construit une trame v2 sur le fil (COBS + 0x00). Retourne la longueur. */
static size_t build_v2(const char *const *fields, int n, bool encrypt, uint8_t *wire, size_t cap)
{
    uint8_t body[1024], frame[1100];
    size_t bl = 0, fl;
    for (int i = 0; i < n; i++) {
        size_t l = strlen(fields[i]);
        bl += put_varint(body + bl, l);
        memcpy(body + bl, fields[i], l);
        bl += l;
    }
    uint16_t seq = ++cl.seq;
    size_t plen = encrypt ? bl + 20 : bl;
    frame[0] = 0xB2;
    frame[1] = encrypt ? 1 : 0;
    frame[2] = (uint8_t)seq;
    frame[3] = (uint8_t)(seq >> 8);
    frame[4] = (uint8_t)plen;
    frame[5] = (uint8_t)(plen >> 8);
    if (encrypt) {
        uint32_t ctr = ++cl.ctr_tx;
        uint8_t iv[12];
        frame[6] = (uint8_t)ctr;
        frame[7] = (uint8_t)(ctr >> 8);
        frame[8] = (uint8_t)(ctr >> 16);
        frame[9] = (uint8_t)(ctr >> 24);
        make_iv(cl.iv_tx, ctr, iv);
        link_aes_gcm_encrypt(cl.k_tx, iv, frame, 10, body, bl, frame + 10, frame + 10 + bl);
    } else {
        memcpy(frame + 6, body, bl);
    }
    fl = 6 + plen;
    uint16_t crc = link_crc16(frame, fl);
    frame[fl++] = (uint8_t)crc;
    frame[fl++] = (uint8_t)(crc >> 8);
    size_t w = link_cobs_encode(frame, fl, wire, cap - 1);
    wire[w++] = 0;
    return w;
}

static void send_v2(const char *const *fields, int n, bool encrypt)
{
    uint8_t wire[1200];
    size_t w = build_v2(fields, n, encrypt, wire, sizeof wire);
    s_out_len = 0;
    link_channel_input(&ch, wire, w);
}

static void send_v1(const char *text)
{
    s_out_len = 0;
    link_channel_input(&ch, (const uint8_t *)text, strlen(text) + 1);
}

static int parse_body(const uint8_t *b, size_t len, reply_t *r)
{
    size_t off = 0;
    r->count = 0;
    while (off < len && r->count < LINK_MAX_FIELDS) {
        size_t v = 0, shift = 0, l;
        uint8_t c;
        do {
            c = b[off++];
            v |= (size_t)(c & 0x7F) << shift;
            shift += 7;
        } while (c & 0x80);
        l = v < 255 ? v : 255;
        memcpy(r->f[r->count], b + off, l);
        r->f[r->count][l] = 0;
        r->count++;
        off += v;
    }
    return 0;
}

/* Décode la première trame de s_out. Retourne false si aucune. */
static bool recv_reply(reply_t *r)
{
    uint8_t frame[1200], plain[1200];
    size_t end = 0;
    memset(r, 0, sizeof *r);
    while (end < s_out_len && s_out[end] != 0)
        end++;
    if (end == s_out_len || end == 0)
        return false;

    if (end >= 5 && memcmp(s_out, "LINK\x1f", 5) == 0) {
        size_t start = 0;
        r->version = 1;
        for (size_t i = 0; i <= end; i++)
            if (i == end || s_out[i] == 0x1F) {
                size_t l = i - start;
                memcpy(r->f[r->count], s_out + start, l);
                r->f[r->count][l] = 0;
                r->count++;
                start = i + 1;
            }
        return true;
    }

    size_t fl = link_cobs_decode(s_out, end, frame, sizeof frame);
    if (fl == (size_t)-1 || fl < 8 || frame[0] != 0xB2)
        return false;
    size_t bl = (size_t)(frame[4] | (frame[5] << 8));
    if (6 + bl + 2 != fl)
        return false;
    if (link_crc16(frame, 6 + bl) != (uint16_t)(frame[6 + bl] | (frame[7 + bl] << 8)))
        return false;
    r->version = 2;
    r->flags = frame[1];
    r->seq = (uint16_t)(frame[2] | (frame[3] << 8));
    if (frame[1] & LINK_FLAG_ENC) {
        uint32_t ctr = (uint32_t)frame[6] | ((uint32_t)frame[7] << 8) | ((uint32_t)frame[8] << 16) |
                       ((uint32_t)frame[9] << 24);
        uint8_t iv[12];
        size_t ct = bl - 20;
        if (ctr <= cl.ctr_rx)
            return false;
        make_iv(cl.iv_rx, ctr, iv);
        if (link_aes_gcm_decrypt(cl.k_rx, iv, frame, 10, frame + 10, ct, plain, frame + 10 + ct) != 0)
            return false;
        cl.ctr_rx = ctr;
        parse_body(plain, ct, r);
    } else {
        parse_body(frame + 6, bl, r);
    }
    return true;
}

static int unhex(const char *s, uint8_t *out, size_t len)
{
    if (strlen(s) != 2 * len)
        return -1;
    for (size_t i = 0; i < len; i++) {
        unsigned v;
        if (sscanf(s + 2 * i, "%2x", &v) != 1)
            return -1;
        out[i] = (uint8_t)v;
    }
    return 0;
}

static void hex(const uint8_t *in, size_t len, char *out)
{
    for (size_t i = 0; i < len; i++)
        sprintf(out + 2 * i, "%02x", in[i]);
}

static bool client_hello(void)
{
    uint8_t ce_priv[32], ce_pub[65], cn[16], de_pub[65], dn[16], sig[64], z[32], okm[56];
    uint8_t tb[512], th[32];
    char ce_hex[131], cn_hex[33];
    reply_t r;
    size_t n = 0;

    memset(&cl, 0, sizeof cl);
    link_ec_keygen(ce_priv, ce_pub);
    link_random(cn, sizeof cn);
    hex(ce_pub, 65, ce_hex);
    hex(cn, 16, cn_hex);
    const char *f[] = {"DRAGON", "HELLO", "2", ce_hex, cn_hex};
    send_v2(f, 5, false);
    if (!recv_reply(&r) || r.count != 12 || strcmp(r.f[2], "HELLO") != 0)
        return false;
    if (unhex(r.f[4], de_pub, 65) || unhex(r.f[5], dn, 16) || unhex(r.f[6], cl.ds_pub, 65) ||
        unhex(r.f[8], cl.salt, 16) || unhex(r.f[11], sig, 64))
        return false;
    cl.iterations = (uint32_t)strtoul(r.f[9], NULL, 10);

    memcpy(tb + n, "LINKv2/HS", 9);
    n += 9;
    tb[n++] = 6;
    memcpy(tb + n, "DRAGON", 6);
    n += 6;
    memcpy(tb + n, ce_pub, 65);
    n += 65;
    memcpy(tb + n, cn, 16);
    n += 16;
    memcpy(tb + n, de_pub, 65);
    n += 65;
    memcpy(tb + n, dn, 16);
    n += 16;
    memcpy(tb + n, cl.ds_pub, 65);
    n += 65;
    tb[n++] = 13;
    memcpy(tb + n, "PBKDF2-SHA256", 13);
    n += 13;
    memcpy(tb + n, cl.salt, 16);
    n += 16;
    tb[n++] = (uint8_t)(cl.iterations >> 24);
    tb[n++] = (uint8_t)(cl.iterations >> 16);
    tb[n++] = (uint8_t)(cl.iterations >> 8);
    tb[n++] = (uint8_t)cl.iterations;
    tb[n++] = (uint8_t)(r.f[10][0] - '0');
    link_sha256(tb, n, th);
    if (link_ecdsa_verify(cl.ds_pub, th, sig) != 0)
        return false;
    if (link_ecdh(ce_priv, de_pub, z) != 0)
        return false;
    link_hkdf_sha256(th, 32, z, 32, (const uint8_t *)"LINKv2 session keys", 19, okm, 56);
    memcpy(cl.th, th, 32);
    memcpy(cl.k_tx, okm, 16);
    memcpy(cl.k_rx, okm + 16, 16);
    memcpy(cl.iv_tx, okm + 32, 12);
    memcpy(cl.iv_rx, okm + 44, 12);
    cl.secure = true;
    return true;
}

static void password_key(const char *pwd, const uint8_t salt[16], uint32_t it, uint8_t key[32])
{
    link_pbkdf2_sha256((const uint8_t *)pwd, strlen(pwd), salt, 16, it, key, 32);
}

static void proof(const uint8_t key[32], const char *label, char out_hex[65])
{
    uint8_t msg[64], mac[32];
    size_t l = strlen(label);
    memcpy(msg, label, l);
    memcpy(msg + l, cl.th, 32);
    link_hmac_sha256(key, 32, msg, l + 32, mac);
    hex(mac, 32, out_hex);
}

static bool client_auth(const char *pwd, reply_t *r)
{
    uint8_t key[32];
    char p[65];
    password_key(pwd, cl.salt, cl.iterations, key);
    proof(key, "LINKv2/AUTH", p);
    const char *f[] = {"DRAGON", "AUTH", p};
    send_v2(f, 3, true);
    return recv_reply(r);
}

static bool client_setpwd(const char *pwd, reply_t *r)
{
    uint8_t salt[16], key[32];
    char salt_hex[33], key_hex[65];
    link_random(salt, 16);
    password_key(pwd, salt, 10000, key);
    hex(salt, 16, salt_hex);
    hex(key, 32, key_hex);
    const char *f[] = {"DRAGON", "SETPWD", salt_hex, "10000", key_hex};
    send_v2(f, 5, true);
    return recv_reply(r);
}

/* ---- Tests ---------------------------------------------------------------- */

static const char *STORE = "/tmp/link_tests_store.bin";

static void fresh_device(void)
{
    unlink(STORE);
    link_posix_set_storage_path(STORE);
    CHECK(link_device_init(&dev, &s_cfg) == 0);
    link_channel_init(&ch, &dev, &(link_transport_t){"TEST", capture_write, NULL});
}

static void test_primitives(void)
{
    const uint8_t in[] = {0x11, 0x22, 0x00, 0x33};
    const uint8_t expect[] = {0x03, 0x11, 0x22, 0x02, 0x33};
    uint8_t enc[16], dec[16];
    uint8_t big[600], big_enc[620], big_dec[600];

    CHECK(link_crc16((const uint8_t *)"123456789", 9) == 0x29B1);
    CHECK(link_crc32((const uint8_t *)"123456789", 9) == 0xCBF43926u);
    CHECK(link_cobs_encode(in, 4, enc, sizeof enc) == 5 && memcmp(enc, expect, 5) == 0);
    CHECK(link_cobs_decode(enc, 5, dec, sizeof dec) == 4 && memcmp(dec, in, 4) == 0);

    for (size_t i = 0; i < sizeof big; i++)
        big[i] = (uint8_t)(i % 7 == 0 ? 0 : i);
    size_t e = link_cobs_encode(big, sizeof big, big_enc, sizeof big_enc);
    CHECK(e > 0 && memchr(big_enc, 0, e) == NULL);
    CHECK(link_cobs_decode(big_enc, e, big_dec, sizeof big_dec) == sizeof big);
    CHECK(memcmp(big, big_dec, sizeof big) == 0);
    memset(big, 0xAA, sizeof big); /* aucun zéro : blocs de 254 */
    e = link_cobs_encode(big, sizeof big, big_enc, sizeof big_enc);
    CHECK(link_cobs_decode(big_enc, e, big_dec, sizeof big_dec) == sizeof big);
}

static void test_v1_compat(void)
{
    reply_t r;
    fresh_device();

    send_v1("LINK\x1fGETAPP");
    CHECK(s_out_len == strlen("LINK\x1f" "DRAGON\x1fRETURN\x1fGETAPP\x1f" "DRAGON") + 1);
    CHECK(memcmp(s_out, "LINK\x1f" "DRAGON\x1fRETURN\x1fGETAPP\x1f" "DRAGON", s_out_len - 1) == 0);

    send_v1("LINK\x1f" "DRAGON\x1fGETV");
    CHECK(recv_reply(&r) && r.version == 1 && !strcmp(r.f[4], LINK_PROTOCOL_STRING));
    bool proto = false, locked_false = false;
    for (int i = 0; i < r.count; i++) {
        proto |= !strcmp(r.f[i], "PROTO=1,2");
        locked_false |= !strcmp(r.f[i], "LOCKED=false");
    }
    CHECK(proto && locked_false);

    /* Device non provisionné : commandes applicatives v1 autorisées */
    send_v1("LINK\x1f" "DRAGON\x1fGETTEMP");
    CHECK(recv_reply(&r) && !strcmp(r.f[2], "RETURN") && !strcmp(r.f[4], "21.5"));

    /* Autre APP-ID : silence */
    send_v1("LINK\x1fOTHER\x1fGETV");
    CHECK(s_out_len == 0);

    /* Auth v1 refusée */
    send_v1("LINK\x1f" "DRAGON\x1f" "AUTH_INIT\x1f" "abcd");
    CHECK(recv_reply(&r) && !strcmp(r.f[4], "ERR") && !strcmp(r.f[5], "UNSUPPORTED"));
}

static void test_v2_plain(void)
{
    reply_t r;
    fresh_device();
    const char *f[] = {"DRAGON", "PING"};
    send_v2(f, 2, false);
    CHECK(recv_reply(&r) && r.version == 2 && r.seq == cl.seq && (r.flags & LINK_FLAG_RESP));
    CHECK(r.count == 4 && !strcmp(r.f[1], "RETURN") && !strcmp(r.f[2], "PING") && !strcmp(r.f[3], "PONG"));

    /* AUTH en clair interdit */
    const char *a[] = {"DRAGON", "AUTH", "00"};
    send_v2(a, 3, false);
    CHECK(recv_reply(&r) && !strcmp(r.f[3], "ERR") && !strcmp(r.f[4], "NO_SESSION"));

    /* Trame trop longue ignorée, la suivante fonctionne */
    uint8_t junk[3000];
    memset(junk, 'A', sizeof junk);
    s_out_len = 0;
    link_channel_input(&ch, junk, sizeof junk);
    link_channel_input(&ch, (const uint8_t *)"\0", 1);
    CHECK(s_out_len == 0);
    send_v2(f, 2, false);
    CHECK(recv_reply(&r) && !strcmp(r.f[3], "PONG"));

    /* CRC invalide ignoré */
    uint8_t wire[256];
    size_t w = build_v2(f, 2, false, wire, sizeof wire);
    wire[3] ^= 0x01;
    s_out_len = 0;
    link_channel_input(&ch, wire, w);
    CHECK(s_out_len == 0);
}

static void test_secure_flow(void)
{
    reply_t r;
    fresh_device();

    CHECK(client_hello());
    CHECK(strlen(dev.fingerprint) == 16);

    /* Session non authentifiée sur device non provisionné : SETPWD */
    CHECK(client_setpwd("secret", &r) && r.version == 2 && (r.flags & LINK_FLAG_ENC));
    CHECK(!strcmp(r.f[3], "OK"));
    CHECK(link_device_is_provisioned(&dev));

    /* Les trames en clair sont refusées une fois la session établie */
    const char *ping[] = {"DRAGON", "PING"};
    send_v2(ping, 2, false);
    CHECK(recv_reply(&r) && !strcmp(r.f[4], "NO_SESSION"));

    /* Nouvelle session : commandes protégées refusées avant AUTH */
    CHECK(client_hello());
    const char *led[] = {"DRAGON", "SETLED", "ON"};
    send_v2(led, 3, true);
    CHECK(recv_reply(&r) && !strcmp(r.f[3], "ERR") && !strcmp(r.f[4], "NOT_AUTH"));

    /* Commande publique autorisée */
    const char *temp[] = {"DRAGON", "GETTEMP"};
    send_v2(temp, 2, true);
    CHECK(recv_reply(&r) && !strcmp(r.f[3], "21.5"));

    /* GETV : LOCKED=true */
    const char *getv[] = {"DRAGON", "GETV"};
    send_v2(getv, 2, true);
    CHECK(recv_reply(&r));
    bool locked = false;
    for (int i = 0; i < r.count; i++)
        locked |= !strcmp(r.f[i], "LOCKED=true");
    CHECK(locked);

    /* Mauvais mot de passe */
    CHECK(client_auth("wrong", &r) && !strcmp(r.f[3], "ERR") && !strcmp(r.f[4], "BAD_PWD"));
    CHECK(!strcmp(r.f[5], "2"));

    /* Bon mot de passe */
    CHECK(client_auth("secret", &r) && !strcmp(r.f[3], "OK"));
    send_v2(led, 3, true);
    CHECK(recv_reply(&r) && !strcmp(r.f[3], "OK"));

    /* Rejeu d'une trame chiffrée : ignorée */
    uint8_t wire[512];
    size_t w = build_v2(led, 3, true, wire, sizeof wire);
    s_out_len = 0;
    link_channel_input(&ch, wire, w);
    CHECK(recv_reply(&r) && !strcmp(r.f[3], "OK"));
    s_out_len = 0;
    link_channel_input(&ch, wire, w);
    CHECK(s_out_len == 0);

    /* Trame altérée : ignorée (tag GCM invalide) */
    uint8_t frame[512];
    w = build_v2(led, 3, true, wire, sizeof wire);
    size_t fl = link_cobs_decode(wire, w - 1, frame, sizeof frame);
    frame[12] ^= 0x40;
    uint16_t crc = link_crc16(frame, fl - 2);
    frame[fl - 2] = (uint8_t)crc;
    frame[fl - 1] = (uint8_t)(crc >> 8);
    w = link_cobs_encode(frame, fl, wire, sizeof wire - 1);
    wire[w++] = 0;
    s_out_len = 0;
    link_channel_input(&ch, wire, w);
    CHECK(s_out_len == 0);

    /* Les trames v1 ne contournent pas l'authentification */
    send_v1("LINK\x1f" "DRAGON\x1fSETLED\x1fON");
    CHECK(recv_reply(&r) && !strcmp(r.f[4], "ERR")); /* NO_SESSION : canal sécurisé */

    /* Changement de mot de passe */
    {
        uint8_t old_key[32], salt[16], new_key[32];
        char old_proof[65], salt_hex[33], key_hex[65];
        password_key("secret", cl.salt, cl.iterations, old_key);
        proof(old_key, "LINKv2/CHPWD", old_proof);
        link_random(salt, 16);
        password_key("n3w-pass", salt, 12000, new_key);
        hex(salt, 16, salt_hex);
        hex(new_key, 32, key_hex);
        const char *f[] = {"DRAGON", "CHPWD", old_proof, salt_hex, "12000", key_hex};
        send_v2(f, 6, true);
        CHECK(recv_reply(&r) && !strcmp(r.f[3], "OK"));

        const char *weak[] = {"DRAGON", "CHPWD", old_proof, salt_hex, "100", key_hex};
        send_v2(weak, 6, true);
        CHECK(recv_reply(&r) && !strcmp(r.f[3], "ERR"));
    }

    /* DONE détruit la session */
    const char *done[] = {"DRAGON", "DONE"};
    send_v2(done, 2, true);
    CHECK(recv_reply(&r) && !strcmp(r.f[3], "OK"));
    CHECK(ch.session.state == LINK_SESSION_NONE);

    /* Persistance : le nouveau mot de passe et l'identité survivent au redémarrage */
    char fp[17];
    strcpy(fp, dev.fingerprint);
    CHECK(link_device_init(&dev, &s_cfg) == 0);
    link_channel_init(&ch, &dev, &(link_transport_t){"TEST", capture_write, NULL});
    CHECK(!strcmp(fp, dev.fingerprint));
    CHECK(client_hello());
    CHECK(cl.iterations == 12000);
    CHECK(client_auth("secret", &r) && !strcmp(r.f[4], "BAD_PWD"));
    CHECK(client_auth("n3w-pass", &r) && !strcmp(r.f[3], "OK"));

    /* Évènement chiffré */
    const char *args[] = {"22.0"};
    s_out_len = 0;
    CHECK(link_send_event(&ch, "TEMP", 1, args) == 0);
    CHECK(recv_reply(&r) && (r.flags & LINK_FLAG_EVENT) && (r.flags & LINK_FLAG_ENC) && r.seq == 0);
    CHECK(!strcmp(r.f[1], "TEMP") && !strcmp(r.f[2], "22.0"));

    /* Reset usine */
    const char *fr[] = {"DRAGON", "FRESET"};
    send_v2(fr, 2, true);
    CHECK(recv_reply(&r) && !strcmp(r.f[3], "OK"));
    CHECK(!link_device_is_provisioned(&dev));
}

static void test_rate_limit(void)
{
    reply_t r;
    fresh_device();
    CHECK(client_hello());
    CHECK(client_setpwd("pw", &r) && !strcmp(r.f[3], "OK"));
    CHECK(client_hello());
    CHECK(client_auth("x1", &r) && !strcmp(r.f[5], "2"));
    CHECK(client_auth("x2", &r) && !strcmp(r.f[5], "1"));
    CHECK(client_auth("x3", &r) && !strcmp(r.f[5], "0"));
    /* 4e essai immédiat : temporisation active, même avec le bon mot de passe */
    CHECK(client_auth("pw", &r) && !strcmp(r.f[4], "LOCKED"));
    CHECK(dev.persist.auth_failures == 3);

    /* La temporisation survit au redémarrage */
    CHECK(link_device_init(&dev, &s_cfg) == 0);
    link_channel_init(&ch, &dev, &(link_transport_t){"TEST", capture_write, NULL});
    CHECK(client_hello());
    CHECK(client_auth("pw", &r) && !strcmp(r.f[4], "LOCKED"));

    sleep(2);
    CHECK(client_auth("pw", &r) && !strcmp(r.f[3], "OK"));
    CHECK(dev.persist.auth_failures == 0);
}

static void test_discovery(void)
{
    uint8_t buf[256];
    fresh_device();
    CHECK(link_is_discover_request((const uint8_t *)"LINK\x1f" "DISCOVER", 13));
    CHECK(link_is_discover_request((const uint8_t *)"LINK\x1f" "DISCOVER\0", 14));
    CHECK(!link_is_discover_request((const uint8_t *)"LINK\x1fGETAPP", 11));
    size_t n = link_build_discover_response(&dev, 5000, buf, sizeof buf);
    CHECK(n > 0 && buf[n - 1] == 0);
    CHECK(strstr((char *)buf, "PORT=5000") != NULL);
    CHECK(strstr((char *)buf, dev.fingerprint) != NULL);
}

int main(void)
{
    test_primitives();
    test_v1_compat();
    test_v2_plain();
    test_secure_flow();
    test_rate_limit();
    test_discovery();
    unlink(STORE);
    printf("%d vérifications, %d échec(s)\n", s_checks, s_failures);
    return s_failures ? 1 : 0;
}
