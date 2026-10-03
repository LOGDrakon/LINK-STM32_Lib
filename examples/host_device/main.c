/*
 * LINK Device — simulateur hôte basé sur la vraie pile C.
 *
 * Expose le même device sur :
 *   - TCP   (Wi-Fi/Ethernet simulé)   --port 5000
 *   - UDP   découverte                 --discovery-port 47800
 *   - PTY   port série virtuel         --pty   (Linux/macOS)
 *
 * Exemples :
 *   ./link_host_device
 *   ./link_host_device --app-id DRAGON --password secret --storage /tmp/dragon.bin
 */
#define _DEFAULT_SOURCE
#define _XOPEN_SOURCE 600
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <termios.h>
#include <unistd.h>

#include "link/link.h"
#include "link/link_port.h"
#include "link_port_posix.h"

#define MAX_TCP_CLIENTS (LINK_MAX_CHANNELS - 1)

typedef struct {
    int fd;
    bool subscribed;
    link_channel_t ch;
} slot_t;

static slot_t s_tcp[MAX_TCP_CLIENTS];
static slot_t s_pty;
static link_device_t s_dev;
static double s_temp = 24.6;
static bool s_led;
static volatile sig_atomic_t s_stop;

static int fd_write(void *ctx, const uint8_t *data, size_t len)
{
    slot_t *slot = ctx;
    size_t done = 0;
    while (done < len) {
        ssize_t n = write(slot->fd, data + done, len - done);
        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0)
            return -1;
        done += (size_t)n;
    }
    return 0;
}

static slot_t *slot_of(link_request_t *req)
{
    return (slot_t *)req->ch->transport.ctx;
}

/* ---- Commandes applicatives de démonstration ---------------------------- */

static void on_gettemp(link_request_t *req, void *user)
{
    (void)user;
    link_reply_begin(req);
    link_reply_argf(req, "%.1f", s_temp);
    link_reply_end(req);
}

static void on_setled(link_request_t *req, void *user)
{
    (void)user;
    if (req->argc < 1 || (strcmp(req->argv[0], "ON") != 0 && strcmp(req->argv[0], "OFF") != 0)) {
        link_reply_err(req, "BAD_ARGS");
        return;
    }
    s_led = strcmp(req->argv[0], "ON") == 0;
    printf("[LINK-HOST] LED %s\n", s_led ? "ON" : "OFF");
    link_reply_ok(req);
}

static void on_echo(link_request_t *req, void *user)
{
    (void)user;
    link_reply_begin(req);
    for (uint8_t i = 0; i < req->argc; i++)
        link_reply_arg_bin(req, (const uint8_t *)req->argv[i], req->arg_len[i]);
    link_reply_end(req);
}

static void on_subscribe(link_request_t *req, void *user)
{
    (void)user;
    slot_of(req)->subscribed = true;
    link_reply_ok(req);
}

static const link_command_t s_commands[] = {
    {"GETTEMP", on_gettemp, LINK_CMD_PUBLIC},
    {"SETLED", on_setled, 0},
    {"ECHO", on_echo, 0},
    {"SUBSCRIBE", on_subscribe, 0},
};

static link_device_config_t s_cfg = {
    .app_id = "DRAGON",
    .model = "Dragon-Sensor",
    .fw_version = "2.0.0-host",
    .name = "Dragon (host)",
    .transports = "WIFI,UART",
    .commands = s_commands,
    .command_count = sizeof s_commands / sizeof s_commands[0],
};

/* ---- Réseau ------------------------------------------------------------ */

static int open_tcp(uint16_t port)
{
    int fd = socket(AF_INET, SOCK_STREAM, 0), one = 1;
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons(port), .sin_addr.s_addr = htonl(INADDR_ANY)};
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    if (bind(fd, (struct sockaddr *)&a, sizeof a) != 0 || listen(fd, 4) != 0) {
        perror("tcp");
        exit(1);
    }
    return fd;
}

static int open_udp(uint16_t port)
{
    int fd = socket(AF_INET, SOCK_DGRAM, 0), one = 1;
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons(port), .sin_addr.s_addr = htonl(INADDR_ANY)};
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    setsockopt(fd, SOL_SOCKET, SO_BROADCAST, &one, sizeof one);
    if (bind(fd, (struct sockaddr *)&a, sizeof a) != 0) {
        perror("udp");
        return -1;
    }
    return fd;
}

static int open_pty(void)
{
    struct termios t;
    int fd = posix_openpt(O_RDWR | O_NOCTTY);
    if (fd < 0 || grantpt(fd) != 0 || unlockpt(fd) != 0) {
        perror("pty");
        return -1;
    }
    tcgetattr(fd, &t);
    cfmakeraw(&t);
    tcsetattr(fd, TCSANOW, &t);
    printf("[LINK-HOST] Port série virtuel : %s\n", ptsname(fd));
    return fd;
}

static void provision_from_password(const char *password)
{
    uint8_t salt[LINK_SALT_LEN], key[LINK_VERIFIER_LEN];
    if (link_device_is_provisioned(&s_dev))
        return;
    link_random(salt, sizeof salt);
    if (link_pbkdf2_sha256((const uint8_t *)password, strlen(password), salt, sizeof salt,
                           LINK_MIN_KDF_ITERATIONS, key, sizeof key) != 0 ||
        link_device_set_password_verifier(&s_dev, salt, LINK_MIN_KDF_ITERATIONS, key) != 0) {
        fprintf(stderr, "provisioning impossible\n");
        exit(1);
    }
    printf("[LINK-HOST] Device provisionné avec le mot de passe fourni\n");
}

static void on_signal(int sig)
{
    (void)sig;
    s_stop = 1;
}

int main(int argc, char **argv)
{
    uint16_t tcp_port = LINK_DEFAULT_TCP_PORT, udp_port = LINK_DISCOVERY_UDP_PORT;
    const char *password = NULL;
    bool use_pty = false, reset = false;
    int listen_fd, udp_fd;
    uint32_t last_event = 0;

    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--port") && i + 1 < argc)
            tcp_port = (uint16_t)atoi(argv[++i]);
        else if (!strcmp(argv[i], "--discovery-port") && i + 1 < argc)
            udp_port = (uint16_t)atoi(argv[++i]);
        else if (!strcmp(argv[i], "--app-id") && i + 1 < argc)
            s_cfg.app_id = argv[++i];
        else if (!strcmp(argv[i], "--uid") && i + 1 < argc)
            link_posix_set_uid(argv[++i]);
        else if (!strcmp(argv[i], "--storage") && i + 1 < argc)
            link_posix_set_storage_path(argv[++i]);
        else if (!strcmp(argv[i], "--password") && i + 1 < argc)
            password = argv[++i];
        else if (!strcmp(argv[i], "--pty"))
            use_pty = true;
        else if (!strcmp(argv[i], "--factory-reset"))
            reset = true;
        else {
            printf("usage: %s [--port N] [--discovery-port N] [--app-id ID] [--uid UID]\n"
                   "          [--storage FILE] [--password PWD] [--pty] [--factory-reset]\n", argv[0]);
            return 2;
        }
    }

    signal(SIGINT, on_signal);
    signal(SIGTERM, on_signal);
    signal(SIGPIPE, SIG_IGN);

    if (link_device_init(&s_dev, &s_cfg) != 0) {
        fprintf(stderr, "link_device_init a échoué\n");
        return 1;
    }
    if (reset)
        link_device_factory_reset(&s_dev, false);
    if (password)
        provision_from_password(password);

    for (int i = 0; i < MAX_TCP_CLIENTS; i++) {
        s_tcp[i].fd = -1;
        link_channel_init(&s_tcp[i].ch, &s_dev, &(link_transport_t){"WIFI", fd_write, &s_tcp[i]});
    }
    s_pty.fd = use_pty ? open_pty() : -1;
    link_channel_init(&s_pty.ch, &s_dev, &(link_transport_t){"UART", fd_write, &s_pty});

    listen_fd = open_tcp(tcp_port);
    udp_fd = open_udp(udp_port);
    printf("[LINK-HOST] APP-ID=%s UID=%s FP=%s PROV=%d — TCP %u, découverte UDP %u\n", s_cfg.app_id,
           s_dev.uid, s_dev.fingerprint, link_device_is_provisioned(&s_dev), tcp_port, udp_port);
    fflush(stdout);

    while (!s_stop) {
        struct pollfd pfd[MAX_TCP_CLIENTS + 3];
        int map[MAX_TCP_CLIENTS + 3];
        int n = 0;

        pfd[n] = (struct pollfd){listen_fd, POLLIN, 0};
        map[n++] = -1;
        if (udp_fd >= 0) {
            pfd[n] = (struct pollfd){udp_fd, POLLIN, 0};
            map[n++] = -2;
        }
        if (s_pty.fd >= 0) {
            pfd[n] = (struct pollfd){s_pty.fd, POLLIN, 0};
            map[n++] = -3;
        }
        for (int i = 0; i < MAX_TCP_CLIENTS; i++)
            if (s_tcp[i].fd >= 0) {
                pfd[n] = (struct pollfd){s_tcp[i].fd, POLLIN, 0};
                map[n++] = i;
            }

        if (poll(pfd, (nfds_t)n, 500) < 0) {
            if (errno == EINTR)
                continue;
            break;
        }

        for (int k = 0; k < n; k++) {
            uint8_t buf[2048];
            if (!(pfd[k].revents & (POLLIN | POLLHUP | POLLERR)))
                continue;

            if (map[k] == -1) {
                int c = accept(listen_fd, NULL, NULL), placed = 0;
                for (int i = 0; c >= 0 && i < MAX_TCP_CLIENTS; i++)
                    if (s_tcp[i].fd < 0) {
                        s_tcp[i].fd = c;
                        s_tcp[i].subscribed = false;
                        link_channel_reset(&s_tcp[i].ch);
                        placed = 1;
                        printf("[LINK-HOST] client TCP #%d connecté\n", i);
                        break;
                    }
                if (c >= 0 && !placed)
                    close(c);
            } else if (map[k] == -2) {
                struct sockaddr_in from;
                socklen_t fl = sizeof from;
                ssize_t r = recvfrom(udp_fd, buf, sizeof buf, 0, (struct sockaddr *)&from, &fl);
                if (r > 0 && link_is_discover_request(buf, (size_t)r)) {
                    size_t len = link_build_discover_response(&s_dev, tcp_port, buf, sizeof buf);
                    if (len)
                        sendto(udp_fd, buf, len, 0, (struct sockaddr *)&from, fl);
                }
            } else if (map[k] == -3) {
                ssize_t r = read(s_pty.fd, buf, sizeof buf);
                if (r > 0)
                    link_channel_input(&s_pty.ch, buf, (size_t)r);
            } else {
                slot_t *s = &s_tcp[map[k]];
                ssize_t r = read(s->fd, buf, sizeof buf);
                if (r <= 0) {
                    printf("[LINK-HOST] client TCP #%d déconnecté\n", map[k]);
                    close(s->fd);
                    s->fd = -1;
                    link_channel_reset(&s->ch); /* détruit la session */
                } else {
                    link_channel_input(&s->ch, buf, (size_t)r);
                }
            }
        }

        /* Évènement périodique pour les clients abonnés. */
        if (link_port_millis() - last_event > 5000u) {
            char t[16];
            const char *args[] = {t};
            last_event = link_port_millis();
            s_temp += 0.1;
            snprintf(t, sizeof t, "%.1f", s_temp);
            for (int i = 0; i < MAX_TCP_CLIENTS; i++)
                if (s_tcp[i].fd >= 0 && s_tcp[i].subscribed)
                    link_send_event(&s_tcp[i].ch, "TEMP", 1, args);
        }
        fflush(stdout);
    }

    printf("[LINK-HOST] arrêt\n");
    return 0;
}
