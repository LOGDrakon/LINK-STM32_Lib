/*
 * LINK Device — port hôte POSIX (Linux / macOS) pour tests et simulation.
 */
#define _DEFAULT_SOURCE
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "link/link_port.h"
#include "link_port_posix.h"

static const char *s_storage_path = "link_device.bin";
static const char *s_uid = "HOST-00000001";

void link_posix_set_storage_path(const char *path)
{
    s_storage_path = path;
}

void link_posix_set_uid(const char *uid)
{
    s_uid = uid;
}

uint32_t link_port_millis(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint32_t)((uint64_t)ts.tv_sec * 1000u + (uint64_t)ts.tv_nsec / 1000000u);
}

int link_port_entropy(uint8_t *out, size_t len)
{
    int fd = open("/dev/urandom", O_RDONLY);
    size_t got = 0;
    if (fd < 0)
        return -1;
    while (got < len) {
        ssize_t n = read(fd, out + got, len - got);
        if (n <= 0) {
            close(fd);
            return -1;
        }
        got += (size_t)n;
    }
    close(fd);
    return 0;
}

int link_port_storage_read(void *buf, size_t len)
{
    FILE *f = fopen(s_storage_path, "rb");
    size_t n;
    if (!f)
        return -1;
    n = fread(buf, 1, len, f);
    fclose(f);
    return n == len ? 0 : -1;
}

int link_port_storage_write(const void *buf, size_t len)
{
    char tmp[512];
    FILE *f;
    snprintf(tmp, sizeof tmp, "%s.tmp", s_storage_path);
    f = fopen(tmp, "wb");
    if (!f)
        return -1;
    if (fwrite(buf, 1, len, f) != len) {
        fclose(f);
        return -1;
    }
    fflush(f);
    fsync(fileno(f));
    fclose(f);
    return rename(tmp, s_storage_path) == 0 ? 0 : -1; /* écriture atomique */
}

void link_port_get_uid(char *out, size_t cap)
{
    snprintf(out, cap, "%s", s_uid);
}
