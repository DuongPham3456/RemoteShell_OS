#include <errno.h>
#include <string.h>
#include <unistd.h>
#include "common.h"

/* TCP là luồng byte, một lần đọc có thể chưa đủ -> đọc cho đến khi đủ n */
static int read_full(SSL *ssl, void *buf, int n)
{
    char *p = buf;
    while (n > 0) {
        int r = SSL_read(ssl, p, n);
        if (r <= 0)
            return -1;
        p += r;
        n -= r;
    }
    return 0;
}

int send_msg(SSL *ssl, uint8_t type, const void *data, uint16_t len)
{
    unsigned char pkt[3 + MAX_PAYLOAD];

    if (len > MAX_PAYLOAD)
        return -1;
    pkt[0] = type;
    pkt[1] = len >> 8;
    pkt[2] = len & 0xff;
    if (len)
        memcpy(pkt + 3, data, len);
    return SSL_write(ssl, pkt, 3 + len) == 3 + len ? 0 : -1;
}

int recv_msg(SSL *ssl, uint8_t *type, void *buf, uint16_t *len)
{
    unsigned char h[3];

    if (read_full(ssl, h, 3) < 0)
        return -1;
    *type = h[0];
    *len = (h[1] << 8) | h[2];
    if (*len > MAX_PAYLOAD)
        return -1;
    return read_full(ssl, buf, *len);
}

int write_all(int fd, const void *buf, size_t n)
{
    const char *p = buf;
    while (n > 0) {
        ssize_t w = write(fd, p, n);
        if (w < 0) {
            if (errno == EINTR)
                continue;
            return -1;
        }
        p += w;
        n -= w;
    }
    return 0;
}
