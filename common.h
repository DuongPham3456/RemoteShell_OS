#ifndef COMMON_H
#define COMMON_H

#include <openssl/ssl.h>
#include <stdint.h>

#define MAX_PAYLOAD 4096

/* Giao thức: [type 1 byte][length 2 byte big-endian][payload] */
enum msg_type {
    MSG_AUTH = 1,   /* "user\0password\0" */
    MSG_AUTH_OK,
    MSG_AUTH_FAIL,
    MSG_DATA,       /* phím gõ (client) hoặc output của shell (server) */
    MSG_WINSIZE,    /* 2 byte số dòng + 2 byte số cột */
    MSG_EXIT        /* 1 byte exit status của shell */
};

int send_msg(SSL *ssl, uint8_t type, const void *data, uint16_t len);
/* buf phải chứa được MAX_PAYLOAD byte. Trả về -1 nếu mất kết nối */
int recv_msg(SSL *ssl, uint8_t *type, void *buf, uint16_t *len);
int write_all(int fd, const void *buf, size_t n);

#endif
