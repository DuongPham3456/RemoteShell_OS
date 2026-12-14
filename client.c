/* client.c - Remote shell client: terminal raw mode + chuyển tiếp qua TLS */
#define _DEFAULT_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <netdb.h>
#include <openssl/err.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <termios.h>
#include <unistd.h>
#include "common.h"

static struct termios saved_tio;
static volatile sig_atomic_t resized = 1;   /* = 1 để gửi kích thước lần đầu */

static void restore_tty(void) { tcsetattr(STDIN_FILENO, TCSADRAIN, &saved_tio); }
static void on_winch(int sig) { (void)sig; resized = 1; }

static void send_winsize(SSL *ssl)
{
    struct winsize ws;
    if (ioctl(STDIN_FILENO, TIOCGWINSZ, &ws) < 0)
        return;
    uint16_t v[2] = { htons(ws.ws_row), htons(ws.ws_col) };
    send_msg(ssl, MSG_WINSIZE, v, sizeof v);
}

static int tcp_connect(const char *host, const char *port)
{
    struct addrinfo hints = { .ai_socktype = SOCK_STREAM }, *res, *p;
    if (getaddrinfo(host, port, &hints, &res) != 0)
        return -1;
    int fd = -1;
    for (p = res; p; p = p->ai_next) {
        fd = socket(p->ai_family, p->ai_socktype, p->ai_protocol);
        if (fd >= 0 && connect(fd, p->ai_addr, p->ai_addrlen) == 0)
            break;
        if (fd >= 0)
            close(fd);
        fd = -1;
    }
    freeaddrinfo(res);
    return fd;
}

int main(int argc, char **argv)
{
    if (argc != 4) {
        fprintf(stderr, "Cách dùng: %s <host> <port> <user>\n", argv[0]);
        return 1;
    }

    SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
    /* Chỉ tin chứng chỉ của server (tương tự known_hosts của SSH) */
    if (!ctx || SSL_CTX_load_verify_locations(ctx, "server.crt", NULL) != 1) {
        fprintf(stderr, "Không đọc được server.crt\n");
        return 1;
    }
    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);

    /* Hỏi mật khẩu trước khi kết nối để không bị server timeout */
    char *pass = getpass("Password: ");
    char buf[MAX_PAYLOAD];
    int n = snprintf(buf, sizeof buf, "%s%c%s", argv[3], 0, pass);
    explicit_bzero(pass, strlen(pass));
    if (n >= (int)sizeof buf)
        return 1;

    signal(SIGPIPE, SIG_IGN);
    int sock = tcp_connect(argv[1], argv[2]);
    if (sock < 0) {
        fprintf(stderr, "Không kết nối được %s:%s\n", argv[1], argv[2]);
        return 1;
    }
    SSL *ssl = SSL_new(ctx);
    SSL_set_fd(ssl, sock);
    if (SSL_connect(ssl) != 1) {
        ERR_print_errors_fp(stderr);
        return 1;
    }

    uint8_t type;
    uint16_t len;
    int rc = send_msg(ssl, MSG_AUTH, buf, n + 1);
    explicit_bzero(buf, sizeof buf);
    if (rc < 0 || recv_msg(ssl, &type, buf, &len) < 0 || type != MSG_AUTH_OK) {
        fprintf(stderr, "Đăng nhập thất bại\n");
        return 1;
    }

    if (isatty(STDIN_FILENO)) {
        tcgetattr(STDIN_FILENO, &saved_tio);
        atexit(restore_tty);
        struct termios raw = saved_tio;
        cfmakeraw(&raw);        /* Ctrl+C, Tab, mũi tên... gửi nguyên sang server */
        tcsetattr(STDIN_FILENO, TCSADRAIN, &raw);
    }

    struct sigaction sa = { 0 };
    sa.sa_handler = on_winch;
    sa.sa_flags = SA_RESTART;
    sigaction(SIGWINCH, &sa, NULL);

    struct pollfd fds[2] = { { STDIN_FILENO, POLLIN, 0 }, { sock, POLLIN, 0 } };
    int status = 1;

    for (;;) {
        if (resized) {
            resized = 0;
            send_winsize(ssl);
        }
        if (poll(fds, 2, SSL_pending(ssl) ? 0 : -1) < 0) {
            if (errno == EINTR)
                continue;
            break;
        }
        if (fds[0].revents) {
            ssize_t r = read(STDIN_FILENO, buf, sizeof buf);
            if (r <= 0)
                fds[0].fd = -1;          /* hết input, vẫn chờ output */
            else if (send_msg(ssl, MSG_DATA, buf, r) < 0)
                break;
        }
        if (SSL_pending(ssl) || fds[1].revents) {
            if (recv_msg(ssl, &type, buf, &len) < 0)
                break;
            if (type == MSG_DATA) {
                write_all(STDOUT_FILENO, buf, len);
            } else if (type == MSG_EXIT && len == 1) {
                status = (unsigned char)buf[0];
                break;
            }
        }
    }

    SSL_shutdown(ssl);
    SSL_free(ssl);
    SSL_CTX_free(ctx);
    close(sock);
    fprintf(stderr, "\r\nĐã đóng kết nối.\r\n");
    return status;
}
