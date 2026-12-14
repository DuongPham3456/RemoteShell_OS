/* server.c - Remote shell server: mỗi client = 1 tiến trình con + 1 PTY */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <crypt.h>
#include <ctype.h>
#include <errno.h>
#include <openssl/err.h>
#include <poll.h>
#include <pty.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#include "common.h"

#define MAX_CLIENTS  10
#define AUTH_TIMEOUT 30

static volatile sig_atomic_t active = 0;   /* số phiên đang chạy */

/* Thu dọn tiến trình con đã kết thúc để không còn zombie */
static void on_sigchld(int sig)
{
    (void)sig;
    int saved = errno;
    while (waitpid(-1, NULL, WNOHANG) > 0)
        active--;
    errno = saved;
}

/* Nhiều tiến trình cùng ghi một file log -> flock() để loại trừ tương hỗ */
static void log_event(const char *fmt, ...)
{
    FILE *f = fopen("server.log", "ae");
    if (!f)
        return;
    flock(fileno(f), LOCK_EX);

    time_t t = time(NULL);
    char ts[32];
    strftime(ts, sizeof ts, "%F %T", localtime(&t));
    fprintf(f, "%s [pid %d] ", ts, (int)getpid());
    va_list ap;
    va_start(ap, fmt);
    vfprintf(f, fmt, ap);
    va_end(ap);
    fputc('\n', f);
    fflush(f);

    flock(fileno(f), LOCK_UN);
    fclose(f);
}

/* users.txt: mỗi dòng "ten:$6$salt$hash" (SHA-512, có salt) */
static int check_password(const char *user, const char *pass)
{
    FILE *f = fopen("users.txt", "re");
    if (!f)
        return 0;

    char line[512];
    int ok = 0;
    while (!ok && fgets(line, sizeof line, f)) {
        line[strcspn(line, "\r\n")] = '\0';
        char *hash = strchr(line, ':');
        if (!hash)
            continue;
        *hash++ = '\0';
        if (strcmp(line, user) != 0)
            continue;
        char *h = crypt(pass, hash);
        ok = h && strcmp(h, hash) == 0;
    }
    fclose(f);
    return ok;
}

static int authenticate(SSL *ssl, char *user, size_t ulen)
{
    char buf[MAX_PAYLOAD + 1];
    uint8_t type;
    uint16_t len;

    if (recv_msg(ssl, &type, buf, &len) < 0 || type != MSG_AUTH)
        return 0;
    buf[len] = '\0';
    size_t n = strlen(buf);
    if (n >= len)               /* thiếu phần mật khẩu */
        return 0;

    int ok = check_password(buf, buf + n + 1);
    snprintf(user, ulen, "%s", buf);
    for (char *p = user; *p; p++)        /* chống chèn dòng giả vào log */
        if (iscntrl((unsigned char)*p))
            *p = '?';
    explicit_bzero(buf, sizeof buf);     /* xóa mật khẩu khỏi bộ nhớ */

    if (!ok)
        sleep(2);                        /* làm chậm việc dò mật khẩu */
    send_msg(ssl, ok ? MSG_AUTH_OK : MSG_AUTH_FAIL, NULL, 0);
    return ok;
}

/* Chuyển tiếp 2 chiều: socket <-> PTY master, dùng poll() */
static void relay(SSL *ssl, int sock, int master)
{
    char buf[MAX_PAYLOAD];
    struct pollfd fds[2] = { { sock, POLLIN, 0 }, { master, POLLIN, 0 } };

    for (;;) {
        /* TLS có thể còn dữ liệu trong bộ đệm mà poll() không thấy */
        if (poll(fds, 2, SSL_pending(ssl) ? 0 : -1) < 0) {
            if (errno == EINTR)
                continue;
            break;
        }
        if (SSL_pending(ssl) || fds[0].revents) {
            uint8_t type;
            uint16_t len;
            if (recv_msg(ssl, &type, buf, &len) < 0)
                break;                   /* client ngắt kết nối */
            if (type == MSG_DATA) {
                if (write_all(master, buf, len) < 0)
                    break;
            } else if (type == MSG_WINSIZE && len == 4) {
                uint16_t v[2];
                memcpy(v, buf, sizeof v);
                struct winsize ws = { .ws_row = ntohs(v[0]),
                                      .ws_col = ntohs(v[1]) };
                ioctl(master, TIOCSWINSZ, &ws);
            }
        }
        if (fds[1].revents) {
            ssize_t n = read(master, buf, sizeof buf);
            if (n <= 0)
                break;                   /* shell đã thoát (Linux trả EIO) */
            if (send_msg(ssl, MSG_DATA, buf, n) < 0)
                break;
        }
    }
}

/* Chạy trong tiến trình con, phục vụ đúng một client */
static void session(SSL_CTX *ctx, int sock, const char *ip)
{
    signal(SIGCHLD, SIG_DFL);   /* để tự waitpid() cho bash */
    alarm(AUTH_TIMEOUT);        /* quá hạn đăng nhập -> SIGALRM kết thúc */

    SSL *ssl = SSL_new(ctx);
    SSL_set_fd(ssl, sock);
    char user[64] = "?";

    if (SSL_accept(ssl) != 1 || !authenticate(ssl, user, sizeof user)) {
        log_event("AUTH FAIL user=%s ip=%s", user, ip);
        goto done;
    }
    alarm(0);

    int master;
    pid_t pid = forkpty(&master, NULL, NULL, NULL);
    if (pid < 0) {
        perror("forkpty");
        goto done;
    }
    if (pid == 0) {             /* cháu: stdin/out/err đã là PTY slave */
        signal(SIGPIPE, SIG_DFL);   /* SIG_IGN được giữ qua exec nên phải reset */
        setenv("TERM", "xterm-256color", 1);
        execl("/bin/bash", "bash", "--login", (char *)NULL);
        _exit(127);
    }

    log_event("LOGIN user=%s ip=%s shell_pid=%d", user, ip, (int)pid);
    relay(ssl, sock, master);
    close(master);              /* kernel gửi SIGHUP nếu shell còn chạy */

    int status = 0;
    waitpid(pid, &status, 0);
    uint8_t code = WIFEXITED(status) ? WEXITSTATUS(status)
                                     : 128 + WTERMSIG(status);
    send_msg(ssl, MSG_EXIT, &code, 1);
    log_event("LOGOUT user=%s status=%d", user, code);
done:
    SSL_shutdown(ssl);
    SSL_free(ssl);
    close(sock);
}

int main(int argc, char **argv)
{
    int port = argc > 1 ? atoi(argv[1]) : 2222;
    const char *bind_ip = argc > 2 ? argv[2] : "127.0.0.1";

    SSL_CTX *ctx = SSL_CTX_new(TLS_server_method());
    if (!ctx ||
        SSL_CTX_use_certificate_file(ctx, "server.crt", SSL_FILETYPE_PEM) != 1 ||
        SSL_CTX_use_PrivateKey_file(ctx, "server.key", SSL_FILETYPE_PEM) != 1) {
        ERR_print_errors_fp(stderr);
        return 1;
    }
    SSL_CTX_set_num_tickets(ctx, 0);

    struct sigaction sa = { 0 };
    sa.sa_handler = on_sigchld;
    sa.sa_flags = SA_RESTART | SA_NOCLDSTOP;
    sigaction(SIGCHLD, &sa, NULL);
    signal(SIGPIPE, SIG_IGN);   /* ghi vào socket đã đóng không làm chết server */

    int lfd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    int on = 1;
    setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &on, sizeof on);
    struct sockaddr_in addr = { .sin_family = AF_INET, .sin_port = htons(port) };
    if (inet_pton(AF_INET, bind_ip, &addr.sin_addr) != 1 ||
        bind(lfd, (struct sockaddr *)&addr, sizeof addr) < 0 ||
        listen(lfd, 8) < 0) {
        perror("bind/listen");
        return 1;
    }
    printf("Server đang nghe tại %s:%d\n", bind_ip, port);
    fflush(stdout);

    sigset_t chld;
    sigemptyset(&chld);
    sigaddset(&chld, SIGCHLD);

    for (;;) {
        struct sockaddr_in peer;
        socklen_t plen = sizeof peer;
        int sock = accept4(lfd, (struct sockaddr *)&peer, &plen, SOCK_CLOEXEC);
        if (sock < 0) {
            if (errno != EINTR)
                perror("accept");
            continue;
        }
        char ip[INET_ADDRSTRLEN];
        inet_ntop(AF_INET, &peer.sin_addr, ip, sizeof ip);

        /* Vùng tranh chấp: 'active' cũng bị handler SIGCHLD sửa */
        sigprocmask(SIG_BLOCK, &chld, NULL);
        if (active >= MAX_CLIENTS) {
            log_event("REJECT (quá tải) ip=%s", ip);
        } else {
            pid_t pid = fork();
            if (pid == 0) {
                sigprocmask(SIG_UNBLOCK, &chld, NULL);
                close(lfd);
                session(ctx, sock, ip);
                exit(0);
            }
            if (pid > 0)
                active++;
            else
                perror("fork");
        }
        sigprocmask(SIG_UNBLOCK, &chld, NULL);
        close(sock);            /* cha không dùng socket của client */
    }
}
