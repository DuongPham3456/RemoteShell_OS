/* client_win.c - Remote shell client cho Windows: console ở chế độ "raw" (VT) + TLS */
#define WIN32_LEAN_AND_MEAN
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "../common.h"
#include "winutil.h"

#ifndef ENABLE_VIRTUAL_TERMINAL_INPUT
#define ENABLE_VIRTUAL_TERMINAL_INPUT 0x0200
#endif
#ifndef ENABLE_VIRTUAL_TERMINAL_PROCESSING
#define ENABLE_VIRTUAL_TERMINAL_PROCESSING 0x0004
#endif
#ifndef DISABLE_NEWLINE_AUTO_RETURN
#define DISABLE_NEWLINE_AUTO_RETURN 0x0008
#endif

static HANDLE hIn, hOut;
static DWORD saved_in, saved_out;
static UINT saved_cp_in, saved_cp_out;
static int in_console, out_console;

static void restore_console(void)
{
    if (in_console)
        SetConsoleMode(hIn, saved_in);
    if (out_console)
        SetConsoleMode(hOut, saved_out);
    SetConsoleCP(saved_cp_in);
    SetConsoleOutputCP(saved_cp_out);
}

static void send_winsize(SSL *ssl)
{
    CONSOLE_SCREEN_BUFFER_INFO ci;

    if (!out_console || !GetConsoleScreenBufferInfo(hOut, &ci))
        return;
    uint16_t v[2] = { htons((u_short)(ci.srWindow.Bottom - ci.srWindow.Top + 1)),
                      htons((u_short)(ci.srWindow.Right - ci.srWindow.Left + 1)) };
    send_msg(ssl, MSG_WINSIZE, v, sizeof v);
}

static SOCKET tcp_connect(const char *host, const char *port)
{
    struct addrinfo hints = { 0 }, *res, *p;
    SOCKET s = INVALID_SOCKET;

    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(host, port, &hints, &res) != 0)
        return INVALID_SOCKET;
    for (p = res; p; p = p->ai_next) {
        s = socket(p->ai_family, p->ai_socktype, p->ai_protocol);
        if (s != INVALID_SOCKET && connect(s, p->ai_addr, (int)p->ai_addrlen) == 0)
            break;
        if (s != INVALID_SOCKET)
            closesocket(s);
        s = INVALID_SOCKET;
    }
    freeaddrinfo(res);
    return s;
}

/* Đọc phím từ console: trong chế độ VT, mỗi phím (kể cả mũi tên, Ctrl+C)
 * đến dưới dạng chuỗi ký tự; đổi sang UTF-8 để gửi đi.
 * Trả về số byte, 0 nếu chưa có phím nào. */
static int read_keys(char *out, int cap, int *resized)
{
    static wchar_t carry;               /* nửa đầu của cặp surrogate */
    wchar_t w[260];
    int nw = 0;
    DWORD n = 0;

    if (carry) {
        w[nw++] = carry;
        carry = 0;
    }
    GetNumberOfConsoleInputEvents(hIn, &n);
    while (n-- && nw < 256) {
        INPUT_RECORD rec;
        DWORD got = 0;
        if (!ReadConsoleInputW(hIn, &rec, 1, &got) || !got)
            break;
        if (rec.EventType == WINDOW_BUFFER_SIZE_EVENT)
            *resized = 1;               /* thay cho SIGWINCH */
        else if (rec.EventType == KEY_EVENT && rec.Event.KeyEvent.bKeyDown &&
                 rec.Event.KeyEvent.uChar.UnicodeChar)
            w[nw++] = rec.Event.KeyEvent.uChar.UnicodeChar;
    }
    if (nw && w[nw - 1] >= 0xD800 && w[nw - 1] <= 0xDBFF)
        carry = w[--nw];
    if (!nw)
        return 0;
    return WideCharToMultiByte(CP_UTF8, 0, w, nw, out, cap, NULL, NULL);
}

/* stdin là pipe/file (ví dụ: echo dir | client.exe ...): -1 = hết dữ liệu */
static int read_stdin(char *buf, DWORD cap)
{
    DWORD avail = cap, got = 0;

    if (GetFileType(hIn) == FILE_TYPE_PIPE) {
        if (!PeekNamedPipe(hIn, NULL, 0, NULL, &avail, NULL))
            return -1;
        if (!avail)
            return 0;
        if (avail > cap)
            avail = cap;
    }
    if (!ReadFile(hIn, buf, avail, &got, NULL) || got == 0)
        return -1;
    return (int)got;
}

int main(int argc, char **argv)
{
    if (argc != 4) {
        fprintf(stderr, "Cách dùng: %s <host> <port> <user>\n", argv[0]);
        return 1;
    }
    hIn = GetStdHandle(STD_INPUT_HANDLE);
    hOut = GetStdHandle(STD_OUTPUT_HANDLE);
    saved_cp_in = GetConsoleCP();
    saved_cp_out = GetConsoleOutputCP();
    SetConsoleCP(CP_UTF8);
    SetConsoleOutputCP(CP_UTF8);
    atexit(restore_console);

    WSADATA wsa;
    WSAStartup(MAKEWORD(2, 2), &wsa);

    SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
    /* Chỉ tin chứng chỉ của server (tương tự known_hosts của SSH) */
    if (!ctx || SSL_CTX_load_verify_locations(ctx, "server.crt", NULL) != 1) {
        fprintf(stderr, "Không đọc được server.crt\n");
        return 1;
    }
    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);

    char pass[128], buf[MAX_PAYLOAD];
    read_password("Password: ", pass, sizeof pass);
    int n = snprintf(buf, sizeof buf, "%s%c%s", argv[3], 0, pass);
    OPENSSL_cleanse(pass, sizeof pass);
    if (n >= (int)sizeof buf)
        return 1;

    SOCKET sock = tcp_connect(argv[1], argv[2]);
    if (sock == INVALID_SOCKET) {
        fprintf(stderr, "Không kết nối được %s:%s\n", argv[1], argv[2]);
        return 1;
    }
    SSL *ssl = SSL_new(ctx);
    SSL_set_fd(ssl, (int)sock);
    if (SSL_connect(ssl) != 1) {
        ERR_print_errors_fp(stderr);
        return 1;
    }

    uint8_t type;
    uint16_t len;
    int rc = send_msg(ssl, MSG_AUTH, buf, (uint16_t)(n + 1));
    OPENSSL_cleanse(buf, sizeof buf);
    if (rc < 0 || recv_msg(ssl, &type, buf, &len) < 0 || type != MSG_AUTH_OK) {
        fprintf(stderr, "Đăng nhập thất bại\n");
        return 1;
    }

    /* "Raw mode" của Windows: tắt xử lý dòng/echo/Ctrl+C, bật chuỗi VT */
    DWORD m;
    in_console = GetConsoleMode(hIn, &saved_in);
    out_console = GetConsoleMode(hOut, &saved_out);
    if (in_console) {
        m = (saved_in & ~(ENABLE_LINE_INPUT | ENABLE_ECHO_INPUT | ENABLE_PROCESSED_INPUT))
            | ENABLE_VIRTUAL_TERMINAL_INPUT | ENABLE_WINDOW_INPUT;
        SetConsoleMode(hIn, m);
    }
    if (out_console)
        SetConsoleMode(hOut, saved_out | ENABLE_VIRTUAL_TERMINAL_PROCESSING |
                             DISABLE_NEWLINE_AUTO_RETURN);

    int resized = 1, stdin_open = 1, status = 1;

    for (;;) {
        if (resized) {
            resized = 0;
            send_winsize(ssl);
        }

        /* Chờ socket tối đa 10 ms rồi kiểm tra bàn phím (xem server_win.c) */
        WSAPOLLFD p = { sock, POLLRDNORM, 0 };
        if (WSAPoll(&p, 1, SSL_pending(ssl) ? 0 : 10) < 0)
            break;
        if (SSL_pending(ssl) || p.revents) {
            DWORD w;
            if (recv_msg(ssl, &type, buf, &len) < 0)
                break;
            if (type == MSG_DATA) {
                WriteFile(hOut, buf, len, &w, NULL);
            } else if (type == MSG_EXIT && len == 1) {
                status = (unsigned char)buf[0];
                break;
            }
        }

        if (stdin_open) {
            char key[1100];
            int k = in_console ? read_keys(key, sizeof key, &resized)
                               : read_stdin(key, sizeof key);
            if (k < 0)
                stdin_open = 0;          /* hết input, vẫn chờ output */
            else if (k > 0 && send_msg(ssl, MSG_DATA, key, (uint16_t)k) < 0)
                break;
        }
    }

    SSL_shutdown(ssl);
    SSL_free(ssl);
    SSL_CTX_free(ctx);
    closesocket(sock);
    WSACleanup();
    restore_console();
    fprintf(stderr, "\r\nĐã đóng kết nối.\r\n");
    return status;
}
