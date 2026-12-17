/* server_win.c - Remote shell server cho Windows
 * Mỗi client = 1 thread + 1 ConPTY (pseudo console) chạy cmd.exe */
#define WIN32_LEAN_AND_MEAN
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#ifndef NTDDI_VERSION
#define NTDDI_VERSION 0x0A000006
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <ctype.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include "../common.h"
#include "winutil.h"

#ifndef PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE
#define PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE 0x00020016
#endif

#define MAX_CLIENTS     10
#define AUTH_TIMEOUT_MS 30000
#define PBKDF2_ITER     100000

static volatile LONG active = 0;      /* số phiên đang chạy */
static CRITICAL_SECTION log_lock;     /* khóa mutex bảo vệ file log */
static SSL_CTX *g_ctx;
static const char *g_shell = "cmd.exe";

typedef struct {
    SOCKET sock;
    char ip[INET_ADDRSTRLEN];
} conn_t;

/* Nhiều thread cùng ghi một file log -> mutex (CRITICAL_SECTION) */
static void log_event(const char *fmt, ...)
{
    EnterCriticalSection(&log_lock);
    FILE *f = fopen("server.log", "a");
    if (f) {
        time_t t = time(NULL);
        char ts[32];
        strftime(ts, sizeof ts, "%Y-%m-%d %H:%M:%S", localtime(&t));
        fprintf(f, "%s [tid %lu] ", ts, GetCurrentThreadId());
        va_list ap;
        va_start(ap, fmt);
        vfprintf(f, fmt, ap);
        va_end(ap);
        fputc('\n', f);
        fclose(f);
    }
    LeaveCriticalSection(&log_lock);
}

/* ---- Mật khẩu: PBKDF2-HMAC-SHA256 có salt (Windows không có crypt()) ----
 * users.txt: ten:pbkdf2$100000$<salt hex>$<hash hex> */
static void to_hex(const unsigned char *in, int n, char *out)
{
    for (int i = 0; i < n; i++)
        sprintf(out + 2 * i, "%02x", in[i]);
}

static int from_hex(const char *s, unsigned char *out, int n)
{
    for (int i = 0; i < n; i++) {
        unsigned v;
        if (sscanf(s + 2 * i, "%2x", &v) != 1)
            return -1;
        out[i] = (unsigned char)v;
    }
    return 0;
}

static int check_password(const char *user, const char *pass)
{
    FILE *f = fopen("users.txt", "r");
    char line[512];
    int ok = 0;

    if (!f)
        return 0;
    while (!ok && fgets(line, sizeof line, f)) {
        line[strcspn(line, "\r\n")] = '\0';
        char *rec = strchr(line, ':');
        if (!rec)
            continue;
        *rec++ = '\0';
        if (strcmp(line, user) != 0)
            continue;

        int iter = 0;
        char sx[33] = "", hx[65] = "";
        if (sscanf(rec, "pbkdf2$%d$%32[0-9a-f]$%64[0-9a-f]", &iter, sx, hx) != 3 ||
            strlen(sx) != 32 || strlen(hx) != 64 || iter < 1000)
            continue;

        unsigned char salt[16], want[32], got[32];
        if (from_hex(sx, salt, 16) || from_hex(hx, want, 32))
            continue;
        if (PKCS5_PBKDF2_HMAC(pass, (int)strlen(pass), salt, sizeof salt, iter,
                              EVP_sha256(), sizeof got, got) != 1)
            continue;
        ok = CRYPTO_memcmp(got, want, sizeof got) == 0;   /* so sánh hằng thời gian */
    }
    fclose(f);
    return ok;
}

/* server.exe adduser <ten> */
static int adduser(const char *name)
{
    char p1[128], p2[128];
    unsigned char salt[16], h[32];
    char sx[33], hx[65];

    for (const char *c = name; *c; c++)
        if (!isalnum((unsigned char)*c) && *c != '_' && *c != '-') {
            fprintf(stderr, "Tên chỉ gồm chữ, số, _ và -\n");
            return 1;
        }
    read_password("Password: ", p1, sizeof p1);
    read_password("Verify:   ", p2, sizeof p2);
    if (!*p1 || strcmp(p1, p2) != 0) {
        fprintf(stderr, "Mật khẩu rỗng hoặc không khớp\n");
        return 1;
    }
    if (RAND_bytes(salt, sizeof salt) != 1 ||
        PKCS5_PBKDF2_HMAC(p1, (int)strlen(p1), salt, sizeof salt, PBKDF2_ITER,
                          EVP_sha256(), sizeof h, h) != 1) {
        fprintf(stderr, "Lỗi OpenSSL\n");
        return 1;
    }
    to_hex(salt, sizeof salt, sx);
    to_hex(h, sizeof h, hx);

    FILE *f = fopen("users.txt", "a");
    if (!f) {
        perror("users.txt");
        return 1;
    }
    fprintf(f, "%s:pbkdf2$%d$%s$%s\n", name, PBKDF2_ITER, sx, hx);
    fclose(f);
    OPENSSL_cleanse(p1, sizeof p1);
    OPENSSL_cleanse(p2, sizeof p2);
    printf("Đã thêm tài khoản %s\n", name);
    return 0;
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
    if (n >= len)
        return 0;

    int ok = check_password(buf, buf + n + 1);
    snprintf(user, ulen, "%s", buf);
    for (char *p = user; *p; p++)        /* chống chèn dòng giả vào log */
        if (iscntrl((unsigned char)*p))
            *p = '?';
    OPENSSL_cleanse(buf, sizeof buf);

    if (!ok)
        Sleep(2000);                     /* làm chậm việc dò mật khẩu */
    send_msg(ssl, ok ? MSG_AUTH_OK : MSG_AUTH_FAIL, NULL, 0);
    return ok;
}

/* Chuyển output của shell (nếu có) sang client. Trả về -1 nếu lỗi */
static int pump_output(SSL *ssl, HANDLE outR)
{
    char buf[MAX_PAYLOAD];
    DWORD avail = 0, n = 0;

    for (;;) {
        if (!PeekNamedPipe(outR, NULL, 0, NULL, &avail, NULL))
            return -1;                   /* ống đã đóng */
        if (!avail)
            return 0;
        if (avail > sizeof buf)
            avail = sizeof buf;
        if (!ReadFile(outR, buf, avail, &n, NULL) || n == 0)
            return -1;
        if (send_msg(ssl, MSG_DATA, buf, (uint16_t)n) < 0)
            return -1;
    }
}

/* Tạo ConPTY + chạy shell + chuyển tiếp 2 chiều */
static void run_shell(SSL *ssl, SOCKET sock, const char *user, const char *ip)
{
    HANDLE inR = NULL, inW = NULL, outR = NULL, outW = NULL, job = NULL;
    HPCON hpc = NULL;
    PROCESS_INFORMATION pi = { 0 };
    STARTUPINFOEXA si = { 0 };
    SIZE_T sz = 0;
    COORD size = { 80, 24 };            /* client sẽ gửi kích thước thật ngay sau đó */
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION jl = { 0 };
    char cmd[MAX_PATH * 2];
    int attr_ok = 0, exited = 0;
    DWORD code = 0;

    if (!CreatePipe(&inR, &inW, NULL, 0) || !CreatePipe(&outR, &outW, NULL, 0) ||
        CreatePseudoConsole(size, inR, outW, 0, &hpc) != S_OK) {
        log_event("ERROR không tạo được ConPTY (cần Windows 10 bản 1809 trở lên)");
        goto out;
    }
    CloseHandle(inR);  inR = NULL;      /* ConPTY đã giữ bản sao của 2 đầu ống này */
    CloseHandle(outW); outW = NULL;

    InitializeProcThreadAttributeList(NULL, 1, 0, &sz);
    si.lpAttributeList = HeapAlloc(GetProcessHeap(), 0, sz);
    if (!si.lpAttributeList ||
        !InitializeProcThreadAttributeList(si.lpAttributeList, 1, 0, &sz))
        goto out;
    attr_ok = 1;
    if (!UpdateProcThreadAttribute(si.lpAttributeList, 0,
                                   PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE, hpc,
                                   sizeof hpc, NULL, NULL))
        goto out;

    /* Job object: đóng job sẽ kết thúc luôn cả cây tiến trình của shell
     * (tương đương việc kernel gửi SIGHUP trên Linux) */
    job = CreateJobObjectA(NULL, NULL);
    jl.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    SetInformationJobObject(job, JobObjectExtendedLimitInformation, &jl, sizeof jl);

    si.StartupInfo.cb = sizeof si;
    snprintf(cmd, sizeof cmd, "%s", g_shell);
    if (!CreateProcessA(NULL, cmd, NULL, NULL, FALSE,
                        EXTENDED_STARTUPINFO_PRESENT | CREATE_SUSPENDED, NULL,
                        getenv("USERPROFILE"), &si.StartupInfo, &pi)) {
        log_event("ERROR CreateProcess(%s) lỗi %lu", g_shell, GetLastError());
        goto out;
    }
    AssignProcessToJobObject(job, pi.hProcess);
    ResumeThread(pi.hThread);

    log_event("LOGIN user=%s ip=%s shell_pid=%lu", user, ip, pi.dwProcessId);

    for (;;) {
        char buf[MAX_PAYLOAD];
        WSAPOLLFD p = { sock, POLLRDNORM, 0 };

        /* Windows không poll() được ống/ConPTY: chờ socket tối đa 10 ms rồi
         * kiểm tra ống output bằng PeekNamedPipe */
        if (WSAPoll(&p, 1, SSL_pending(ssl) ? 0 : 10) < 0)
            break;
        if (SSL_pending(ssl) || p.revents) {
            uint8_t type;
            uint16_t len;
            if (recv_msg(ssl, &type, buf, &len) < 0)
                break;                   /* client ngắt kết nối */
            if (type == MSG_DATA) {
                DWORD w;
                if (!WriteFile(inW, buf, len, &w, NULL))
                    break;
            } else if (type == MSG_WINSIZE && len == 4) {
                uint16_t v[2];
                memcpy(v, buf, sizeof v);
                COORD ns = { (SHORT)ntohs(v[1]), (SHORT)ntohs(v[0]) };
                ResizePseudoConsole(hpc, ns);
            }
        }
        if (pump_output(ssl, outR) < 0)
            break;
        if (WaitForSingleObject(pi.hProcess, 0) == WAIT_OBJECT_0) {
            Sleep(100);                  /* chờ conhost đẩy nốt output */
            pump_output(ssl, outR);
            GetExitCodeProcess(pi.hProcess, &code);
            uint8_t c = (uint8_t)(code & 0xff);
            send_msg(ssl, MSG_EXIT, &c, 1);
            exited = 1;
            break;
        }
    }
    if (exited)
        log_event("LOGOUT user=%s status=%lu", user, code);
    else
        log_event("LOGOUT user=%s (client ngắt kết nối)", user);

out:
    if (job) CloseHandle(job);           /* KILL_ON_JOB_CLOSE */
    if (inW) CloseHandle(inW);
    if (outR) CloseHandle(outR);
    if (hpc) ClosePseudoConsole(hpc);
    if (attr_ok) DeleteProcThreadAttributeList(si.lpAttributeList);
    if (si.lpAttributeList) HeapFree(GetProcessHeap(), 0, si.lpAttributeList);
    if (pi.hProcess) CloseHandle(pi.hProcess);
    if (pi.hThread) CloseHandle(pi.hThread);
    if (inR) CloseHandle(inR);
    if (outW) CloseHandle(outW);
}

/* Thread phục vụ đúng một client */
static DWORD WINAPI session(LPVOID arg)
{
    conn_t c = *(conn_t *)arg;
    free(arg);

    /* Hết hạn đăng nhập: recv() quá 30 giây sẽ lỗi (thay cho alarm() của Linux) */
    DWORD tmo = AUTH_TIMEOUT_MS;
    setsockopt(c.sock, SOL_SOCKET, SO_RCVTIMEO, (const char *)&tmo, sizeof tmo);

    SSL *ssl = SSL_new(g_ctx);
    SSL_set_fd(ssl, (int)c.sock);
    char user[64] = "?";

    if (SSL_accept(ssl) != 1 || !authenticate(ssl, user, sizeof user)) {
        log_event("AUTH FAIL user=%s ip=%s", user, c.ip);
    } else {
        tmo = 0;                         /* 0 = không giới hạn */
        setsockopt(c.sock, SOL_SOCKET, SO_RCVTIMEO, (const char *)&tmo, sizeof tmo);
        run_shell(ssl, c.sock, user, c.ip);
    }

    SSL_shutdown(ssl);
    SSL_free(ssl);
    closesocket(c.sock);
    InterlockedDecrement(&active);
    return 0;
}

int main(int argc, char **argv)
{
    SetConsoleOutputCP(CP_UTF8);
    if (argc > 2 && strcmp(argv[1], "adduser") == 0)
        return adduser(argv[2]);

    int port = argc > 1 ? atoi(argv[1]) : 2222;
    const char *bind_ip = argc > 2 ? argv[2] : "127.0.0.1";
    if (argc > 3)
        g_shell = argv[3];               /* ví dụ: powershell.exe */

    WSADATA wsa;
    WSAStartup(MAKEWORD(2, 2), &wsa);
    InitializeCriticalSection(&log_lock);

    g_ctx = SSL_CTX_new(TLS_server_method());
    if (!g_ctx ||
        SSL_CTX_use_certificate_file(g_ctx, "server.crt", SSL_FILETYPE_PEM) != 1 ||
        SSL_CTX_use_PrivateKey_file(g_ctx, "server.key", SSL_FILETYPE_PEM) != 1) {
        fprintf(stderr, "Không đọc được server.crt / server.key (chạy make cert)\n");
        ERR_print_errors_fp(stderr);
        return 1;
    }
    SSL_CTX_set_num_tickets(g_ctx, 0);

    SOCKET lfd = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in addr = { 0 };
    addr.sin_family = AF_INET;
    addr.sin_port = htons((u_short)port);
    if (inet_pton(AF_INET, bind_ip, &addr.sin_addr) != 1 ||
        bind(lfd, (struct sockaddr *)&addr, sizeof addr) == SOCKET_ERROR ||
        listen(lfd, 8) == SOCKET_ERROR) {
        fprintf(stderr, "bind/listen lỗi (mã %d)\n", WSAGetLastError());
        return 1;
    }
    printf("Server đang nghe tại %s:%d (shell: %s)\n", bind_ip, port, g_shell);
    fflush(stdout);

    for (;;) {
        struct sockaddr_in peer;
        int plen = sizeof peer;
        SOCKET s = accept(lfd, (struct sockaddr *)&peer, &plen);
        if (s == INVALID_SOCKET)
            continue;

        conn_t *c = malloc(sizeof *c);
        c->sock = s;
        inet_ntop(AF_INET, &peer.sin_addr, c->ip, sizeof c->ip);

        /* InterlockedIncrement là phép cộng nguyên tử: không cần khóa */
        if (InterlockedIncrement(&active) > MAX_CLIENTS) {
            log_event("REJECT (quá tải) ip=%s", c->ip);
            InterlockedDecrement(&active);
            closesocket(s);
            free(c);
            continue;
        }
        HANDLE t = CreateThread(NULL, 0, session, c, 0, NULL);
        if (!t) {
            InterlockedDecrement(&active);
            closesocket(s);
            free(c);
        } else {
            CloseHandle(t);
        }
    }
}
