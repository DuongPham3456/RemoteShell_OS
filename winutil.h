#ifndef WINUTIL_H
#define WINUTIL_H

#include <windows.h>
#include <stdio.h>
#include <string.h>

/* Đọc mật khẩu không hiện ký tự (giống getpass trên Linux).
 * Ưu tiên đọc từ bàn phím (CONIN$) để vẫn nhập được khi stdin là pipe. */
static void read_password(const char *prompt, char *buf, size_t n)
{
    HANDLE h = CreateFileA("CONIN$", GENERIC_READ | GENERIC_WRITE,
                           FILE_SHARE_READ | FILE_SHARE_WRITE, NULL,
                           OPEN_EXISTING, 0, NULL);
    DWORD mode = 0, got = 0;
    size_t len = 0;

    fputs(prompt, stderr);
    fflush(stderr);
    if (h != INVALID_HANDLE_VALUE && GetConsoleMode(h, &mode)) {
        SetConsoleMode(h, mode & ~ENABLE_ECHO_INPUT);
        ReadFile(h, buf, (DWORD)n - 1, &got, NULL);   /* trả về cả "\r\n" */
        SetConsoleMode(h, mode);
        fputc('\n', stderr);
        len = got;
    } else {
        /* không có console (chạy kiểm thử qua pipe): đọc từng byte từ stdin */
        HANDLE in = GetStdHandle(STD_INPUT_HANDLE);
        char c;
        while (len < n - 1 && ReadFile(in, &c, 1, &got, NULL) && got == 1 &&
               c != '\n')
            buf[len++] = c;
    }
    if (h != INVALID_HANDLE_VALUE)
        CloseHandle(h);
    buf[len] = '\0';
    buf[strcspn(buf, "\r\n")] = '\0';
}

#endif
