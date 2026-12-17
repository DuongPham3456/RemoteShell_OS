# Remote Shell - bản Windows (không cần WSL)

Chạy trực tiếp trên Windows 10 (bản 1809 trở lên) và Windows 11. Dùng chung giao thức và
`common.c` với bản Linux; chỉ phần gọi hệ thống được viết lại bằng Win32 API.

## 1. Khác biệt so với bản Linux (dùng cho báo cáo)

| Việc cần làm | Linux | Windows | Chương |
|---|---|---|---|
| Phục vụ nhiều client | `fork()` mỗi client | `CreateThread()` mỗi client | 3, 4 |
| Shell tương tác | `forkpty()` + bash | ConPTY (`CreatePseudoConsole`) + cmd.exe | 2, 12 |
| Chờ nhiều nguồn I/O | `poll()` | `WSAPoll()` + `PeekNamedPipe()`, chờ 10 ms | 12 |
| Đếm số phiên | `sigprocmask` quanh biến đếm | `InterlockedIncrement` (nguyên tử) | 6 |
| Ghi log chung | `flock()` | `CRITICAL_SECTION` (mutex) | 6, 7 |
| Hết hạn đăng nhập | `alarm(30)` | `SO_RCVTIMEO` | 4 |
| Dọn shell khi client mất kết nối | kernel gửi SIGHUP | Job Object `KILL_ON_JOB_CLOSE` | 3 |
| Terminal "raw mode" | `termios` | `SetConsoleMode` + chuỗi VT | 12 |
| Đổi kích thước cửa sổ | `SIGWINCH` | `WINDOW_BUFFER_SIZE_EVENT` | 4, 12 |
| Băm mật khẩu | `crypt()` SHA-512 | PBKDF2-HMAC-SHA256 (OpenSSL) | 16 |

## 2. Cài đặt và build

1. Cài MSYS2 từ https://www.msys2.org (bản installer). Mở cửa sổ **MSYS2 UCRT64**.
2. Cập nhật và cài công cụ:

```bash
pacman -Syu        # nếu được yêu cầu đóng cửa sổ thì mở lại và chạy tiếp
pacman -S --needed mingw-w64-ucrt-x86_64-gcc make mingw-w64-ucrt-x86_64-openssl
```

3. Vào thư mục `windows` của project (đổi đường dẫn cho đúng):

```bash
cd /c/Users/<tên>/Downloads/remote_shell/windows     # ổ E: thì dùng /e/Downloads/...
make
make cert          # tạo server.key và server.crt
```

Laptop Windows 11 chip ARM: làm đúng như trên (MSYS2 x64 chạy qua giả lập, file `.exe`
tạo ra là x64 nên chạy được trên cả máy x64 lẫn ARM64). Muốn build bản ARM64 gốc thì
dùng cửa sổ **CLANGARM64**, cài `mingw-w64-clang-aarch64-clang make mingw-w64-clang-aarch64-openssl`
rồi `make CC=clang`.

**Chỉ build trong MSYS2. Chạy `server.exe` và `client.exe` trong cmd, PowerShell hoặc
Windows Terminal.** Cửa sổ MSYS2 không có console Windows thật nên phím đặc biệt và
nhập mật khẩu sẽ không đúng.

## 3. Chạy trên 1 máy

Trong cmd, đứng ở thư mục `windows`:

```
server.exe adduser duong
server.exe 2222
```

Mở cmd thứ hai:

```
client.exe 127.0.0.1 2222 duong
```

Mặc định server chạy `cmd.exe`. Muốn PowerShell: `server.exe 2222 127.0.0.1 powershell.exe`.
Thoát phiên bằng `exit`. Log nằm ở `server.log`.

## 4. Chạy trên 2 máy Windows

**Máy A (server).** Xem IP bằng `ipconfig` (dòng IPv4 của Wi-Fi hoặc Ethernet). Mở PowerShell
bằng quyền Admin để mở cổng:

```powershell
New-NetFirewallRule -DisplayName "rshd" -Direction Inbound -Protocol TCP -LocalPort 2222 -Action Allow
```

Rồi chạy (lần đầu Windows có thể hỏi cho phép mạng Private, chọn Allow):

```
server.exe 2222 0.0.0.0
```

**Máy B (client).** Chép **`client.exe`** và **`server.crt`** từ máy A sang cùng một thư mục
(USB, Zalo, Drive...). Không chép `server.key`. File `.exe` đã liên kết tĩnh nên máy B không
cần cài MSYS2. Kiểm tra mạng rồi kết nối:

```powershell
Test-NetConnection <IP_máy_A> -Port 2222      # TcpTestSucceeded phải là True
client.exe <IP_máy_A> 2222 duong
```

Chạy `Test-NetConnection` làm `server.log` ghi một dòng `AUTH FAIL user=?`, đây là bình thường.

Dọn sau demo (máy A): `Remove-NetFirewallRule -DisplayName "rshd"`.

## 5. Test

Gõ trong phiên client:

| Kiểm tra | Lệnh | Kết quả đúng |
|---|---|---|
| Lệnh chạy ở máy xa | `hostname`, `whoami`, `ipconfig` | Thông tin của máy A |
| Tạo file từ xa | `echo xin chao > %USERPROFILE%\tu_client.txt` | Máy A thấy file |
| Ctrl+C | `ping -t 127.0.0.1` rồi Ctrl+C | Ping dừng, phiên còn |
| Phím mũi tên, Tab | Mũi tên lên, `cd Dow` + Tab | Gọi lại lệnh, tự điền |
| Đổi cỡ cửa sổ | Kéo cửa sổ rồi `mode con` | Số Lines và Columns mới |
| PowerShell | `powershell`, rồi `Get-Process` | Hiển thị đúng |
| Exit status | `exit 7`, rồi `echo %ERRORLEVEL%` ở máy B | `7` |
| Sai mật khẩu | Đăng nhập sai | "Đăng nhập thất bại" |
| Mất kết nối | Đóng cửa sổ client, xem `tasklist` trên máy A | Không còn `cmd.exe` của phiên đó |

Quan sát trên máy A:

```
type server.log
netstat -ano | findstr 2222
tasklist /fi "imagename eq cmd.exe"
```

## 6. Lỗi thường gặp

| Lỗi | Cách xử lý |
|---|---|
| `Không đọc được server.crt` | Đứng đúng thư mục, chép `server.crt` |
| `certificate verify failed` | Chép lại `server.crt` từ máy A |
| `Không kết nối được` | Kiểm tra IP, firewall, `Test-NetConnection`; Wi-Fi trường có thể chặn |
| `server.log` báo `không tạo được ConPTY` | Windows quá cũ, cần Windows 10 bản 1809 trở lên |
| Windows Defender chặn `.exe` | File tự build chưa có chữ ký nên bị cảnh báo; cho phép thư mục project |
| `bind/listen lỗi (mã 10048)` | Cổng đang bị dùng, đổi cổng |
| `adduser` hiện mật khẩu khi gõ | Đang chạy trong cửa sổ MSYS2, hãy chạy trong cmd |

Đổi mật khẩu: xóa dòng cũ trong `users.txt` rồi `server.exe adduser <tên>` (nếu không,
mật khẩu cũ vẫn dùng được).

## 7. Lưu ý

Shell chạy bằng quyền của người bật server. Không chạy server bằng Administrator, không mở
cổng ra Internet, không chia sẻ `server.key`.

Server dùng thread và polling 10 ms. Cách chuẩn hơn là I/O bất đồng bộ (overlapped I/O,
I/O completion port), có thể ghi vào phần hướng phát triển của báo cáo.
