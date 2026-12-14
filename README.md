# Remote Shell (Đề tài 17)

Remote shell viết bằng C: đăng nhập bằng mật khẩu, mã hóa TLS, nhiều client cùng lúc.
Cách dùng giống SSH nhưng giao thức riêng, nên lệnh `ssh` không kết nối vào được.

## 1. Cài đặt (WSL và Linux giống nhau)

```bash
sudo apt update
sudo apt install -y build-essential libssl-dev openssl unzip
```

Chép file zip vào thư mục home:

```bash
cp /mnt/e/Downloads/remote_shell.zip ~/    # WSL, file ở E:\Downloads
cp ~/Downloads/remote_shell.zip ~/         # Linux
```

Giải nén và build (build riêng trên từng máy):

```bash
cd ~ && unzip remote_shell.zip && cd remote_shell
make
```

Chỉ trên máy chạy server:

```bash
make cert    # tạo server.key (bí mật) và server.crt (công khai)
make user    # tạo tài khoản đăng nhập, lưu trong users.txt
```

Luôn chạy `server` và `client` khi đang đứng trong `~/remote_shell`.

## 2. Chạy trên 1 máy

```bash
./server 2222                        # terminal 1
./client 127.0.0.1 2222 <user>       # terminal 2
```

## 3. Chạy trên 2 máy Linux

Máy A là server, máy B là client, cùng mạng LAN. Ví dụ IP máy A là 192.168.1.10.

**Máy A**

```bash
hostname -I                  # xem IP
sudo ufw status              # nếu "active" thì chạy 2 lệnh dưới
sudo ufw allow 2222/tcp
sudo ufw allow 8000/tcp      # tạm, để gửi chứng chỉ
./server 2222 0.0.0.0
```

Gửi `server.crt` cho máy B (terminal khác trên máy A). Chỉ chia sẻ thư mục chứa
riêng chứng chỉ, **không** chạy lệnh này trong thư mục project vì sẽ lộ `server.key`:

```bash
mkdir -p /tmp/share && cp ~/remote_shell/server.crt /tmp/share/
python3 -m http.server 8000 -d /tmp/share    # Ctrl+C sau khi máy B tải xong
```

**Máy B** (không chạy `make cert`)

```bash
cd ~/remote_shell
wget -O server.crt http://192.168.1.10:8000/server.crt
openssl x509 -in server.crt -noout -fingerprint -sha256   # phải giống máy A
nc -vz 192.168.1.10 2222                                  # phải báo succeeded
./client 192.168.1.10 2222 <user>
```

Lệnh `nc` làm `server.log` ghi một dòng `AUTH FAIL user=?`, điều này bình thường.

## 4. Server chạy trong WSL2, máy khác kết nối vào

Client chạy trong WSL không cần chỉnh mạng. Server trong WSL2 cần một trong hai cách,
chạy trong PowerShell (Admin).

**Mirrored mode (Windows 11 22H2 trở lên).** Tạo `C:\Users\<tên>\.wslconfig`:

```ini
[wsl2]
networkingMode=mirrored
```

```powershell
wsl --shutdown
New-NetFirewallHyperVRule -Name "rshd" -DisplayName "rshd" -Direction Inbound -VMCreatorId '{40E0AC32-46A5-438A-A0B2-2B479E8F2E90}' -Protocol TCP -LocalPorts 2222
```

**Chuyển tiếp cổng.** `<IP_WSL>` lấy bằng `wsl hostname -I`:

```powershell
netsh interface portproxy add v4tov4 listenport=2222 listenaddress=0.0.0.0 connectport=2222 connectaddress=<IP_WSL>
New-NetFirewallRule -DisplayName "rshd" -Direction Inbound -Protocol TCP -LocalPort 2222 -Action Allow
```

Sau đó chạy `./server 2222 0.0.0.0`. Client kết nối tới IP LAN của Windows (xem bằng `ipconfig`).

## 5. Test giống SSH

Gõ trong phiên client, trừ khi ghi khác.

| # | Kiểm tra | Thao tác | Kết quả đúng |
|---|---|---|---|
| 1 | Lệnh chạy ở máy xa | `hostname; hostname -I; whoami` | Thông tin của máy A |
| 2 | Tạo file từ xa | `echo xin chao > ~/tu_client.txt` | Máy A `cat` thấy file |
| 3 | Terminal thật | `tty; echo $TERM` | `/dev/pts/N`, `xterm-256color` |
| 4 | Toàn màn hình | `top` (q thoát), `nano thu.txt` | Hiển thị đúng |
| 5 | Ctrl+C | `ping 127.0.0.1` rồi Ctrl+C | Ping dừng, phiên còn |
| 6 | Job control | `sleep 100`, Ctrl+Z, `jobs`, `fg`, Ctrl+C | Tạm dừng rồi chạy tiếp |
| 7 | Tab và lịch sử | `cd /ho` + Tab, phím mũi tên lên | Tự điền, gọi lại lệnh |
| 8 | Đổi cỡ cửa sổ | Kéo cửa sổ rồi `stty size` | Số dòng, cột mới |
| 9 | Exit status | `exit 7`, rồi `echo $?` ở máy B | `7` |
| 10 | Sai mật khẩu | Đăng nhập sai | "Đăng nhập thất bại" |
| 11 | Nhiều client | Mở 2 client, chạy `tty` | Hai pts khác nhau |
| 12 | Mất kết nối | Đóng cửa sổ client | `server.log` có `LOGOUT` |

Chạy lệnh không tương tác (gần giống `ssh host lệnh`, nhớ kết thúc bằng `exit`;
kết quả sẽ kèm cả prompt và lệnh đã gõ):

```bash
printf 'uname -a\ndf -h\nexit\n' | ./client 192.168.1.10 2222 <user>
```

Kiểm tra hết hạn đăng nhập (server tự đóng sau khoảng 30 giây):

```bash
time nc -d 192.168.1.10 2222
```

Quan sát trên máy A:

```bash
tail -f ~/remote_shell/server.log
ss -tlnp | grep 2222                       # server đang nghe
ss -tn | grep 2222                         # các kết nối đang mở
pstree -p $(pgrep -xo server)              # cây tiến trình
ps -eo stat,pid,cmd | awk '$1 ~ /^Z/'      # không in gì = không có zombie
sudo apt install -y tcpdump
sudo tcpdump -i any -A port 2222           # dữ liệu đã mã hóa, không đọc được
```

## 6. So sánh với SSH

| SSH | Bài này |
|---|---|
| `sshd -p 2222` | `./server 2222 0.0.0.0` |
| `ssh -p 2222 user@host` | `./client host 2222 user` |
| Host key | `make cert` |
| `known_hosts` | `server.crt` |
| `/etc/shadow` | `users.txt` |
| `scp`, đăng nhập bằng khóa, port forwarding | Chưa hỗ trợ |

Tài khoản trong `users.txt` độc lập với tài khoản Linux. Shell chạy bằng quyền của
người khởi động server.

## 7. Lỗi thường gặp

| Lỗi | Cách xử lý |
|---|---|
| `no makefile found`, `./server: No such file` | `cd ~/remote_shell && make` |
| `Address already in use` | `pkill -x server` hoặc đổi cổng |
| `Không đọc được server.crt` | Đứng đúng thư mục, chép `server.crt` |
| `certificate verify failed` | Chép lại `server.crt` từ máy A |
| `Đăng nhập thất bại` | Kiểm tra `users.txt`, chạy `make user` |
| `nc` không kết nối được | Kiểm tra IP, firewall; Wi-Fi trường có thể chặn, dùng hotspot |

Đổi mật khẩu: xóa dòng cũ trong `users.txt` rồi `make user` (nếu không, mật khẩu cũ vẫn dùng được).

`apt update` báo 404 `binary-arm64`: nếu `dpkg --print-architecture` in `arm64`:

```bash
sudo sed -i.bak -E 's#https?://(archive|security)\.ubuntu\.com/ubuntu/?#http://ports.ubuntu.com/ubuntu-ports/#g' /etc/apt/sources.list /etc/apt/sources.list.d/ubuntu.sources
```

Nếu in `amd64`: `sudo dpkg --remove-architecture arm64`.

## 8. Sau khi demo

```bash
sudo ufw delete allow 2222/tcp
sudo ufw delete allow 8000/tcp
```

Với Windows: `Remove-NetFirewallHyperVRule -Name "rshd"`, hoặc
`Remove-NetFirewallRule -DisplayName "rshd"` và
`netsh interface portproxy delete v4tov4 listenport=2222 listenaddress=0.0.0.0`.

Không chạy server bằng root, không mở cổng ra Internet, không chia sẻ `server.key`.

## Cấu trúc mã nguồn

- `common.h`, `common.c`: giao thức `[type][length][payload]` trên TLS
- `server.c`: accept, fork, xác thực, forkpty, chuyển tiếp bằng poll
- `client.c`: kết nối, terminal raw mode, SIGWINCH
