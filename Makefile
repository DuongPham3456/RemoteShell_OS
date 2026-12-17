# Build trong cửa sổ "MSYS2 UCRT64" (gcc + OpenSSL của MSYS2).
# Liên kết tĩnh (-static): file .exe chạy được từ cmd/PowerShell và chép sang máy
# khác mà không cần cài thêm gì. Máy chip ARM dùng CLANGARM64: make CC=clang
CC     = gcc
CFLAGS = -Wall -Wextra -O2
LIBS   = -static -lssl -lcrypto -lws2_32 -lgdi32 -lcrypt32 -lbcrypt -luser32 -ladvapi32

all: server.exe client.exe

server.exe: server_win.c winutil.h ../common.c ../common.h
	$(CC) $(CFLAGS) -o $@ server_win.c ../common.c $(LIBS)

client.exe: client_win.c winutil.h ../common.c ../common.h
	$(CC) $(CFLAGS) -o $@ client_win.c ../common.c $(LIBS)

# Tạo khóa riêng và chứng chỉ tự ký.
# MSYS2_ARG_CONV_EXCL: không để MSYS2 đổi "/CN=rshd" thành đường dẫn Windows.
cert:
	MSYS2_ARG_CONV_EXCL='*' openssl req -x509 -newkey rsa:2048 -nodes -days 365 -subj "/CN=rshd" -keyout server.key -out server.crt

clean:
	rm -f server.exe client.exe
