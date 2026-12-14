CC = gcc
CFLAGS = -Wall -Wextra -O2

all: server client

server: server.c common.c common.h
	$(CC) $(CFLAGS) -o $@ server.c common.c -lssl -lcrypto -lutil -lcrypt

client: client.c common.c common.h
	$(CC) $(CFLAGS) -o $@ client.c common.c -lssl -lcrypto

# Tạo khóa riêng và chứng chỉ tự ký cho server
cert:
	openssl req -x509 -newkey rsa:2048 -nodes -days 365 -subj "/CN=rshd" -keyout server.key -out server.crt
	chmod 600 server.key

# Thêm tài khoản (mật khẩu được băm SHA-512 có salt)
user:
	@read -p "Username: " u; h=$$(openssl passwd -6) && echo "$$u:$$h" >> users.txt && chmod 600 users.txt

clean:
	rm -f server client
