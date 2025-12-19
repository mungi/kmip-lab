#!/bin/bash

# KMIP TLS 인증서 생성 스크립트
# 이 스크립트는 프로젝트에 필요한 TLS 인증서를 생성합니다.

set -e

echo "🔐 KMIP TLS 인증서 생성 스크립트"
echo "================================="

# CA 인증서 생성
echo "1. CA 인증서 생성 중..."
openssl genrsa -out certs/ca.key 4096
openssl req -x509 -new -nodes -key certs/ca.key -sha256 -days 3650 \
  -subj "/CN=pykmip-lab CA" -out certs/ca.crt

# 서버 인증서 생성
echo "2. 서버 인증서 생성 중..."
openssl genrsa -out certs/server.key 4096
openssl req -new -key certs/server.key -subj "/CN=127.0.0.1" -out certs/server.csr

cat > certs/server.ext << EOF
basicConstraints=CA:FALSE
keyUsage = digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth
subjectAltName = @alt_names

[alt_names]
IP.1 = 127.0.0.1
DNS.1 = localhost
EOF

openssl x509 -req -in certs/server.csr -CA certs/ca.crt -CAkey certs/ca.key \
  -CAcreateserial -out certs/server.crt -days 825 -sha256 -extfile certs/server.ext

# 클라이언트 인증서 생성
echo "3. 클라이언트 인증서 생성 중..."
openssl genrsa -out certs/client.key 4096
openssl req -new -key certs/client.key -subj "/CN=kmip-client" -out certs/client.csr

cat > certs/client.ext << EOF
basicConstraints=CA:FALSE
keyUsage = digitalSignature, keyEncipherment
extendedKeyUsage = clientAuth
EOF

openssl x509 -req -in certs/client.csr -CA certs/ca.crt -CAkey certs/ca.key \
  -CAcreateserial -out certs/client.crt -days 825 -sha256 -extfile certs/client.ext

# 임시 파일 정리
echo "4. 임시 파일 정리 중..."
rm -f certs/*.csr certs/*.ext certs/ca.srl

echo ""
echo "✅ TLS 인증서 생성 완료!"
echo "생성된 파일들:"
echo "  - certs/ca.crt, certs/ca.key (CA 인증서)"
echo "  - certs/server.crt, certs/server.key (서버 인증서)"
echo "  - certs/client.crt, certs/client.key (클라이언트 인증서)"
echo ""
echo "🚀 이제 KMIP 서버를 시작할 수 있습니다!"
