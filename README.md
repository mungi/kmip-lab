# PyKMIP Lab

KMIP(Key Management Interoperability Protocol) 서버와 클라이언트를 활용한 암호화 키 관리 및 파일 암복호화 데모 프로젝트입니다.

## 📋 개요

이 프로젝트는 OASIS KMIP 표준을 구현한 PyKMIP 라이브러리를 사용하여 다음과 같은 기능을 제공합니다:

- **KMIP 서버**: 중앙 집중식 암호화 키 관리
- **키 생성/조회/삭제**: AES256 대칭키 라이프사이클 관리
- **파일 암복호화**: KMIP 키를 활용한 안전한 파일 암복호화
- **무결성 검증**: HMAC-SHA256 서명을 통한 파일 변조 방지

### 🖥️ 지원 플랫폼

- **Rocky Linux 9.6**
- **Ubuntu** (22.04 LTS 이상)
- **macOS** (10.15 이상)

## 🏗️ 프로젝트 구조

```
pykmip-lab/
├── README.md
├── .gitignore
├── generate_certs.sh                 # (로컬) TLS 인증서 생성 스크립트
├── certs/                            # (로컬 생성 / Git 미포함)
│   ├── ca.crt                        # CA 인증서
│   ├── ca.key                        # CA 개인키
│   ├── server.crt                    # 서버 인증서
│   ├── server.key                    # 서버 개인키
│   ├── client.crt                    # 클라이언트 인증서
│   └── client.key                    # 클라이언트 개인키
├── server/                           # KMIP 서버 설정
│   └── server.conf                   # 서버 설정 파일
└── client/                           # 클라이언트 애플리케이션
    ├── README.md
    ├── poc/                          # 개념 증명 (POC) 버전
    │   ├── kmip_client.py            # 기본 KMIP 클라이언트
    │   ├── encrypt.py                # 기본 AES256-CBC 암호화
    │   ├── decrypt.py                # 기본 AES256-CBC 복호화
    │   └── contents/
    │       ├── original/             # 원본 파일들 (예: sample.jpg)
    │       ├── encrypted/            # 암호화 결과 (gitkeep만 추적)
    │       └── decrypted/            # 복호화 결과 (gitkeep만 추적)
    └── advanced/                     # 보안 강화 버전 (Phase 1~3)
        ├── encrypt_gcm.py            # GCM 암호화
        ├── decrypt_gcm.py            # GCM 복호화
        ├── key_manager.py            # 키 로테이션/메타데이터
        └── contents/
            ├── original/
            ├── encrypted/
            └── decrypted/
```

## 🛠️ 사전 준비사항

### 시스템 요구사항

#### Rocky Linux 9.6
```bash
sudo dnf install openssl
```

#### Ubuntu (22.04 LTS 이상)
```bash
sudo apt-get update
sudo apt-get install openssl
```

#### macOS (10.15 이상)
```bash
# Homebrew 설치 (아직 설치하지 않은 경우)
/bin/bash -c "$(curl -fsSL https://raw.githubusercontent.com/Homebrew/install/HEAD/install.sh)"
brew install openssl
```

### Python 환경 설정 (모든 플랫폼 공통)

프로젝트 루트 디렉토리에서 다음 명령을 실행합니다:

```bash
# uv 설치 (아직 설치하지 않은 경우)
curl -LsSf https://astral.sh/uv/install.sh | sh
source ~/.bashrc  # 또는 ~/.zshrc (macOS)

# 가상환경 생성 및 활성화 (프로젝트 루트에서 실행)
uv venv
source .venv/bin/activate

# 의존성 설치
uv pip install pykmip
```

### 🔒 TLS 보안 연결

이 프로젝트는 TLS 설정(`server/server.conf`)을 포함하고 있으며, **실제 인증서 파일은 Git에 포함되지 않습니다.**
로컬에서 `certs/`를 생성하고 인증서를 만든 뒤 사용하는 것을 권장합니다.

### 3. TLS 인증서 생성

**⚠️ 보안 중요**: 실제 인증서 파일들은 Git에 포함되어 있지 않습니다. 로컬에서 생성하여 사용하세요.

**권장 방법 - 자동 생성 스크립트 사용:**
```bash
# 프로젝트 루트에서 실행
mkdir -p certs
./generate_certs.sh
```

**수동 생성 방법:**
```bash
mkdir -p certs

# CA 인증서 생성
openssl genrsa -out certs/ca.key 4096
openssl req -x509 -new -nodes -key certs/ca.key -sha256 -days 3650 \
  -subj "/CN=pykmip-lab CA" -out certs/ca.crt

# 서버 인증서 생성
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
openssl genrsa -out certs/client.key 4096
openssl req -new -key certs/client.key -subj "/CN=kmip-client" -out certs/client.csr
cat > certs/client.ext << EOF
basicConstraints=CA:FALSE
keyUsage = digitalSignature, keyEncipherment
extendedKeyUsage = clientAuth
EOF
openssl x509 -req -in certs/client.csr -CA certs/ca.crt -CAkey certs/ca.key \
  -CAcreateserial -out certs/client.crt -days 825 -sha256 -extfile certs/client.ext
```

## 🚀 서버 실행 가이드

### 1. KMIP 서버 시작

프로젝트 루트에서 가상환경을 활성화한 후, `server/` 디렉토리에서 실행합니다:

```bash
# 프로젝트 루트에서 가상환경 활성화 (아직 활성화하지 않은 경우)
source .venv/bin/activate

# 서버 실행
cd server
uv run pykmip-server -f server.conf -l ./server.log -d ./kmip.db
```

서버가 포트 5696에서 KMIP 요청을 대기합니다. (`server.log`, `kmip.db`는 실행 중 생성되며 Git에 포함되지 않습니다.)

### 2. 서버 설정 파일 (server.conf)

```ini
[server]
hostname = 127.0.0.1
port = 5696
# 인증서 파일들이 없을 경우 TLS 없이 실행됩니다
certificate_path = ../certs/server.crt
key_path = ../certs/server.key
ca_path = ../certs/ca.crt
auth_suite = TLS1.2
enable_tls_client_auth = False
policy_path = policies
```

`policy_path = policies`를 사용하려면 `server/policies` 디렉토리를 준비해야 합니다. (정책을 사용하지 않는다면 해당 설정을 환경에 맞게 조정하세요.)

## 🧪 테스트 클라이언트 실행

### 기본 KMIP 클라이언트 테스트

프로젝트 루트에서 가상환경을 활성화한 후, POC 클라이언트 디렉토리로 이동하여 실행합니다:

```bash
# 프로젝트 루트에서 가상환경 활성화 (아직 활성화하지 않은 경우)
source .venv/bin/activate

# POC 클라이언트 실행
cd client/poc
uv run python kmip_client.py
```

**실행 결과:**
```
▶ KMIP 서버 연결 중...
✔ 연결 성공

▶ AES-256 키 생성
✔ 키 생성 성공: 1

▶ 키 조회(Get)
✔ 키 조회 성공

▶ 키 삭제(Destroy)
✔ 키 삭제 성공

▶ KMIP 연결 종료
```

이 테스트는 KMIP 서버와의 연결을 확인하고 AES256 키의 생성/조회/삭제 기능을 검증합니다.

## 🔐 파일 암복호화 기능

### 암호화 프로세스

1. **키 생성**: KMIP 서버에 AES256 키 생성 요청
2. **키 조회**: 생성된 키의 실제 값 획득
3. **파일 암호화**: AES256 CBC 모드로 파일 암호화
4. **메타데이터 저장**: 키 ID, IV, 서명을 파일 헤더에 저장
5. **파일 저장**: 암호화된 데이터를 `.enc` 파일로 저장

### 파일 포맷 구조

```
[4 bytes] Key ID 길이 (빅엔디안)
[Key ID bytes] UTF-8 인코딩된 키 ID
[16 bytes] AES CBC용 IV
[4 bytes] 암호화 데이터 길이 (빅엔디안)
[암호화 데이터] AES256 CBC 암호화된 파일 내용
[32 bytes] HMAC-SHA256 서명 (키로 서명)
```

### 암호화 실행

프로젝트 루트에서 가상환경을 활성화한 후, POC 클라이언트 디렉토리로 이동하여 실행합니다:

```bash
# 프로젝트 루트에서 가상환경 활성화 (아직 활성화하지 않은 경우)
source .venv/bin/activate

# POC 암호화 실행
cd client/poc
uv run python encrypt.py
```

**실행 결과:**
```
▶ KMIP 서버 연결 중...
✔ 연결 성공

▶ AES-256 키 생성
✔ 키 생성 성공: 2

▶ 키 조회
✔ 키 조회 성공 (길이: 32 bytes)

▶ 파일 읽기: contents/original/sample.jpg
✔ 파일 읽기 완료 (크기: 13247 bytes)

▶ AES256 CBC 암호화 수행
✔ 암호화 완료 (크기: 13248 bytes)

▶ HMAC-SHA256 서명 생성
✔ 서명 생성 완료 (길이: 32 bytes)

▶ 암호화 파일 저장: contents/encrypted/sample.jpg.enc
✔ 암호화 파일 저장 완료
```

### 복호화 프로세스

1. **헤더 파싱**: 암호화 파일에서 키 ID, IV, 서명 읽기
2. **서명 검증**: HMAC-SHA256으로 파일 무결성 확인
3. **키 조회**: KMIP 서버에서 암호화 키 획득
4. **파일 복호화**: AES256 CBC 모드로 파일 복호화
5. **파일 저장**: 복호화된 원본 파일 저장

### 복호화 실행

프로젝트 루트에서 가상환경을 활성화한 후, POC 클라이언트 디렉토리로 이동하여 실행합니다:

```bash
# 프로젝트 루트에서 가상환경 활성화 (아직 활성화하지 않은 경우)
source .venv/bin/activate

# POC 복호화 실행
cd client/poc
uv run python decrypt.py
```

**실행 결과:**
```
▶ 암호화 파일 읽기: contents/encrypted/sample.jpg.enc
✔ 파일 헤더 파싱 완료
   - Key ID: 2
   - IV: a392e5a768ee0e1d07856ee7c6358893
   - Ciphertext: 13248 bytes
   - Signature: e981f752c2cc66a9886075b58a03e4c7...

▶ KMIP 서버 연결 중...
✔ 연결 성공

▶ 키 조회: 2
✔ 키 조회 성공 (길이: 32 bytes)

▶ HMAC-SHA256 서명 검증
✔ 서명 검증 성공

▶ AES256 CBC 복호화 수행
✔ 복호화 완료 (크기: 13247 bytes)

▶ 복호화 파일 저장: contents/decrypted/sample.jpg
✔ 복호화 파일 저장 완료
```

## 💻 핵심 코드 설명

### KMIP 클라이언트 연결

```python
from kmip.pie.client import ProxyKmipClient

client = ProxyKmipClient(
    hostname="127.0.0.1",
    port=5696,
    cert="../certs/client.crt",
    key="../certs/client.key",
    ca="../certs/ca.crt"
)
client.open()
```

### 키 생성

```python
key_id = client.create(
    enums.CryptographicAlgorithm.AES,
    256,
    cryptographic_usage_mask=[
        enums.CryptographicUsageMask.ENCRYPT,
        enums.CryptographicUsageMask.DECRYPT,
    ]
)
```

### AES256 CBC 암호화

```python
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives import padding

# IV 생성
iv = os.urandom(16)

# AES CBC 암호화 객체 생성
cipher = Cipher(algorithms.AES(key_value), modes.CBC(iv), backend=backend)
encryptor = cipher.encryptor()

# PKCS7 패딩 적용
padder = padding.PKCS7(algorithms.AES.block_size).padder()
padded_data = padder.update(plaintext) + padder.finalize()

# 암호화 수행
ciphertext = encryptor.update(padded_data) + encryptor.finalize()
```

### HMAC-SHA256 서명

```python
import hmac
import hashlib

signature = hmac.new(key_value, ciphertext, hashlib.sha256).digest()
```

### 파일 헤더 포맷

```python
# 헤더 쓰기
f.write(struct.pack('>I', len(key_id_bytes)))  # 키 ID 길이
f.write(key_id_bytes)                          # 키 ID
f.write(iv)                                    # IV (16 bytes)
f.write(struct.pack('>I', len(ciphertext)))    # 암호화 데이터 길이
f.write(ciphertext)                            # 암호화 데이터
f.write(signature)                             # 서명 (32 bytes)
```

## 🔒 보안 특징

- **TLS 1.2 암호화**: 서버-클라이언트 간 모든 통신이 TLS로 보호
- **중앙 집중식 키 관리**: KMIP 서버를 통한 키 라이프사이클 관리
- **AES256 암호화**: 강력한 대칭 암호화 알고리즘
- **CBC 모드**: 예측 가능한 패턴을 방지하는 블록 암호화 모드
- **무작위 IV**: 각 암호화마다 새로운 초기화 벡터 사용
- **무결성 검증**: HMAC-SHA256으로 파일 변조 방지
- **PKCS7 패딩**: 가변 길이 메시지를 위한 안전한 패딩 방식

## 🚀 보안 강화 버전 (Advanced Features)

기본 버전 외에 3단계 보안 강화를 적용한 고급 버전을 제공합니다:

### Phase 1: 필수 보안 강화 (고위험)

#### 🔄 CBC → GCM 모드로 전환
- **패딩 오라클 공격 방지**: CBC 모드의 취약점 해결
- **자동 인증**: GCM 모드의 내장 인증 기능 활용
- **메모리 보안**: 암호화 키 사용 후 안전하게 삭제
- **상수 시간 비교**: 타이밍 공격 방지

**실행 방법:**
프로젝트 루트에서 가상환경을 활성화한 후, Advanced 클라이언트 디렉토리로 이동하여 실행합니다:

```bash
# 프로젝트 루트에서 가상환경 활성화 (아직 활성화하지 않은 경우)
source .venv/bin/activate

# Advanced 암호화/복호화 실행
cd client/advanced
uv run python encrypt_gcm.py    # GCM 암호화
uv run python decrypt_gcm.py    # GCM 복호화
```

**키 관리 실행 방법:**
```bash
# 프로젝트 루트에서 가상환경 활성화 (아직 활성화하지 않은 경우)
source .venv/bin/activate

# Advanced 키 관리 실행
cd client/advanced
uv run python key_manager.py    # 키 로테이션 및 관리
```

### Phase 2: 키 관리 강화 (중위험)

#### 🔑 키 로테이션 메커니즘
- **자동 키 로테이션**: 30일 주기로 키 교체
- **키 폐기 전략**: 사용하지 않는 키 안전하게 폐기
- **HKDF 키 파생**: 마스터 키로부터 안전한 키 생성

#### 🗃️ 키 메타데이터 관리
- **키 사용 추적**: 생성일, 마지막 사용일, 사용 횟수 기록
- **키 상태 관리**: 활성/비활성 상태 추적
- **백업 및 복원**: 키 메타데이터 백업 기능

**실행 방법:**
프로젝트 루트에서 가상환경을 활성화한 후, Advanced 클라이언트 디렉토리로 이동하여 실행합니다:

```bash
# 프로젝트 루트에서 가상환경 활성화 (아직 활성화하지 않은 경우)
source .venv/bin/activate

# Phase 2 키 관리 실행
cd client/advanced
uv run python key_manager.py    # 키 관리 및 로테이션
```

### Phase 3: 운영 보안 (저위험)

#### 🛡️ 감사 로깅 및 속도 제한
- **보안 이벤트 로깅**: 모든 보안 관련 이벤트 기록 (`security.log`)
- **속도 제한**: 무차별 대입 공격 방지 (Rate Limiting)
- **실시간 모니터링**: 보안 이벤트 실시간 추적

### 📊 보안 강화 버전 비교

| 기능 | 기본 버전 | 보안 강화 버전 (Phase 1-3) |
|------|----------|---------------------------|
| 암호화 모드 | AES256-CBC | AES256-GCM |
| 키 파생 | 없음 | HKDF 적용 |
| 키 로테이션 | 없음 | 30일 자동 로테이션 |
| 메모리 보안 | 기본 | 안전한 키 삭제 |
| 속도 제한 | 없음 | Rate Limiting 적용 |
| 로깅 | 없음 | 감사 로깅 |
| 파일 포맷 | v1 | v2 (확장 메타데이터) |


## 📊 성능 및 호환성

- **지원 플랫폼**: Rocky Linux 9.6, Ubuntu, macOS
- **Python 버전**: 3.6 이상
- **암호화 속도**: AES256 CBC 모드에서 일반 파일의 경우 초당 수 MB
- **메모리 사용**: 파일 크기에 비례하여 메모리 사용 (스트리밍 최적화 가능)

## 🤝 기여

이 프로젝트는 KMIP 표준의 학습과 실험을 위한 데모 프로젝트입니다. 개선사항이나 버그 수정은 언제든 환영합니다.

## 📄 라이선스

이 프로젝트는 Apache License 2.0 하에 배포됩니다.
