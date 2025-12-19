# KMIP Client Applications

KMIP(Key Management Interoperability Protocol) 서버와 연동하는 클라이언트 애플리케이션 모음입니다.

## 📁 폴더 구조

```
client/
├── contents/               # 파일 암호화/복호화 콘텐츠
│   ├── original/          # 원본 파일들
│   │   └── sample.jpg
│   ├── encrypted/         # 암호화된 파일들
│   └── decrypted/         # 복호화된 파일들
├── poc/                   # 개념 증명 (Proof of Concept)
│   ├── kmip_client.py    # 기본 KMIP 클라이언트
│   ├── encrypt.py        # 기본 AES256-CBC 암호화
│   └── decrypt.py        # 기본 AES256-CBC 복호화
├── advanced/              # 보안 강화 버전
│   ├── encrypt_gcm.py    # GCM 암호화 (Phase 1)
│   ├── decrypt_gcm.py    # GCM 복호화 (Phase 1-3)
│   └── key_manager.py    # 키 로테이션 관리 (Phase 2)
└── README.md             # 이 파일
```

## 🎯 구현 버전별 특징

### POC (Proof of Concept) 버전

기본적인 KMIP 연동과 파일 암호화/복호화 기능을 구현한 개념 증명 버전입니다.

#### 특징
- **간단한 구현**: 기본적인 KMIP 키 관리 기능
- **AES256-CBC 암호화**: 표준 블록 암호화 모드
- **PKCS7 패딩**: 가변 길이 메시지 지원
- **HMAC-SHA256 서명**: 기본적인 무결성 검증

#### 실행 방법

프로젝트 루트에서 가상환경을 활성화한 후, POC 디렉토리로 이동하여 실행합니다:

```bash
# 프로젝트 루트에서 가상환경 활성화 (아직 활성화하지 않은 경우)
source ../.venv/bin/activate

# KMIP 기본 테스트
cd poc
uv run python kmip_client.py

# 파일 암호화
uv run python encrypt.py

# 파일 복호화
uv run python decrypt.py
```

#### 보안 수준
- **기본적인 보안**: 표준 암호화 알고리즘 사용
- **취약점**: 패딩 오라클 공격 가능성 존재
- **용도**: 개념 증명 및 기본 기능 테스트

### Advanced (보안 강화) 버전

3단계 보안 강화를 적용한 프로덕션급 구현체입니다.

#### Phase 1: 필수 보안 강화
- **AES256-GCM 모드**: 인증된 암호화 (AEAD)
- **메모리 보안**: 키 사용 후 안전한 메모리 삭제
- **상수 시간 비교**: 타이밍 공격 방지
- **에러 정보 유출 방지**: 보안 정보 노출 방지

#### Phase 2: 키 관리 강화
- **키 로테이션**: 30일 주기로 자동 키 교체
- **HKDF 키 파생**: 마스터 키로부터 안전한 키 생성
- **키 폐기 전략**: 사용하지 않는 키 안전하게 관리
- **메타데이터 관리**: 키 사용 이력 및 상태 추적

#### Phase 3: 운영 보안
- **감사 로깅**: 모든 보안 이벤트 실시간 로깅
- **속도 제한**: 무차별 대입 공격 방지
- **파일 포맷 강화**: 확장된 메타데이터와 검증

#### 실행 방법

프로젝트 루트에서 가상환경을 활성화한 후, Advanced 디렉토리로 이동하여 실행합니다:

```bash
# 프로젝트 루트에서 가상환경 활성화 (아직 활성화하지 않은 경우)
source ../.venv/bin/activate

# GCM 암호화 (Phase 1)
cd advanced
uv run python encrypt_gcm.py

# GCM 복호화 (Phase 1-3)
uv run python decrypt_gcm.py

# 키 관리 (Phase 2)
uv run python key_manager.py
```

#### 보안 수준
- **고급 보안**: AEAD 암호화, 키 로테이션, 감사 로깅
- **프로덕션 준비**: 기업 환경에서 사용 가능
- **용도**: 실제 서비스 구현 및 프로덕션 배포


## 📊 비교표

| 기능 | POC 버전 | Advanced 버전 |
|------|----------|----------------|
| 암호화 모드 | AES256-CBC | AES256-GCM |
| 키 파생 | 없음 | HKDF 적용 |
| 키 로테이션 | 수동 | 자동 (30일) |
| 메모리 보안 | 기본 | 안전 삭제 |
| 로깅 | 없음 | 감사 로깅 |
| 속도 제한 | 없음 | Rate Limiting |
| 파일 포맷 | v1 | v2 |

## 🔒 보안 요구사항

이 클라이언트는 **TLS 1.2 인증서를 통한 보안 연결이 필수**입니다.
프로젝트에 포함된 인증서 파일을 사용하여 KMIP 서버와 안전하게 통신합니다.

## 🚀 시작하기

### 1. 환경 설정

프로젝트 루트에서 다음을 실행하세요:

```bash
# 가상환경 생성 및 활성화
uv venv
source .venv/bin/activate

# 의존성 설치
uv pip install pykmip

# TLS 인증서 확인
ls ../certs/*.crt ../certs/*.key
```

### 2. 서버 실행

```bash
cd server
uv run pykmip-server -f server.conf -l ./server.log -d ./kmip.db
```

### 3. 클라이언트 실행

**POC 버전 테스트:**
```bash
cd client/poc
uv run python kmip_client.py
uv run python encrypt.py
uv run python decrypt.py
```

**Advanced 버전 테스트:**
```bash
cd client/advanced
uv run python encrypt_gcm.py
uv run python decrypt_gcm.py
uv run python key_manager.py
```

## 📁 파일 경로 설명

- **`contents/original/`**: 암호화할 원본 파일들
- **`contents/encrypted/`**: 암호화된 결과 파일들
- **`contents/decrypted/`**: 복호화된 결과 파일들

모든 테스트 파일들은 `contents/` 폴더에서 관리됩니다.

## 🔒 보안 권장사항

- **POC 버전**: 개발/테스트 환경에서만 사용
- **Advanced 버전**: 프로덕션 환경에서 사용 권장
- **키 관리**: 정기적인 키 로테이션 수행
- **모니터링**: 감사 로그 주기적 검토
- **접근 제어**: 민감한 파일에 대한 접근 제한

## 📞 지원

문제가 발생하거나 개선사항이 있으시면 이슈를 등록해주세요.
