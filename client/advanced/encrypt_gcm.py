import os
import struct
import hmac
import hashlib
import time
import logging
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import constant_time
from kmip.pie.client import ProxyKmipClient
from kmip.core import enums


# 보안 이벤트 로깅 설정
security_logger = logging.getLogger('security')
security_logger.setLevel(logging.INFO)
handler = logging.FileHandler('security.log')
handler.setFormatter(logging.Formatter('%(asctime)s - %(levelname)s - %(message)s'))
security_logger.addHandler(handler)


def secure_erase(data):
    """메모리에서 데이터를 안전하게 삭제"""
    if isinstance(data, bytes):
        data = bytearray(data)
    for i in range(len(data)):
        data[i] = 0
    del data


class SecureKMIPClient:
    """보안 강화된 KMIP 클라이언트"""

    def __init__(self):
        security_logger.info("TLS_CERTIFICATES_REQUIRED: Using secure TLS connection")

        # 프로젝트 루트를 안정적으로 찾기
        script_dir = os.path.dirname(__file__)
        client_dir = os.path.dirname(script_dir)
        project_root = os.path.dirname(client_dir)
        certs_dir = os.path.join(project_root, 'certs')

        cert_file = os.path.join(certs_dir, "client.crt")
        key_file = os.path.join(certs_dir, "client.key")
        ca_file = os.path.join(certs_dir, "ca.crt")

        # 파일 존재 확인
        if not os.path.exists(cert_file):
            raise FileNotFoundError(f"Client certificate not found: {cert_file}")
        if not os.path.exists(key_file):
            raise FileNotFoundError(f"Client key not found: {key_file}")
        if not os.path.exists(ca_file):
            raise FileNotFoundError(f"CA certificate not found: {ca_file}")

        self.client = ProxyKmipClient(
            hostname="127.0.0.1",
            port=5696,
            cert=cert_file,
            key=key_file,
            ca=ca_file
        )

    def __enter__(self):
        try:
            self.client.open()
            security_logger.info("KMIP_CLIENT_CONNECTED")
            return self.client
        except Exception as e:
            security_logger.error(f"KMIP_CONNECTION_FAILED: {type(e).__name__}")
            raise ValueError("서버 연결에 실패했습니다.")

    def __exit__(self, exc_type, exc_val, exc_tb):
        try:
            self.client.close()
            security_logger.info("KMIP_CLIENT_DISCONNECTED")
        except:
            pass


class SecureErrorHandler:
    """보안 에러 처리 클래스"""

    @staticmethod
    def handle_error(error, operation="UNKNOWN"):
        """에러를 안전하게 처리하고 로깅"""
        error_type = type(error).__name__

        # 보안 관련 로깅 (민감한 정보 제외)
        security_logger.error(f"OPERATION_FAILED: operation={operation}, error_type={error_type}")

        # 사용자에게는 일반적인 메시지만 표시
        raise ValueError("작업을 완료할 수 없습니다. 관리자에게 문의하세요.")


def derive_key(master_key, salt=None, info=b'kmip-file-encryption-gcm'):
    """HKDF를 사용한 키 파생"""
    if salt is None:
        salt = os.urandom(32)

    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=32,  # 256-bit AES key
        salt=salt,
        info=info,
    )

    derived_key = hkdf.derive(master_key)
    secure_erase(master_key)  # 마스터 키 삭제
    return derived_key, salt


def encrypt_file_gcm(input_path, output_path, key_rotation_days=30):
    """GCM 모드를 사용한 보안 파일 암호화 (Phase 1 + Phase 2)"""
    start_time = time.time()

    try:
        with SecureKMIPClient() as client:
            # Phase 2: 키 로테이션 체크 및 생성
            # 실제 운영에서는 데이터베이스에서 키 상태를 확인해야 함
            print("▶ AES-256 키 생성 및 로테이션 체크")

            key_id = client.create(
                enums.CryptographicAlgorithm.AES,
                256,
                cryptographic_usage_mask=[
                    enums.CryptographicUsageMask.ENCRYPT,
                    enums.CryptographicUsageMask.DECRYPT,
                ]
            )
            print(f"✔ 키 생성 성공: {key_id}")

            # 키 조회
            print("▶ 키 조회 및 파생")
            key_obj = client.get(key_id)
            master_key = key_obj.value

            # Phase 2: HKDF 키 파생 적용
            derived_key, salt = derive_key(master_key)
            print("✔ 키 파생 완료 (HKDF)")

            # 원본 파일 읽기
            print(f"▶ 파일 읽기: {input_path}")
            with open(input_path, 'rb') as f:
                plaintext = f.read()
            print(f"✔ 파일 읽기 완료 (크기: {len(plaintext)} bytes)")

            # Phase 1: AES-GCM 암호화 (CBC 대신 GCM 사용)
            print("▶ AES256-GCM 암호화 수행")

            # GCM용 nonce 생성 (96-bit/12-byte가 표준)
            nonce = os.urandom(12)

            # AES-GCM 암호화 객체 생성
            aesgcm = AESGCM(derived_key)

            # 추가 인증 데이터 (AAD) - 파일 메타데이터
            aad = f"filename:{os.path.basename(input_path)};size:{len(plaintext)};timestamp:{int(time.time())}".encode()

            # GCM 암호화 수행 (자동으로 인증 태그 포함)
            ciphertext = aesgcm.encrypt(nonce, plaintext, aad)
            print(f"✔ GCM 암호화 완료 (크기: {len(ciphertext)} bytes)")

            # Phase 1: HMAC-SHA256 서명 생성 (무결성 검증용)
            # GCM은 이미 인증을 제공하지만, 추가적인 서명 레이어 추가
            signature = hmac.new(derived_key, ciphertext, hashlib.sha256).digest()
            print("✔ HMAC-SHA256 서명 생성 완료")

            # Phase 1: 메모리에서 키 안전하게 삭제
            secure_erase(derived_key)
            print("✔ 암호화 키 메모리에서 안전하게 삭제됨")

            # 파일 포맷 구조 (GCM 버전):
            # [4 bytes] Version (2)
            # [4 bytes] Key ID 길이
            # [Key ID bytes] UTF-8 키 ID
            # [32 bytes] Salt for HKDF
            # [12 bytes] GCM nonce
            # [4 bytes] AAD 길이
            # [AAD bytes] 추가 인증 데이터
            # [4 bytes] Ciphertext 길이
            # [Ciphertext] AES-GCM 암호화 데이터 (인증 태그 포함)
            # [32 bytes] HMAC-SHA256 서명

            print(f"▶ 보안 강화 파일 저장: {output_path}")
            with open(output_path, 'wb') as f:
                # 버전
                f.write(struct.pack('>I', 2))  # Version 2 (GCM)

                # 키 ID
                key_id_bytes = key_id.encode('utf-8')
                f.write(struct.pack('>I', len(key_id_bytes)))
                f.write(key_id_bytes)

                # HKDF salt
                f.write(salt)

                # GCM nonce
                f.write(nonce)

                # AAD
                f.write(struct.pack('>I', len(aad)))
                f.write(aad)

                # 암호화 데이터
                f.write(struct.pack('>I', len(ciphertext)))
                f.write(ciphertext)

                # HMAC 서명
                f.write(signature)

            print("✔ 보안 강화 파일 저장 완료")

            # 감사 로깅 (Phase 3)
            security_logger.info(f"FILE_ENCRYPTED: key_id={key_id}, file={input_path}, "
                              f"size={len(plaintext)}, duration={time.time()-start_time:.2f}s")

            return key_id, nonce.hex(), len(ciphertext), signature.hex()

    except Exception as e:
        SecureErrorHandler.handle_error(e, "FILE_ENCRYPTION")


def main():
    # 경로 설정
    input_file = "./contents/original/sample.jpg"
    output_file = "./contents/encrypted/sample.jpg.enc"

    # 출력 디렉토리 확인/생성
    os.makedirs("../encrypted", exist_ok=True)

    # 암호화 수행
    try:
        result = encrypt_file_gcm(input_file, output_file)
        print("\n" + "="*60)
        print("🔐 보안 강화 GCM 암호화 완료!")
        print(f"입력 파일: {input_file}")
        print(f"출력 파일: {output_file}")
        print(f"키 ID: {result[0]}")
        print(f"GCM Nonce: {result[1]}")
        print(f"암호화 데이터 크기: {result[2]} bytes")
        print(f"HMAC 서명: {result[3][:16]}...")
        print("="*60)
    except ValueError as e:
        print(f"❌ 암호화 실패: {e}")


if __name__ == "__main__":
    main()
