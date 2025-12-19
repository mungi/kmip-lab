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
        security_logger.info(f"Certificate directory: {certs_dir}")

        self.client = ProxyKmipClient(
            hostname="127.0.0.1",
            port=5696,
            cert=os.path.join(certs_dir, "client.crt"),
            key=os.path.join(certs_dir, "client.key"),
            ca=os.path.join(certs_dir, "ca.crt")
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


class RateLimiter:
    """속도 제한 클래스 (Phase 3)"""

    def __init__(self, max_attempts=5, window_seconds=300):
        self.max_attempts = max_attempts
        self.window_seconds = window_seconds
        self.attempts = {}

    def is_allowed(self, client_ip="127.0.0.1"):
        """속도 제한 체크"""
        now = time.time()
        client_attempts = self.attempts.get(client_ip, [])

        # 오래된 시도 제거
        client_attempts = [t for t in client_attempts if now - t < self.window_seconds]

        if len(client_attempts) >= self.max_attempts:
            security_logger.warning(f"RATE_LIMIT_EXCEEDED: client={client_ip}")
            return False

        client_attempts.append(now)
        self.attempts[client_ip] = client_attempts
        return True


# 글로벌 속도 제한기 (Phase 3)
rate_limiter = RateLimiter()


def derive_key(master_key, salt, info=b'kmip-file-encryption-gcm'):
    """HKDF를 사용한 키 파생"""
    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=32,  # 256-bit AES key
        salt=salt,
        info=info,
    )

    derived_key = hkdf.derive(master_key)
    secure_erase(master_key)  # 마스터 키 삭제
    return derived_key


def decrypt_file_gcm(input_path, output_path):
    """GCM 모드를 사용한 보안 파일 복호화 (Phase 1 + Phase 2 + Phase 3)"""
    start_time = time.time()

    # Phase 3: 속도 제한 체크
    if not rate_limiter.is_allowed():
        security_logger.error("RATE_LIMIT_EXCEEDED")
        raise ValueError("요청 빈도가 너무 높습니다. 잠시 후 다시 시도하세요.")

    try:
        print(f"▶ 보안 강화 파일 읽기: {input_path}")
        with open(input_path, 'rb') as f:
            # 버전 확인
            version = struct.unpack('>I', f.read(4))[0]
            if version != 2:
                raise ValueError("지원되지 않는 파일 포맷 버전입니다.")

            # 키 ID 읽기
            key_id_len = struct.unpack('>I', f.read(4))[0]
            key_id_bytes = f.read(key_id_len)
            key_id = key_id_bytes.decode('utf-8')

            # HKDF salt 읽기
            salt = f.read(32)

            # GCM nonce 읽기
            nonce = f.read(12)

            # AAD 읽기
            aad_len = struct.unpack('>I', f.read(4))[0]
            aad = f.read(aad_len)

            # 암호화 데이터 읽기
            ciphertext_len = struct.unpack('>I', f.read(4))[0]
            ciphertext = f.read(ciphertext_len)

            # HMAC 서명 읽기
            signature = f.read(32)

        print("✔ 파일 헤더 파싱 완료")
        print(f"   - 버전: {version}")
        print(f"   - 키 ID: {key_id}")
        print(f"   - 암호화 데이터: {len(ciphertext)} bytes")

        # KMIP 클라이언트 연결
        with SecureKMIPClient() as client:
            print(f"\n▶ 키 조회: {key_id}")
            key_obj = client.get(key_id)
            master_key = key_obj.value
            print("✔ 키 조회 성공")

            # Phase 2: HKDF 키 파생 적용
            derived_key = derive_key(master_key, salt)
            print("✔ 키 파생 완료 (HKDF)")

            # Phase 1: HMAC 서명 검증 (상수 시간 비교)
            expected_signature = hmac.new(derived_key, ciphertext, hashlib.sha256).digest()

            # Phase 1: 상수 시간 비교 (타이밍 공격 방지)
            if not constant_time.bytes_eq(signature, expected_signature):
                security_logger.warning(f"SIGNATURE_VERIFICATION_FAILED: key_id={key_id}")
                raise ValueError("서명 검증 실패: 파일이 변조되었거나 잘못된 키입니다.")

            print("✔ HMAC 서명 검증 성공")

            # Phase 1: AES-GCM 복호화
            print("▶ AES256-GCM 복호화 수행")
            aesgcm = AESGCM(derived_key)

            try:
                plaintext = aesgcm.decrypt(nonce, ciphertext, aad)
                print(f"✔ GCM 복호화 완료 (크기: {len(plaintext)} bytes)")
            except Exception as e:
                security_logger.error(f"GCM_DECRYPTION_FAILED: key_id={key_id}")
                raise ValueError("복호화 실패: 암호화 데이터가 손상되었거나 키가 일치하지 않습니다.")

            # Phase 1: 메모리에서 키 안전하게 삭제
            secure_erase(derived_key)
            print("✔ 복호화 키 메모리에서 안전하게 삭제됨")

            # 복호화된 파일 저장
            print(f"▶ 복호화 파일 저장: {output_path}")
            with open(output_path, 'wb') as f:
                f.write(plaintext)

            print("✔ 복호화 파일 저장 완료")

            # Phase 3: 감사 로깅
            security_logger.info(f"FILE_DECRYPTED: key_id={key_id}, file={input_path}, "
                              f"size={len(plaintext)}, duration={time.time()-start_time:.2f}s")

            return len(plaintext)

    except Exception as e:
        SecureErrorHandler.handle_error(e, "FILE_DECRYPTION")


def main():
    # 경로 설정
    input_file = "./contents/encrypted/sample.jpg.enc"
    output_file = "./contents/decrypted/sample.jpg"

    # 입력 파일 존재 확인
    if not os.path.exists(input_file):
        print(f"❌ 오류: 암호화 파일이 존재하지 않습니다: {input_file}")
        return

    # 출력 디렉토리 확인/생성
    os.makedirs("../decrypted", exist_ok=True)

    try:
        # 복호화 수행
        plaintext_size = decrypt_file_gcm(input_file, output_file)

        print("\n" + "="*60)
        print("🔐 보안 강화 GCM 복호화 완료!")
        print(f"입력 파일: {input_file}")
        print(f"출력 파일: {output_file}")
        print(f"복호화 데이터 크기: {plaintext_size} bytes")
        print("="*60)

    except ValueError as e:
        print(f"❌ 복호화 실패: {e}")


if __name__ == "__main__":
    main()
