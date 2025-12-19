import os
import struct
import hmac
import hashlib
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives import padding
from cryptography.hazmat.backends import default_backend
from kmip.pie.client import ProxyKmipClient
from kmip.core import enums


def create_kmip_client():
    """KMIP 클라이언트 생성"""
    # 프로젝트 루트를 찾기
    script_dir = os.path.dirname(__file__)
    client_dir = os.path.dirname(script_dir)
    project_root = os.path.dirname(client_dir)
    certs_dir = os.path.join(project_root, 'certs')

    return ProxyKmipClient(
        hostname="127.0.0.1",
        port=5696,
        cert=os.path.join(certs_dir, "client.crt"),
        key=os.path.join(certs_dir, "client.key"),
        ca=os.path.join(certs_dir, "ca.crt")
    )


def decrypt_file(input_path, output_path):
    """암호화된 파일을 복호화"""
    print(f"▶ 암호화 파일 읽기: {input_path}")
    with open(input_path, 'rb') as f:
        # 헤더 읽기
        key_id_len = struct.unpack('>I', f.read(4))[0]  # key_id 길이
        key_id_bytes = f.read(key_id_len)  # key_id
        key_id = key_id_bytes.decode('utf-8')
        iv = f.read(16)  # IV (16 bytes)

        # 암호화 데이터 읽기
        ciphertext_len = struct.unpack('>I', f.read(4))[0]  # ciphertext 길이
        ciphertext = f.read(ciphertext_len)  # ciphertext

        # 서명 읽기
        signature = f.read(32)  # HMAC-SHA256 (32 bytes)

    print("✔ 파일 헤더 파싱 완료")
    print(f"   - Key ID: {key_id}")
    print(f"   - IV: {iv.hex()}")
    print(f"   - Ciphertext: {len(ciphertext)} bytes")
    print(f"   - Signature: {signature.hex()}")

    # KMIP 클라이언트 연결 및 키 조회
    client = create_kmip_client()
    print("\n▶ KMIP 서버 연결 중...")
    client.open()
    print("✔ 연결 성공")

    try:
        print(f"\n▶ 키 조회: {key_id}")
        key_obj = client.get(key_id)
        key_value = key_obj.value
        print(f"✔ 키 조회 성공 (길이: {len(key_value)} bytes)")

        # HMAC 서명 검증
        print("\n▶ HMAC-SHA256 서명 검증")
        expected_signature = hmac.new(key_value, ciphertext, hashlib.sha256).digest()

        if not hmac.compare_digest(signature, expected_signature):
            raise ValueError("서명 검증 실패: 파일이 변조되었거나 잘못된 키입니다!")

        print("✔ 서명 검증 성공")

        # AES 복호화
        print("\n▶ AES256 CBC 복호화 수행")
        backend = default_backend()
        cipher = Cipher(algorithms.AES(key_value), modes.CBC(iv), backend=backend)
        decryptor = cipher.decryptor()

        # 복호화
        padded_plaintext = decryptor.update(ciphertext) + decryptor.finalize()

        # PKCS7 언패딩
        unpadder = padding.PKCS7(algorithms.AES.block_size).unpadder()
        plaintext = unpadder.update(padded_plaintext) + unpadder.finalize()

        print(f"✔ 복호화 완료 (크기: {len(plaintext)} bytes)")

        # 복호화된 파일 저장
        print(f"\n▶ 복호화 파일 저장: {output_path}")
        with open(output_path, 'wb') as f:
            f.write(plaintext)

        print("✔ 복호화 파일 저장 완료")
        return len(plaintext)

    finally:
        client.close()
        print("\n▶ KMIP 연결 종료")


def main():
    # 경로 설정
    input_file = "./contents/encrypted/sample.jpg.enc"
    output_file = "./contents/decrypted/sample.jpg"

    # 입력 파일 존재 확인
    if not os.path.exists(input_file):
        print(f"❌ 오류: 암호화 파일이 존재하지 않습니다: {input_file}")
        return

    # 출력 디렉토리 확인/생성
    os.makedirs("../contents/decrypted", exist_ok=True)

    try:
        # 복호화 수행
        plaintext_size = decrypt_file(input_file, output_file)

        print("\n" + "="*50)
        print("복호화 완료!")
        print(f"입력 파일: {input_file}")
        print(f"출력 파일: {output_file}")
        print(f"복호화 데이터 크기: {plaintext_size} bytes")
        print("="*50)

    except Exception as e:
        print(f"\n❌ 복호화 실패: {e}")
        return 1

    return 0


if __name__ == "__main__":
    exit(main())
