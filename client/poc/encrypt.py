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


def encrypt_file(input_path, output_path):
    """파일을 AES256으로 암호화하고 헤더와 서명을 추가"""
    client = create_kmip_client()

    print("▶ KMIP 서버 연결 중...")
    client.open()
    print("✔ 연결 성공")

    try:
        # AES256 키 생성
        print("\n▶ AES-256 키 생성")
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
        print("\n▶ 키 조회")
        key_obj = client.get(key_id)
        key_value = key_obj.value
        print(f"✔ 키 조회 성공 (길이: {len(key_value)} bytes)")

        # 원본 파일 읽기
        print(f"\n▶ 파일 읽기: {input_path}")
        with open(input_path, 'rb') as f:
            plaintext = f.read()
        print(f"✔ 파일 읽기 완료 (크기: {len(plaintext)} bytes)")

        # AES CBC 암호화를 위한 IV 생성 (16 bytes for AES)
        iv = os.urandom(16)

        # AES 암호화
        print("\n▶ AES256 CBC 암호화 수행")
        backend = default_backend()
        cipher = Cipher(algorithms.AES(key_value), modes.CBC(iv), backend=backend)
        encryptor = cipher.encryptor()

        # PKCS7 패딩 적용
        padder = padding.PKCS7(algorithms.AES.block_size).padder()
        padded_data = padder.update(plaintext) + padder.finalize()

        # 암호화
        ciphertext = encryptor.update(padded_data) + encryptor.finalize()
        print(f"✔ 암호화 완료 (크기: {len(ciphertext)} bytes)")

        # HMAC-SHA256 서명 생성 (키 값으로 서명)
        print("\n▶ HMAC-SHA256 서명 생성")
        signature = hmac.new(key_value, ciphertext, hashlib.sha256).digest()
        print(f"✔ 서명 생성 완료 (길이: {len(signature)} bytes)")

        # 파일 포맷:
        # - 4 bytes: key_id 길이
        # - key_id (UTF-8 bytes)
        # - 16 bytes: IV
        # - 4 bytes: ciphertext 길이
        # - ciphertext
        # - 32 bytes: HMAC-SHA256 signature

        print(f"\n▶ 암호화 파일 저장: {output_path}")
        with open(output_path, 'wb') as f:
            # 헤더 쓰기
            key_id_bytes = key_id.encode('utf-8')
            f.write(struct.pack('>I', len(key_id_bytes)))  # key_id 길이 (빅엔디안)
            f.write(key_id_bytes)  # key_id
            f.write(iv)  # IV (16 bytes)

            # 암호화 데이터 쓰기
            f.write(struct.pack('>I', len(ciphertext)))  # ciphertext 길이
            f.write(ciphertext)  # ciphertext

            # 서명 쓰기
            f.write(signature)  # HMAC-SHA256 (32 bytes)

        print("✔ 암호화 파일 저장 완료")
        print(f"   - Key ID: {key_id}")
        print(f"   - IV: {iv.hex()}")
        print(f"   - Ciphertext: {len(ciphertext)} bytes")
        print(f"   - Signature: {signature.hex()}")

        return key_id, iv.hex(), len(ciphertext), signature.hex()

    finally:
        client.close()
        print("\n▶ KMIP 연결 종료")


def main():
    # 경로 설정
    input_file = "./contents/original/sample.jpg"
    output_file = "./contents/encrypted/sample.jpg.enc"

    # 출력 디렉토리 확인/생성
    os.makedirs("./contents/encrypted", exist_ok=True)

    # 암호화 수행
    result = encrypt_file(input_file, output_file)

    print("\n" + "="*50)
    print("암호화 완료!")
    print(f"입력 파일: {input_file}")
    print(f"출력 파일: {output_file}")
    print(f"키 ID: {result[0]}")
    print(f"IV: {result[1]}")
    print(f"암호화 데이터 크기: {result[2]} bytes")
    print(f"서명: {result[3]}")
    print("="*50)


if __name__ == "__main__":
    main()
