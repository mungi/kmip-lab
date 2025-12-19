import os
from kmip.pie.client import ProxyKmipClient
from kmip.pie import objects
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

def main():
    client = create_kmip_client()

    print("▶ KMIP 서버 연결 중...")
    client.open()
    print("✔ 연결 성공")

    try:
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

        print("\n▶ 키 조회(Get)")
        fetched_key = client.get(key_id)
        print("✔ 키 조회 성공")
        print(fetched_key)

        print("\n▶ 키 삭제(Destroy)")
        client.destroy(key_id)
        print("✔ 키 삭제 성공")

    finally:
        client.close()
        print("\n▶ KMIP 연결 종료")

if __name__ == "__main__":
    main()
