import os
import json
import time
import logging
from datetime import datetime, timedelta
from kmip.pie.client import ProxyKmipClient
from kmip.core import enums


# 보안 이벤트 로깅 설정
security_logger = logging.getLogger('security')
security_logger.setLevel(logging.INFO)
handler = logging.FileHandler('security.log')
handler.setFormatter(logging.Formatter('%(asctime)s - %(levelname)s - %(message)s'))
security_logger.addHandler(handler)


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


class KeyMetadata:
    """키 메타데이터 관리 클래스"""

    def __init__(self, metadata_file="key_metadata.json"):
        self.metadata_file = metadata_file
        self.metadata = self._load_metadata()

    def _load_metadata(self):
        """메타데이터 파일 로드"""
        if os.path.exists(self.metadata_file):
            try:
                with open(self.metadata_file, 'r') as f:
                    return json.load(f)
            except:
                return {}
        return {}

    def _save_metadata(self):
        """메타데이터 파일 저장"""
        with open(self.metadata_file, 'w') as f:
            json.dump(self.metadata, f, indent=2)

    def add_key(self, key_id, algorithm, key_length, purpose, created_at=None):
        """새 키 메타데이터 추가"""
        if created_at is None:
            created_at = datetime.now().isoformat()

        self.metadata[key_id] = {
            'algorithm': algorithm,
            'key_length': key_length,
            'purpose': purpose,
            'created_at': created_at,
            'last_used': created_at,
            'usage_count': 0,
            'status': 'active'
        }
        self._save_metadata()

    def update_usage(self, key_id):
        """키 사용 정보 업데이트"""
        if key_id in self.metadata:
            self.metadata[key_id]['last_used'] = datetime.now().isoformat()
            self.metadata[key_id]['usage_count'] += 1
            self._save_metadata()

    def deactivate_key(self, key_id):
        """키 비활성화"""
        if key_id in self.metadata:
            self.metadata[key_id]['status'] = 'inactive'
            self.metadata[key_id]['deactivated_at'] = datetime.now().isoformat()
            self._save_metadata()

    def get_active_keys(self):
        """활성 키 목록 반환"""
        return {k: v for k, v in self.metadata.items() if v['status'] == 'active'}

    def get_expired_keys(self, rotation_days=30):
        """만료된 키 목록 반환"""
        expired = []
        cutoff_date = datetime.now() - timedelta(days=rotation_days)

        for key_id, metadata in self.metadata.items():
            if metadata['status'] == 'active':
                created_at = datetime.fromisoformat(metadata['created_at'])
                if created_at < cutoff_date:
                    expired.append(key_id)

        return expired

    def backup_metadata(self, backup_file=None):
        """메타데이터 백업"""
        if backup_file is None:
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            backup_file = f"key_metadata_backup_{timestamp}.json"

        with open(backup_file, 'w') as f:
            json.dump(self.metadata, f, indent=2)

        security_logger.info(f"KEY_METADATA_BACKUP_CREATED: file={backup_file}")
        return backup_file


class KeyRotationManager:
    """키 로테이션 관리자 (Phase 2)"""

    def __init__(self, metadata_file="key_metadata.json", rotation_days=30):
        self.key_metadata = KeyMetadata(metadata_file)
        self.rotation_days = rotation_days

    def check_rotation_needed(self):
        """키 로테이션 필요 여부 체크"""
        expired_keys = self.key_metadata.get_expired_keys(self.rotation_days)
        return len(expired_keys) > 0, expired_keys

    def rotate_keys(self):
        """만료된 키들을 새 키로 교체"""
        rotation_needed, expired_keys = self.check_rotation_needed()

        if not rotation_needed:
            print("✓ 모든 키가 유효합니다. 로테이션 불필요.")
            return []

        print(f"⚠️ {len(expired_keys)}개의 키가 만료되었습니다. 로테이션 진행...")

        rotated_keys = []

        with SecureKMIPClient() as client:
            for old_key_id in expired_keys:
                try:
                    # 새 키 생성
                    print(f"▶ 키 로테이션: {old_key_id}")
                    old_metadata = self.key_metadata.metadata[old_key_id]

                    new_key_id = client.create(
                        getattr(enums.CryptographicAlgorithm, old_metadata['algorithm']),
                        old_metadata['key_length'],
                        cryptographic_usage_mask=[
                            enums.CryptographicUsageMask.ENCRYPT,
                            enums.CryptographicUsageMask.DECRYPT,
                        ]
                    )

                    # 새 키 메타데이터 추가
                    self.key_metadata.add_key(
                        new_key_id,
                        old_metadata['algorithm'],
                        old_metadata['key_length'],
                        old_metadata['purpose']
                    )

                    # 기존 키 비활성화 (폐기)
                    self.key_metadata.deactivate_key(old_key_id)

                    # KMIP 서버에서도 키 비활성화 (가능한 경우)
                    try:
                        client.revoke(old_key_id, enums.RevocationReason.UNSPECIFIED)
                        print(f"✔ 기존 키 KMIP 서버에서 폐기: {old_key_id}")
                    except:
                        print(f"⚠️ 기존 키 KMIP 폐기는 서버에서 지원하지 않음: {old_key_id}")

                    rotated_keys.append((old_key_id, new_key_id))
                    security_logger.info(f"KEY_ROTATED: old={old_key_id}, new={new_key_id}")

                    print(f"✔ 키 로테이션 완료: {old_key_id} → {new_key_id}")

                except Exception as e:
                    print(f"❌ 키 로테이션 실패: {old_key_id} - {e}")
                    security_logger.error(f"KEY_ROTATION_FAILED: key={old_key_id}, error={type(e).__name__}")

        return rotated_keys

    def cleanup_expired_keys(self, retention_days=90):
        """오래된 비활성 키 완전 삭제"""
        print("▶ 오래된 키 정리 작업 시작")

        cleanup_date = datetime.now() - timedelta(days=retention_days)
        cleaned_keys = []

        with SecureKMIPClient() as client:
            for key_id, metadata in list(self.key_metadata.metadata.items()):
                if metadata['status'] == 'inactive':
                    deactivated_at = datetime.fromisoformat(metadata['deactivated_at'])

                    if deactivated_at < cleanup_date:
                        try:
                            # KMIP 서버에서 키 완전 삭제 (가능한 경우)
                            client.destroy(key_id)
                            print(f"✔ 키 완전 삭제: {key_id}")

                            # 메타데이터에서도 삭제
                            del self.key_metadata.metadata[key_id]
                            cleaned_keys.append(key_id)

                        except Exception as e:
                            print(f"⚠️ 키 삭제 실패: {key_id} - {e}")

        self.key_metadata._save_metadata()
        security_logger.info(f"KEY_CLEANUP_COMPLETED: cleaned={len(cleaned_keys)}")
        print(f"✔ 키 정리 완료: {len(cleaned_keys)}개 키 삭제됨")

        return cleaned_keys

    def create_backup(self):
        """키 메타데이터 백업 생성"""
        print("▶ 키 메타데이터 백업 생성")
        backup_file = self.key_metadata.backup_metadata()
        print(f"✔ 백업 파일 생성: {backup_file}")
        return backup_file

    def get_key_status_report(self):
        """키 상태 보고서 생성"""
        active_keys = self.key_metadata.get_active_keys()
        expired_keys = self.key_metadata.get_expired_keys(self.rotation_days)

        report = {
            'total_keys': len(self.key_metadata.metadata),
            'active_keys': len(active_keys),
            'expired_keys': len(expired_keys),
            'expired_key_ids': expired_keys,
            'rotation_days': self.rotation_days
        }

        return report


def main():
    """키 관리 데모"""
    print("🔑 KMIP 키 관리 시스템")
    print("=" * 50)

    # 키 로테이션 매니저 초기화
    key_manager = KeyRotationManager(rotation_days=30)

    # 현재 키 상태 확인
    print("\n1. 키 상태 보고서")
    status = key_manager.get_key_status_report()
    print(f"   - 전체 키 수: {status['total_keys']}")
    print(f"   - 활성 키 수: {status['active_keys']}")
    print(f"   - 만료된 키 수: {status['expired_keys']}")
    if status['expired_keys']:
        print(f"   - 만료된 키 ID: {', '.join(status['expired_keys'])}")

    # 키 로테이션 수행
    print("\n2. 키 로테이션 수행")
    rotated_keys = key_manager.rotate_keys()
    if rotated_keys:
        print(f"   - 로테이션된 키 쌍: {len(rotated_keys)}개")
        for old, new in rotated_keys:
            print(f"     {old} → {new}")
    else:
        print("   - 로테이션 필요 없음")

    # 키 정리 수행
    print("\n3. 오래된 키 정리")
    cleaned_keys = key_manager.cleanup_expired_keys(retention_days=90)
    if cleaned_keys:
        print(f"   - 정리된 키: {len(cleaned_keys)}개")
    else:
        print("   - 정리할 키 없음")

    # 백업 생성
    print("\n4. 메타데이터 백업")
    backup_file = key_manager.create_backup()

    print("\n" + "=" * 50)
    print("✅ 키 관리 작업 완료!")
    print("=" * 50)


if __name__ == "__main__":
    main()
