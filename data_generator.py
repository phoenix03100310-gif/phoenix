"""
data_generator.py - 네트워크 트래픽 데이터 생성기
===================================================
현실적인 네트워크 트래픽 데이터를 생성합니다.
정상 트래픽과 다양한 공격 유형을 시뮬레이션합니다.
"""

import numpy as np
import pandas as pd
from config import ATTACK_DISTRIBUTION, ATTACK_LABELS, RAW_FEATURES


class TrafficGenerator:
    """네트워크 트래픽 데이터 생성기"""

    def __init__(self, seed=42):
        """
        Args:
            seed: 랜덤 시드 (재현성 보장)
        """
        self.rng = np.random.RandomState(seed)

    def generate(self, n_samples=5000):
        """
        네트워크 트래픽 데이터를 생성합니다.

        Args:
            n_samples: 생성할 샘플 수

        Returns:
            pd.DataFrame: 생성된 트래픽 데이터 (피처 + label 컬럼)
        """
        records = []
        labels = []

        for attack_type, ratio in ATTACK_DISTRIBUTION.items():
            count = int(n_samples * ratio)
            generator = getattr(self, f"_generate_{attack_type}")
            data = generator(count)
            records.append(data)
            labels.extend([ATTACK_LABELS[attack_type]] * count)

        # 남은 샘플은 normal로 채움
        remaining = n_samples - len(labels)
        if remaining > 0:
            records.append(self._generate_normal(remaining))
            labels.extend([ATTACK_LABELS["normal"]] * remaining)

        df = pd.DataFrame(np.vstack(records), columns=RAW_FEATURES)
        df["label"] = labels

        # 셔플
        df = df.sample(frac=1, random_state=42).reset_index(drop=True)
        return df

    def _generate_normal(self, n):
        """
        정상 트래픽 생성 - 웹 브라우징, 파일 다운로드, 스트리밍
        """
        data = np.zeros((n, len(RAW_FEATURES)))

        # bytes_sent: 일반 요청 (100~50000 bytes)
        data[:, 0] = self.rng.exponential(5000, n).clip(100, 50000)

        # bytes_received: 응답 (500~200000 bytes)
        data[:, 1] = self.rng.exponential(20000, n).clip(500, 200000)

        # packets: 정상 범위 (5~500)
        data[:, 2] = self.rng.exponential(50, n).clip(5, 500)

        # duration: 세션 지속시간 (0.1~300초)
        data[:, 3] = self.rng.exponential(30, n).clip(0.1, 300)

        # src_port: 임시 포트 (1024~65535)
        data[:, 4] = self.rng.randint(1024, 65535, n)

        # dst_port: 일반적인 서비스 포트
        common_ports = [80, 443, 8080, 8443, 3000, 5000]
        data[:, 5] = self.rng.choice(common_ports, n)

        # unique_dst_ips: 적은 수 (1~10)
        data[:, 6] = self.rng.randint(1, 11, n)

        # failed_connections: 거의 없음 (0~3)
        data[:, 7] = self.rng.choice([0, 0, 0, 0, 1, 1, 2, 3], n)

        return data

    def _generate_ddos(self, n):
        """
        DDoS 공격 생성 - 대량 패킷, 짧은 지속시간, 많은 실패 연결
        """
        data = np.zeros((n, len(RAW_FEATURES)))

        # bytes_sent: 대량 (50000~500000)
        data[:, 0] = self.rng.uniform(50000, 500000, n)

        # bytes_received: 적음 (0~1000) - 서버 응답 거의 없음
        data[:, 1] = self.rng.uniform(0, 1000, n)

        # packets: 매우 많음 (1000~50000)
        data[:, 2] = self.rng.uniform(1000, 50000, n)

        # duration: 매우 짧음 (0.01~5초)
        data[:, 3] = self.rng.uniform(0.01, 5, n)

        # src_port: 랜덤
        data[:, 4] = self.rng.randint(1024, 65535, n)

        # dst_port: 웹 서버 타겟
        data[:, 5] = self.rng.choice([80, 443, 8080], n)

        # unique_dst_ips: 적은 타겟 (1~3)
        data[:, 6] = self.rng.randint(1, 4, n)

        # failed_connections: 매우 많음 (50~500)
        data[:, 7] = self.rng.uniform(50, 500, n)

        return data

    def _generate_port_scan(self, n):
        """
        포트 스캔 생성 - 다양한 포트, 적은 패킷, 많은 실패
        """
        data = np.zeros((n, len(RAW_FEATURES)))

        # bytes_sent: 적음 (10~500)
        data[:, 0] = self.rng.uniform(10, 500, n)

        # bytes_received: 거의 없음 (0~200)
        data[:, 1] = self.rng.uniform(0, 200, n)

        # packets: 매우 적음 (1~10) per connection
        data[:, 2] = self.rng.randint(1, 11, n)

        # duration: 짧음 (0.001~2초)
        data[:, 3] = self.rng.uniform(0.001, 2, n)

        # src_port: 랜덤 고포트
        data[:, 4] = self.rng.randint(40000, 65535, n)

        # dst_port: 다양한 포트 스캔 (1~65535)
        data[:, 5] = self.rng.randint(1, 65535, n)

        # unique_dst_ips: 많은 타겟 (10~100)
        data[:, 6] = self.rng.randint(10, 101, n)

        # failed_connections: 많음 (20~200) - 닫힌 포트
        data[:, 7] = self.rng.uniform(20, 200, n)

        return data

    def _generate_data_exfiltration(self, n):
        """
        데이터 유출 생성 - 대량 전송, 적은 수신, 긴 지속시간
        """
        data = np.zeros((n, len(RAW_FEATURES)))

        # bytes_sent: 매우 많음 (100000~5000000)
        data[:, 0] = self.rng.uniform(100000, 5000000, n)

        # bytes_received: 매우 적음 (10~500)
        data[:, 1] = self.rng.uniform(10, 500, n)

        # packets: 중간~많음 (100~5000)
        data[:, 2] = self.rng.uniform(100, 5000, n)

        # duration: 매우 김 (60~3600초)
        data[:, 3] = self.rng.uniform(60, 3600, n)

        # src_port: 랜덤 고포트
        data[:, 4] = self.rng.randint(1024, 65535, n)

        # dst_port: 비표준 포트 또는 HTTPS
        data[:, 5] = self.rng.choice([443, 8443, 4443, 9090, 12345], n)

        # unique_dst_ips: 적음 (1~5) - 특정 외부 서버로
        data[:, 6] = self.rng.randint(1, 6, n)

        # failed_connections: 거의 없음 (0~5)
        data[:, 7] = self.rng.randint(0, 6, n)

        return data

    def _generate_brute_force(self, n):
        """
        브루트포스 공격 생성 - 인증 포트 타겟, 대량 실패 연결
        """
        data = np.zeros((n, len(RAW_FEATURES)))

        # bytes_sent: 중간 (500~10000) - 로그인 시도
        data[:, 0] = self.rng.uniform(500, 10000, n)

        # bytes_received: 적음 (100~2000) - 실패 응답
        data[:, 1] = self.rng.uniform(100, 2000, n)

        # packets: 중간 (10~200)
        data[:, 2] = self.rng.uniform(10, 200, n)

        # duration: 중간~김 (10~600초)
        data[:, 3] = self.rng.uniform(10, 600, n)

        # src_port: 랜덤 고포트
        data[:, 4] = self.rng.randint(1024, 65535, n)

        # dst_port: SSH(22), RDP(3389), FTP(21)
        data[:, 5] = self.rng.choice([22, 3389, 21], n)

        # unique_dst_ips: 적음 (1~3)
        data[:, 6] = self.rng.randint(1, 4, n)

        # failed_connections: 매우 많음 (100~1000)
        data[:, 7] = self.rng.uniform(100, 1000, n)

        return data


def generate_traffic(n_samples=5000, seed=42):
    """
    편의 함수: 트래픽 데이터를 생성하고 DataFrame으로 반환합니다.

    Args:
        n_samples: 생성할 샘플 수
        seed: 랜덤 시드

    Returns:
        pd.DataFrame
    """
    generator = TrafficGenerator(seed=seed)
    return generator.generate(n_samples)


if __name__ == "__main__":
    print("🔄 네트워크 트래픽 데이터 생성 중...")
    df = generate_traffic(1000)
    print(f"✅ {len(df)}개 샘플 생성 완료!")
    print(f"\n📊 공격 유형별 분포:")
    from config import ATTACK_TYPES
    for label_id, name in ATTACK_TYPES.items():
        count = (df["label"] == label_id).sum()
        print(f"   {name:20s}: {count:5d} ({count/len(df)*100:.1f}%)")
    print(f"\n🔍 샘플 데이터:")
    print(df.head(10).to_string())
