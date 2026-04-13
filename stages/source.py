"""
stages/source.py - 데이터 소스 스테이지
========================================
파이프라인의 첫 번째 스테이지.
시뮬레이션 데이터 또는 CSV 파일에서 데이터를 로드합니다.
"""

import pandas as pd
from pipeline import Stage
from data_generator import TrafficGenerator


class SimulationSource(Stage):
    """
    시뮬레이션 데이터 소스.
    TrafficGenerator를 사용하여 가상 네트워크 트래픽을 생성합니다.
    """

    def __init__(self, n_samples=5000, seed=42):
        super().__init__(name="SimulationSource")
        self.n_samples = n_samples
        self.seed = seed

    def process(self, data=None):
        """
        가상 트래픽 데이터를 생성합니다.

        Returns:
            pd.DataFrame: 생성된 트래픽 데이터
        """
        print(f"  🔄 {self.n_samples}개 가상 트래픽 데이터 생성 중...")
        generator = TrafficGenerator(seed=self.seed)
        df = generator.generate(self.n_samples)
        print(f"  📦 데이터 shape: {df.shape}")

        # 라벨 분포 출력
        from config import ATTACK_TYPES
        label_counts = df["label"].value_counts().sort_index()
        for label_id, count in label_counts.items():
            name = ATTACK_TYPES.get(label_id, "unknown")
            pct = count / len(df) * 100
            print(f"     {name:20s}: {count:5d} ({pct:.1f}%)")

        return df


class CSVSource(Stage):
    """
    CSV 파일 데이터 소스.
    지정된 경로의 CSV 파일에서 데이터를 로드합니다.
    """

    def __init__(self, file_path):
        super().__init__(name="CSVSource")
        self.file_path = file_path

    def process(self, data=None):
        """
        CSV 파일에서 데이터를 로드합니다.

        Returns:
            pd.DataFrame: 로드된 데이터
        """
        print(f"  📂 CSV 파일 로드: {self.file_path}")
        try:
            df = pd.read_csv(self.file_path)
            print(f"  📦 데이터 shape: {df.shape}")
            print(f"  📋 컬럼: {list(df.columns)}")
            return df
        except FileNotFoundError:
            raise FileNotFoundError(f"❌ CSV 파일을 찾을 수 없습니다: {self.file_path}")
        except Exception as e:
            raise RuntimeError(f"❌ CSV 로드 실패: {e}")
