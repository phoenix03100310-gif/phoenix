"""
stages/preprocess.py - 전처리 스테이지
========================================
Morpheus 스타일의 피처 엔지니어링 및 정규화를 수행합니다.
원시 데이터에서 파생 피처를 계산하고 스케일링합니다.
"""

import numpy as np
import pandas as pd
from sklearn.preprocessing import StandardScaler
import pickle
import os

from pipeline import Stage
from config import RAW_FEATURES, ALL_FEATURES, MODEL_DIR


class PreprocessStage(Stage):
    """
    전처리 스테이지.
    - 피처 엔지니어링 (packet_rate, byte_ratio, connection_rate)
    - StandardScaler 정규화
    """

    def __init__(self, fit=False):
        """
        Args:
            fit: True면 scaler를 학습, False면 저장된 scaler 사용
        """
        super().__init__(name="Preprocess")
        self.fit = fit
        self.scaler = StandardScaler()
        self.scaler_path = os.path.join(MODEL_DIR, "scaler.pkl")

    def process(self, data):
        """
        데이터 전처리를 수행합니다.

        Args:
            data: pd.DataFrame (원시 피처 + label 컬럼)

        Returns:
            dict: {
                'features': np.ndarray (정규화된 피처),
                'labels': np.ndarray (라벨),
                'feature_names': list,
                'raw_df': pd.DataFrame (원본 + 파생 피처 포함),
                'scaler': StandardScaler
            }
        """
        df = data.copy()

        # ── 피처 엔지니어링 ──
        print("  🔧 피처 엔지니어링 수행 중...")

        # packet_rate = packets / duration (0으로 나누기 방지)
        df["packet_rate"] = df["packets"] / df["duration"].clip(lower=0.001)

        # byte_ratio = bytes_sent / bytes_received (0으로 나누기 방지)
        df["byte_ratio"] = df["bytes_sent"] / df["bytes_received"].clip(lower=1.0)

        # connection_rate = failed_connections / duration
        df["connection_rate"] = df["failed_connections"] / df["duration"].clip(lower=0.001)

        print(f"  📐 피처 수: {len(RAW_FEATURES)} (원시) + 3 (파생) = {len(ALL_FEATURES)}")

        # ── 라벨 분리 ──
        labels = df["label"].values if "label" in df.columns else None
        features_df = df[ALL_FEATURES]

        # ── 정규화 ──
        if self.fit:
            print("  📏 StandardScaler 학습 & 변환 중...")
            features_scaled = self.scaler.fit_transform(features_df.values)

            # scaler 저장
            os.makedirs(MODEL_DIR, exist_ok=True)
            with open(self.scaler_path, "wb") as f:
                pickle.dump(self.scaler, f)
            print(f"  💾 Scaler 저장: {self.scaler_path}")
        else:
            # 저장된 scaler 로드
            if os.path.exists(self.scaler_path):
                with open(self.scaler_path, "rb") as f:
                    self.scaler = pickle.load(f)
                print("  📏 저장된 Scaler로 변환 중...")
                features_scaled = self.scaler.transform(features_df.values)
            else:
                print("  ⚠️ 저장된 Scaler 없음, 새로 학습합니다.")
                features_scaled = self.scaler.fit_transform(features_df.values)

        # NaN / Inf 처리
        features_scaled = np.nan_to_num(features_scaled, nan=0.0, posinf=0.0, neginf=0.0)

        print(f"  ✨ 정규화 완료: shape={features_scaled.shape}")

        return {
            "features": features_scaled,
            "labels": labels,
            "feature_names": ALL_FEATURES,
            "raw_df": df,
            "scaler": self.scaler,
        }
