"""
models/isolation_forest.py - Isolation Forest 이상탐지 모델
============================================================
비지도 학습 기반 이상탐지.
데이터의 분포에서 벗어난 포인트를 이상으로 탐지합니다.
라벨 없이도 학습 가능한 것이 장점입니다.
"""

import os
import pickle
import numpy as np
from sklearn.ensemble import IsolationForest

from config import ISOLATION_FOREST_PARAMS, MODEL_DIR


class IsolationForestModel:
    """Isolation Forest 기반 비지도 이상탐지 모델"""

    def __init__(self):
        self.model = IsolationForest(**ISOLATION_FOREST_PARAMS)
        self.model_path = os.path.join(MODEL_DIR, "isolation_forest.pkl")
        self.is_fitted = False

    def train(self, features):
        """
        모델을 학습합니다 (비지도 - 라벨 불필요).

        Args:
            features: np.ndarray (정규화된 피처)
        """
        print(f"     학습 데이터: {features.shape[0]}개 샘플, {features.shape[1]}개 피처")
        self.model.fit(features)
        self.is_fitted = True
        print(f"     ✅ Isolation Forest 학습 완료")

    def predict(self, features):
        """
        이상 탐지를 수행합니다.

        Args:
            features: np.ndarray

        Returns:
            tuple: (predictions, scores)
                - predictions: np.ndarray (0=normal, 1=anomaly)
                - scores: np.ndarray (이상 점수, 0~1)
        """
        if not self.is_fitted:
            raise RuntimeError("모델이 학습되지 않았습니다. train() 또는 load()를 먼저 실행하세요.")

        # sklearn IsolationForest: -1=anomaly, 1=normal
        raw_pred = self.model.predict(features)
        predictions = (raw_pred == -1).astype(int)

        # decision_function: 낮을수록 이상
        raw_scores = self.model.decision_function(features)
        # 0~1로 정규화 (낮은 score = 높은 이상 확률)
        scores_min = raw_scores.min()
        scores_max = raw_scores.max()
        if scores_max - scores_min > 0:
            scores = 1 - (raw_scores - scores_min) / (scores_max - scores_min)
        else:
            scores = np.zeros_like(raw_scores)

        return predictions, scores

    def save(self):
        """모델을 파일로 저장합니다."""
        os.makedirs(MODEL_DIR, exist_ok=True)
        with open(self.model_path, "wb") as f:
            pickle.dump(self.model, f)

    def load(self):
        """저장된 모델을 로드합니다."""
        if not os.path.exists(self.model_path):
            raise FileNotFoundError(f"모델 파일 없음: {self.model_path}")
        with open(self.model_path, "rb") as f:
            self.model = pickle.load(f)
        self.is_fitted = True
