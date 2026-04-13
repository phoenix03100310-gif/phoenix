"""
models/random_forest.py - Random Forest 공격 분류 모델
======================================================
지도 학습 기반 다중 클래스 분류.
공격 유형을 세부적으로 분류합니다.
(normal, ddos, port_scan, data_exfiltration, brute_force)
"""

import os
import pickle
import numpy as np
from sklearn.ensemble import RandomForestClassifier

from config import RANDOM_FOREST_PARAMS, MODEL_DIR


class RandomForestModel:
    """Random Forest 기반 공격 유형 분류 모델"""

    def __init__(self):
        self.model = RandomForestClassifier(**RANDOM_FOREST_PARAMS)
        self.model_path = os.path.join(MODEL_DIR, "random_forest.pkl")
        self.is_fitted = False

    def train(self, features, labels):
        """
        모델을 학습합니다.

        Args:
            features: np.ndarray (정규화된 피처)
            labels: np.ndarray (공격 유형 라벨: 0~4)
        """
        print(f"     학습 데이터: {features.shape[0]}개 샘플, {features.shape[1]}개 피처")
        print(f"     클래스 분포: {np.bincount(labels.astype(int))}")
        self.model.fit(features, labels)
        self.is_fitted = True

        # 피처 중요도 상위 5개 출력
        importances = self.model.feature_importances_
        top_idx = np.argsort(importances)[::-1][:5]
        print(f"     📊 피처 중요도 Top 5:")
        for i, idx in enumerate(top_idx):
            print(f"        {i+1}. feature[{idx}]: {importances[idx]:.4f}")
        print(f"     ✅ Random Forest 학습 완료")

    def predict(self, features):
        """
        공격 유형을 분류합니다.

        Args:
            features: np.ndarray

        Returns:
            tuple: (predictions, confidence)
                - predictions: np.ndarray (공격 유형 라벨: 0~4)
                - confidence: np.ndarray (이상일 확률, 0~1)
        """
        if not self.is_fitted:
            raise RuntimeError("모델이 학습되지 않았습니다.")

        predictions = self.model.predict(features)
        probas = self.model.predict_proba(features)

        # 이상 확률 = 1 - P(normal)
        # normal 클래스가 있으면 해당 확률 사용
        classes = list(self.model.classes_)
        if 0 in classes:
            normal_idx = classes.index(0)
            confidence = 1 - probas[:, normal_idx]
        else:
            confidence = np.ones(len(features))

        return predictions.astype(int), confidence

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
