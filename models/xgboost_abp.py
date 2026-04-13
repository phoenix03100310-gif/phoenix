"""
models/xgboost_abp.py - XGBoost Anomalous Behavior Profiling
=============================================================
NVIDIA Morpheus의 ABP (Anomalous Behavior Profiling) 학습 파이프라인에서
영감을 받은 XGBoost 기반 이진 분류 모델.

- CPU 전용: tree_method='hist' (gpu_hist 대신)
- 이진 분류: normal(0) vs attack(1)
- objective='binary:logistic', eval_metric='auc'
"""

import os
import pickle
import numpy as np
import xgboost as xgb
from sklearn.model_selection import train_test_split

from config import XGBOOST_PARAMS, MODEL_DIR


class XGBoostABP:
    """
    XGBoost 기반 Anomalous Behavior Profiling 모델.
    NVIDIA Morpheus ABP 파이프라인의 CPU 버전.
    """

    def __init__(self):
        params = XGBOOST_PARAMS.copy()
        self.model = xgb.XGBClassifier(**params)
        self.model_path = os.path.join(MODEL_DIR, "xgboost_abp.pkl")
        self.is_fitted = False

    def train(self, features, labels):
        """
        모델을 학습합니다.

        Args:
            features: np.ndarray (정규화된 피처)
            labels: np.ndarray (이진: 0=normal, 1=attack)
        """
        print(f"     학습 데이터: {features.shape[0]}개 샘플")
        print(f"     Normal: {(labels==0).sum()}, Attack: {(labels==1).sum()}")

        # 학습/검증 분리
        X_train, X_val, y_train, y_val = train_test_split(
            features, labels, test_size=0.2, random_state=42, stratify=labels
        )

        # 학습 (early stopping을 위한 eval_set)
        self.model.fit(
            X_train, y_train,
            eval_set=[(X_val, y_val)],
            verbose=False,
        )

        # 검증 성능
        val_pred = self.model.predict(X_val)
        val_acc = (val_pred == y_val).mean()
        print(f"     검증 Accuracy: {val_acc:.4f}")

        # 피처 중요도
        importances = self.model.feature_importances_
        top_idx = np.argsort(importances)[::-1][:5]
        print(f"     📊 ABP 피처 중요도 Top 5:")
        for i, idx in enumerate(top_idx):
            print(f"        {i+1}. feature[{idx}]: {importances[idx]:.4f}")

        self.is_fitted = True
        print(f"     ✅ XGBoost ABP 학습 완료 (tree_method='hist', CPU)")

    def predict(self, features):
        """
        이상 탐지를 수행합니다.

        Args:
            features: np.ndarray

        Returns:
            tuple: (predictions, scores)
                - predictions: np.ndarray (0=normal, 1=attack)
                - scores: np.ndarray (attack 확률, 0~1)
        """
        if not self.is_fitted:
            raise RuntimeError("모델이 학습되지 않았습니다.")

        predictions = self.model.predict(features)
        scores = self.model.predict_proba(features)[:, 1]  # attack 확률

        return predictions.astype(int), scores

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
