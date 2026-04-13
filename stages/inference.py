"""
stages/inference.py - 멀티모델 추론 스테이지
=============================================
4개의 모델을 앙상블로 실행하여 이상 탐지를 수행합니다.
- Isolation Forest (비지도)
- Random Forest (지도)
- XGBoost ABP (Morpheus Anomalous Behavior Profiling)
- AutoEncoder DFP (Morpheus Digital Fingerprinting)
"""

import numpy as np
from pipeline import Stage
from config import ENSEMBLE_WEIGHTS, ATTACK_TYPES
from models.isolation_forest import IsolationForestModel
from models.random_forest import RandomForestModel
from models.xgboost_abp import XGBoostABP
from models.autoencoder import AutoEncoderDFP


class InferenceStage(Stage):
    """
    멀티모델 앙상블 추론 스테이지.
    4개 모델의 결과를 가중 투표로 종합합니다.
    """

    def __init__(self):
        super().__init__(name="Inference")
        self.models = {
            "isolation_forest": IsolationForestModel(),
            "random_forest": RandomForestModel(),
            "xgboost": XGBoostABP(),
            "autoencoder": AutoEncoderDFP(),
        }
        self.weights = ENSEMBLE_WEIGHTS

    def load_models(self):
        """저장된 모델을 로드합니다."""
        print("  📥 모델 로드 중...")
        for name, model in self.models.items():
            try:
                model.load()
                print(f"     ✅ {name} 로드 완료")
            except Exception as e:
                print(f"     ⚠️ {name} 로드 실패: {e}")

    def train_models(self, features, labels):
        """
        모든 모델을 학습합니다.

        Args:
            features: np.ndarray (정규화된 피처)
            labels: np.ndarray (라벨)
        """
        print("\n  🎓 모델 학습 시작")
        print(f"  {'─'*40}")

        # 1. Isolation Forest (비지도 - 라벨 불필요)
        print("\n  🌲 [1/4] Isolation Forest 학습...")
        self.models["isolation_forest"].train(features)

        # 2. Random Forest (지도 학습)
        print("\n  🌳 [2/4] Random Forest 학습...")
        self.models["random_forest"].train(features, labels)

        # 3. XGBoost ABP (이진 분류: normal vs attack)
        print("\n  🚀 [3/4] XGBoost ABP 학습...")
        binary_labels = (labels != 0).astype(int)  # 0=normal, 1=attack
        self.models["xgboost"].train(features, binary_labels)

        # 4. AutoEncoder DFP (정상 데이터만으로 학습)
        print("\n  🧠 [4/4] AutoEncoder DFP 학습...")
        normal_mask = labels == 0
        normal_features = features[normal_mask]
        self.models["autoencoder"].train(normal_features)

        # 모든 모델 저장
        print(f"\n  {'─'*40}")
        print("  💾 모든 모델 저장 중...")
        for name, model in self.models.items():
            model.save()
            print(f"     ✅ {name} 저장 완료")

    def process(self, data):
        """
        앙상블 추론을 수행합니다.

        Args:
            data: dict from PreprocessStage

        Returns:
            dict: {
                'predictions': np.ndarray (최종 예측: 0=normal, 1=attack),
                'confidence': np.ndarray (신뢰도 점수),
                'model_predictions': dict (각 모델별 예측),
                'attack_types': np.ndarray (Random Forest의 세부 공격 유형),
                **data (이전 스테이지 데이터 유지)
            }
        """
        features = data["features"]
        n_samples = len(features)

        # 모델 로드
        self.load_models()

        print(f"\n  🔍 {n_samples}개 샘플에 대해 앙상블 추론 수행 중...")

        model_predictions = {}
        model_scores = {}

        # ── 1. Isolation Forest ──
        try:
            if_pred, if_score = self.models["isolation_forest"].predict(features)
            model_predictions["isolation_forest"] = if_pred
            model_scores["isolation_forest"] = if_score
            print(f"     🌲 Isolation Forest: 이상={if_pred.sum()}, 정상={(~if_pred.astype(bool)).sum()}")
        except Exception as e:
            print(f"     ⚠️ Isolation Forest 추론 실패: {e}")
            model_predictions["isolation_forest"] = np.zeros(n_samples)
            model_scores["isolation_forest"] = np.zeros(n_samples)

        # ── 2. Random Forest (세부 공격 유형 포함) ──
        try:
            rf_pred, rf_proba = self.models["random_forest"].predict(features)
            model_predictions["random_forest"] = (rf_pred != 0).astype(int)
            model_scores["random_forest"] = rf_proba
            attack_types = rf_pred  # 세부 공격 유형
            print(f"     🌳 Random Forest: 이상={model_predictions['random_forest'].sum()}")
        except Exception as e:
            print(f"     ⚠️ Random Forest 추론 실패: {e}")
            model_predictions["random_forest"] = np.zeros(n_samples)
            model_scores["random_forest"] = np.zeros(n_samples)
            attack_types = np.zeros(n_samples, dtype=int)

        # ── 3. XGBoost ABP ──
        try:
            xgb_pred, xgb_score = self.models["xgboost"].predict(features)
            model_predictions["xgboost"] = xgb_pred
            model_scores["xgboost"] = xgb_score
            print(f"     🚀 XGBoost ABP: 이상={xgb_pred.sum()}")
        except Exception as e:
            print(f"     ⚠️ XGBoost 추론 실패: {e}")
            model_predictions["xgboost"] = np.zeros(n_samples)
            model_scores["xgboost"] = np.zeros(n_samples)

        # ── 4. AutoEncoder DFP ──
        try:
            ae_pred, ae_score = self.models["autoencoder"].predict(features)
            model_predictions["autoencoder"] = ae_pred
            model_scores["autoencoder"] = ae_score
            print(f"     🧠 AutoEncoder DFP: 이상={ae_pred.sum()}")
        except Exception as e:
            print(f"     ⚠️ AutoEncoder 추론 실패: {e}")
            model_predictions["autoencoder"] = np.zeros(n_samples)
            model_scores["autoencoder"] = np.zeros(n_samples)

        # ── 앙상블 가중 투표 ──
        print("\n  🗳️ 앙상블 가중 투표 수행 중...")
        weighted_sum = np.zeros(n_samples, dtype=float)
        for name, pred in model_predictions.items():
            weight = self.weights.get(name, 0.25)
            weighted_sum += pred.astype(float) * weight

        # 가중 합이 0.5 이상이면 이상으로 판정
        final_predictions = (weighted_sum >= 0.5).astype(int)
        confidence = weighted_sum  # 0~1 사이 신뢰도

        n_anomaly = final_predictions.sum()
        n_normal = n_samples - n_anomaly
        print(f"\n  📊 앙상블 결과:")
        print(f"     ✅ 정상: {n_normal} ({n_normal/n_samples*100:.1f}%)")
        print(f"     🚨 이상: {n_anomaly} ({n_anomaly/n_samples*100:.1f}%)")

        # 결과를 data dict에 추가하여 반환
        data["predictions"] = final_predictions
        data["confidence"] = confidence
        data["model_predictions"] = model_predictions
        data["model_scores"] = model_scores
        data["attack_types"] = attack_types

        return data
