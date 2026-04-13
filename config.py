"""
config.py - Morpheus Mini 설정 파일
====================================
프로젝트 전반의 설정값을 관리합니다.
NVIDIA Morpheus에서 영감을 받은 CPU 기반 네트워크 이상탐지 시스템.
"""

import os

# ============================================================
# 📁 경로 설정
# ============================================================
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE_DIR, "morpheus_mini.db")
MODEL_DIR = os.path.join(BASE_DIR, "saved_models")
REPORT_DIR = os.path.join(BASE_DIR, "reports")

# ============================================================
# 🏷️ 공격 유형 정의
# ============================================================
ATTACK_TYPES = {
    0: "normal",
    1: "ddos",
    2: "port_scan",
    3: "data_exfiltration",
    4: "brute_force",
}

ATTACK_LABELS = {v: k for k, v in ATTACK_TYPES.items()}

# 공격 유형별 생성 비율
ATTACK_DISTRIBUTION = {
    "normal": 0.70,
    "ddos": 0.10,
    "port_scan": 0.10,
    "data_exfiltration": 0.05,
    "brute_force": 0.05,
}

# ============================================================
# 📊 피처 설정
# ============================================================
RAW_FEATURES = [
    "bytes_sent",
    "bytes_received",
    "packets",
    "duration",
    "src_port",
    "dst_port",
    "unique_dst_ips",
    "failed_connections",
]

ENGINEERED_FEATURES = [
    "packet_rate",
    "byte_ratio",
    "connection_rate",
]

ALL_FEATURES = RAW_FEATURES + ENGINEERED_FEATURES

# ============================================================
# 🤖 모델 파라미터
# ============================================================

# Isolation Forest (비지도 학습 이상탐지)
ISOLATION_FOREST_PARAMS = {
    "n_estimators": 100,
    "contamination": 0.3,
    "random_state": 42,
    "n_jobs": -1,
}

# Random Forest (지도 학습 공격 분류)
RANDOM_FOREST_PARAMS = {
    "n_estimators": 100,
    "random_state": 42,
    "n_jobs": -1,
    "max_depth": 15,
}

# XGBoost ABP (Anomalous Behavior Profiling - Morpheus 영감)
XGBOOST_PARAMS = {
    "objective": "binary:logistic",
    "eval_metric": "auc",
    "max_depth": 5,
    "learning_rate": 0.1,
    "n_estimators": 100,
    "tree_method": "hist",  # CPU 전용 (gpu_hist 대신)
    "random_state": 42,
    "use_label_encoder": False,
}

# AutoEncoder DFP (Digital Fingerprinting - Morpheus 영감)
AUTOENCODER_PARAMS = {
    "encoder_dims": [64, 32, 16],  # 인코더 레이어 크기
    "decoder_dims": [32, 64],      # 디코더 레이어 크기 (입력 차원은 자동)
    "learning_rate": 0.001,
    "epochs": 50,
    "batch_size": 256,
    "threshold_sigma": 2.0,  # 임계값 = mean + sigma * std
    "device": "cpu",          # GPU 없이 CPU만 사용
}

# ============================================================
# 🔗 앙상블 가중치
# ============================================================
ENSEMBLE_WEIGHTS = {
    "isolation_forest": 0.2,
    "random_forest": 0.3,
    "xgboost": 0.3,
    "autoencoder": 0.2,
}

# ============================================================
# 🔄 파이프라인 설정
# ============================================================
PIPELINE_CONFIG = {
    "default_samples": 5000,
    "test_split": 0.2,
    "random_state": 42,
}

# ============================================================
# 🎨 대시보드 설정
# ============================================================
DASHBOARD_CONFIG = {
    "page_title": "🛡️ Morpheus Mini - 네트워크 이상탐지",
    "page_icon": "🛡️",
    "layout": "wide",
    "refresh_interval": 5,  # 초
}

# ============================================================
# 🚨 알림 설정
# ============================================================
ALERT_CONFIG = {
    "confidence_threshold": 0.7,  # 이 이상이면 알림 발생
    "critical_attacks": ["ddos", "data_exfiltration"],  # 긴급 알림 대상
}
