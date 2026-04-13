"""
models/autoencoder.py - AutoEncoder Digital Fingerprinting
===========================================================
NVIDIA Morpheus의 DFP (Digital Fingerprinting)에서 영감을 받은
PyTorch 기반 오토인코더.

핵심 아이디어:
  "정상" 트래픽만으로 학습 → 정상 패턴을 기억
  → 새 데이터의 복원 오차가 크면 = 비정상(공격)

Morpheus 원본은 GPU + cuDF 사용하지만,
여기서는 CPU + pandas로 동일한 아키텍처를 구현합니다.
"""

import os
import numpy as np
import torch
import torch.nn as nn
from torch.utils.data import DataLoader, TensorDataset

from config import AUTOENCODER_PARAMS, MODEL_DIR


class _AutoEncoderNet(nn.Module):
    """
    PyTorch 오토인코더 네트워크.
    Morpheus dfencoder.AutoEncoder 구조를 단순화한 CPU 버전.
    """

    def __init__(self, input_dim, encoder_dims, decoder_dims):
        super().__init__()

        # ── 인코더 ──
        encoder_layers = []
        prev_dim = input_dim
        for dim in encoder_dims:
            encoder_layers.append(nn.Linear(prev_dim, dim))
            encoder_layers.append(nn.ReLU())
            encoder_layers.append(nn.BatchNorm1d(dim))
            encoder_layers.append(nn.Dropout(0.2))
            prev_dim = dim
        self.encoder = nn.Sequential(*encoder_layers)

        # ── 디코더 ──
        decoder_layers = []
        for dim in decoder_dims:
            decoder_layers.append(nn.Linear(prev_dim, dim))
            decoder_layers.append(nn.ReLU())
            decoder_layers.append(nn.BatchNorm1d(dim))
            decoder_layers.append(nn.Dropout(0.2))
            prev_dim = dim
        # 출력 레이어 (입력 차원으로 복원)
        decoder_layers.append(nn.Linear(prev_dim, input_dim))
        self.decoder = nn.Sequential(*decoder_layers)

    def forward(self, x):
        encoded = self.encoder(x)
        decoded = self.decoder(encoded)
        return decoded

    def encode(self, x):
        return self.encoder(x)


class AutoEncoderDFP:
    """
    AutoEncoder 기반 Digital Fingerprinting 모델.
    NVIDIA Morpheus DFP 파이프라인의 CPU 포팅 버전.

    학습: 정상 트래픽만 사용
    탐지: 복원 오차(reconstruction error)가 임계값 이상이면 이상
    """

    def __init__(self):
        params = AUTOENCODER_PARAMS
        self.encoder_dims = params["encoder_dims"]
        self.decoder_dims = params["decoder_dims"]
        self.lr = params["learning_rate"]
        self.epochs = params["epochs"]
        self.batch_size = params["batch_size"]
        self.threshold_sigma = params["threshold_sigma"]
        self.device = torch.device(params["device"])

        self.model = None
        self.threshold = None
        self.input_dim = None
        self.is_fitted = False
        self.model_path = os.path.join(MODEL_DIR, "autoencoder_dfp.pth")
        self.meta_path = os.path.join(MODEL_DIR, "autoencoder_meta.npz")

    def train(self, normal_features):
        """
        정상 트래픽 데이터로 오토인코더를 학습합니다.

        Args:
            normal_features: np.ndarray (정상 트래픽만, 정규화된 피처)
        """
        self.input_dim = normal_features.shape[1]
        n_samples = normal_features.shape[0]

        print(f"     정상 트래픽 학습 데이터: {n_samples}개 샘플, {self.input_dim}개 피처")
        print(f"     아키텍처: {self.input_dim} → {self.encoder_dims} → {self.decoder_dims} → {self.input_dim}")
        print(f"     디바이스: {self.device} (CPU 모드)")

        # 모델 생성
        self.model = _AutoEncoderNet(
            input_dim=self.input_dim,
            encoder_dims=self.encoder_dims,
            decoder_dims=self.decoder_dims,
        ).to(self.device)

        # 데이터로더
        tensor_data = torch.FloatTensor(normal_features).to(self.device)
        dataset = TensorDataset(tensor_data, tensor_data)  # 입력 = 타겟
        dataloader = DataLoader(dataset, batch_size=self.batch_size, shuffle=True)

        # 학습
        optimizer = torch.optim.Adam(self.model.parameters(), lr=self.lr)
        criterion = nn.MSELoss()

        self.model.train()
        for epoch in range(self.epochs):
            total_loss = 0.0
            n_batches = 0
            for batch_x, batch_target in dataloader:
                optimizer.zero_grad()
                reconstructed = self.model(batch_x)
                loss = criterion(reconstructed, batch_target)
                loss.backward()
                optimizer.step()
                total_loss += loss.item()
                n_batches += 1

            avg_loss = total_loss / max(n_batches, 1)
            if (epoch + 1) % 10 == 0 or epoch == 0:
                print(f"     Epoch {epoch+1:3d}/{self.epochs} | Loss: {avg_loss:.6f}")

        # ── 임계값 계산 ──
        # 정상 데이터의 복원 오차 분포를 구해서 임계값 설정
        self.model.eval()
        with torch.no_grad():
            reconstructed = self.model(tensor_data)
            errors = torch.mean((tensor_data - reconstructed) ** 2, dim=1).numpy()

        mean_error = errors.mean()
        std_error = errors.std()
        self.threshold = mean_error + self.threshold_sigma * std_error

        print(f"\n     복원 오차 통계:")
        print(f"       평균: {mean_error:.6f}")
        print(f"       표준편차: {std_error:.6f}")
        print(f"       임계값 (mean + {self.threshold_sigma}σ): {self.threshold:.6f}")

        self.is_fitted = True
        print(f"     ✅ AutoEncoder DFP 학습 완료")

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
            raise RuntimeError("모델이 학습되지 않았습니다.")

        self.model.eval()
        tensor_data = torch.FloatTensor(features).to(self.device)

        with torch.no_grad():
            reconstructed = self.model(tensor_data)
            errors = torch.mean((tensor_data - reconstructed) ** 2, dim=1).numpy()

        # 임계값 초과 = 이상
        predictions = (errors > self.threshold).astype(int)

        # 점수 정규화 (0~1)
        max_error = max(errors.max(), self.threshold * 2)
        scores = np.clip(errors / max_error, 0, 1)

        return predictions, scores

    def save(self):
        """모델과 메타데이터를 저장합니다."""
        os.makedirs(MODEL_DIR, exist_ok=True)
        if self.model is not None:
            torch.save(self.model.state_dict(), self.model_path)
            np.savez(
                self.meta_path,
                threshold=self.threshold,
                input_dim=self.input_dim,
                encoder_dims=self.encoder_dims,
                decoder_dims=self.decoder_dims,
            )

    def load(self):
        """저장된 모델을 로드합니다."""
        if not os.path.exists(self.model_path):
            raise FileNotFoundError(f"모델 파일 없음: {self.model_path}")
        if not os.path.exists(self.meta_path):
            raise FileNotFoundError(f"메타 파일 없음: {self.meta_path}")

        meta = np.load(self.meta_path, allow_pickle=True)
        self.threshold = float(meta["threshold"])
        self.input_dim = int(meta["input_dim"])
        self.encoder_dims = list(meta["encoder_dims"])
        self.decoder_dims = list(meta["decoder_dims"])

        self.model = _AutoEncoderNet(
            input_dim=self.input_dim,
            encoder_dims=self.encoder_dims,
            decoder_dims=self.decoder_dims,
        ).to(self.device)
        self.model.load_state_dict(torch.load(self.model_path, map_location=self.device))
        self.model.eval()
        self.is_fitted = True
