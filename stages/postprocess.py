"""
stages/postprocess.py - 후처리 스테이지
========================================
탐지 결과를 집계하고, 알림을 생성하고,
DB에 저장하고, JSON 리포트를 생성합니다.
"""

import json
import os
import time
from datetime import datetime

import numpy as np
import pandas as pd

from pipeline import Stage
from config import ATTACK_TYPES, ALERT_CONFIG, REPORT_DIR, DB_PATH
from db_manager import DBManager


class PostprocessStage(Stage):
    """
    후처리 스테이지.
    - 결과 집계 및 통계 산출
    - 공격 알림 생성
    - SQLite DB 저장
    - JSON 리포트 출력
    """

    def __init__(self, db_path=None, save_to_db=True):
        super().__init__(name="Postprocess")
        self.db_path = db_path or DB_PATH
        self.save_to_db = save_to_db

    def process(self, data):
        """
        후처리를 수행합니다.

        Args:
            data: dict from InferenceStage

        Returns:
            dict: 최종 결과 리포트
        """
        predictions = data["predictions"]
        confidence = data["confidence"]
        labels = data.get("labels")
        attack_types = data.get("attack_types", np.zeros(len(predictions)))
        raw_df = data.get("raw_df")
        model_predictions = data.get("model_predictions", {})

        n_samples = len(predictions)
        timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

        # ── 1. 결과 집계 ──
        print("  📊 결과 집계 중...")
        n_normal = (predictions == 0).sum()
        n_anomaly = (predictions == 1).sum()

        # 세부 공격 유형 통계
        attack_stats = {}
        for idx, (pred, atk_type) in enumerate(zip(predictions, attack_types)):
            if pred == 1:  # 이상으로 탐지된 것만
                atk_name = ATTACK_TYPES.get(int(atk_type), "unknown")
                if atk_name not in attack_stats:
                    attack_stats[atk_name] = 0
                attack_stats[atk_name] += 1

        print(f"\n  {'─'*40}")
        print(f"  📈 탐지 요약:")
        print(f"     총 트래픽:  {n_samples:,}")
        print(f"     정상:       {n_normal:,} ({n_normal/n_samples*100:.1f}%)")
        print(f"     이상 탐지:  {n_anomaly:,} ({n_anomaly/n_samples*100:.1f}%)")
        print(f"\n  🎯 공격 유형별 탐지:")
        for atk_name, count in sorted(attack_stats.items(), key=lambda x: -x[1]):
            print(f"     {atk_name:20s}: {count:5d}")

        # ── 2. 모델 성능 평가 (라벨이 있는 경우) ──
        model_performance = {}
        if labels is not None:
            print(f"\n  📏 모델 성능 평가:")
            true_binary = (labels != 0).astype(int)

            # 앙상블 성능
            accuracy = (predictions == true_binary).mean()
            tp = ((predictions == 1) & (true_binary == 1)).sum()
            fp = ((predictions == 1) & (true_binary == 0)).sum()
            fn = ((predictions == 0) & (true_binary == 1)).sum()
            precision = tp / max(tp + fp, 1)
            recall = tp / max(tp + fn, 1)
            f1 = 2 * precision * recall / max(precision + recall, 1e-8)

            print(f"     앙상블:")
            print(f"       Accuracy:  {accuracy:.4f}")
            print(f"       Precision: {precision:.4f}")
            print(f"       Recall:    {recall:.4f}")
            print(f"       F1-Score:  {f1:.4f}")

            model_performance["ensemble"] = {
                "accuracy": float(accuracy),
                "precision": float(precision),
                "recall": float(recall),
                "f1_score": float(f1),
            }

            # 개별 모델 성능
            for name, preds in model_predictions.items():
                preds_int = preds.astype(int)
                acc = (preds_int == true_binary).mean()
                t_p = ((preds_int == 1) & (true_binary == 1)).sum()
                f_p = ((preds_int == 1) & (true_binary == 0)).sum()
                f_n = ((preds_int == 0) & (true_binary == 1)).sum()
                prec = t_p / max(t_p + f_p, 1)
                rec = t_p / max(t_p + f_n, 1)
                f1_s = 2 * prec * rec / max(prec + rec, 1e-8)
                model_performance[name] = {
                    "accuracy": float(acc),
                    "precision": float(prec),
                    "recall": float(rec),
                    "f1_score": float(f1_s),
                }
                print(f"     {name:20s}: Acc={acc:.4f} P={prec:.4f} R={rec:.4f} F1={f1_s:.4f}")

        # ── 3. 알림 생성 ──
        alerts = self._generate_alerts(predictions, confidence, attack_types, raw_df)
        if alerts:
            print(f"\n  🚨 알림 {len(alerts)}개 생성됨:")
            for alert in alerts[:5]:  # 최대 5개만 표시
                print(f"     [{alert['severity']}] {alert['message']}")
            if len(alerts) > 5:
                print(f"     ... 외 {len(alerts)-5}개")

        # ── 4. DB 저장 ──
        if self.save_to_db:
            self._save_to_db(predictions, confidence, attack_types,
                            raw_df, model_performance, timestamp)

        # ── 5. JSON 리포트 생성 ──
        report = self._generate_report(
            n_samples, n_normal, n_anomaly, attack_stats,
            model_performance, alerts, timestamp
        )

        data["report"] = report
        data["alerts"] = alerts
        data["model_performance"] = model_performance
        data["attack_stats"] = attack_stats

        return data

    def _generate_alerts(self, predictions, confidence, attack_types, raw_df):
        """공격 탐지에 대한 알림을 생성합니다."""
        alerts = []
        threshold = ALERT_CONFIG["confidence_threshold"]
        critical = ALERT_CONFIG["critical_attacks"]

        for i in range(len(predictions)):
            if predictions[i] == 1 and confidence[i] >= threshold:
                atk_name = ATTACK_TYPES.get(int(attack_types[i]), "unknown")
                severity = "🔴 CRITICAL" if atk_name in critical else "🟡 WARNING"

                alert = {
                    "index": int(i),
                    "severity": severity,
                    "attack_type": atk_name,
                    "confidence": float(confidence[i]),
                    "message": f"{atk_name} 탐지 (신뢰도: {confidence[i]:.2f})",
                }

                if raw_df is not None and i < len(raw_df):
                    alert["dst_port"] = int(raw_df.iloc[i].get("dst_port", 0))
                    alert["bytes_sent"] = float(raw_df.iloc[i].get("bytes_sent", 0))

                alerts.append(alert)

        return alerts

    def _save_to_db(self, predictions, confidence, attack_types,
                    raw_df, model_performance, timestamp):
        """결과를 SQLite DB에 저장합니다."""
        try:
            db = DBManager(self.db_path)
            db.init_db()

            # 스캔 세션 저장
            session_id = db.save_scan_session(
                total_traffic=len(predictions),
                normal_count=int((predictions == 0).sum()),
                anomaly_count=int((predictions == 1).sum()),
                timestamp=timestamp,
            )

            # 탐지 결과 저장
            for i in range(len(predictions)):
                if predictions[i] == 1:
                    atk_name = ATTACK_TYPES.get(int(attack_types[i]), "unknown")
                    db.save_detection_result(
                        session_id=session_id,
                        sample_index=i,
                        attack_type=atk_name,
                        confidence=float(confidence[i]),
                        timestamp=timestamp,
                    )

            # 모델 성능 저장
            for model_name, perf in model_performance.items():
                db.save_model_performance(
                    model_name=model_name,
                    accuracy=perf["accuracy"],
                    precision=perf["precision"],
                    recall=perf["recall"],
                    f1_score=perf["f1_score"],
                    timestamp=timestamp,
                )

            db.close()
            print(f"  💾 DB 저장 완료: {self.db_path}")
        except Exception as e:
            print(f"  ⚠️ DB 저장 실패: {e}")

    def _generate_report(self, n_samples, n_normal, n_anomaly,
                        attack_stats, model_performance, alerts, timestamp):
        """JSON 리포트를 생성합니다."""
        report = {
            "timestamp": timestamp,
            "summary": {
                "total_traffic": int(n_samples),
                "normal": int(n_normal),
                "anomaly": int(n_anomaly),
                "anomaly_rate": float(n_anomaly / max(n_samples, 1)),
            },
            "attack_distribution": attack_stats,
            "model_performance": model_performance,
            "total_alerts": len(alerts),
            "critical_alerts": len([a for a in alerts if "CRITICAL" in a.get("severity", "")]),
        }

        # 리포트 파일 저장
        os.makedirs(REPORT_DIR, exist_ok=True)
        report_file = os.path.join(
            REPORT_DIR,
            f"report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
        )
        try:
            with open(report_file, "w", encoding="utf-8") as f:
                json.dump(report, f, indent=2, ensure_ascii=False)
            print(f"  📄 리포트 저장: {report_file}")
        except Exception as e:
            print(f"  ⚠️ 리포트 저장 실패: {e}")

        return report
