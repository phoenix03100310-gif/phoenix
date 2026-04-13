"""
run.py - Morpheus Mini 메인 실행 파일
======================================
NVIDIA Morpheus에서 영감을 받은 네트워크 이상탐지 AI 시스템.
"""

import argparse
import sys
import os
import time

# 프로젝트 루트를 path에 추가
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from config import DB_PATH, PIPELINE_CONFIG
from pipeline import Pipeline
from stages.source import SimulationSource
from stages.preprocess import PreprocessStage
from stages.inference import InferenceStage
from stages.postprocess import PostprocessStage


BANNER = r"""
 ╔══════════════════════════════════════════════════════════════╗
 ║                                                              ║
 ║   🛡️  Morpheus Mini v2.0                                    ║
 ║   ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━                    ║
 ║   NVIDIA Morpheus-Inspired Network Anomaly Detection AI      ║
 ║                                                              ║
 ║   🧠 Models:                                                 ║
 ║     • Isolation Forest (비지도 이상탐지)                     ║
 ║     • Random Forest (지도 공격분류)                          ║
 ║     • XGBoost ABP (Morpheus Anomalous Behavior Profiling)    ║
 ║     • AutoEncoder DFP (Morpheus Digital Fingerprinting)      ║
 ║                                                              ║
 ║   📐 Architecture: Morpheus-style Stage Pipeline             ║
 ║   💻 Runtime: CPU (no GPU required)                          ║
 ║                                                              ║
 ║   Credit: NVIDIA Morpheus (https://github.com/nv-morpheus)   ║
 ║   Author: Phoenix                                            ║
 ╚══════════════════════════════════════════════════════════════╝
"""


def run_demo(n_samples, db_path):
    """전체 데모: 데이터 생성 → 학습 → 탐지 → 리포트"""

    print("\n🚀 데모 모드: 전체 파이프라인을 실행합니다\n")

    # ── Step 1: 데이터 생성 & 학습 ──
    print("=" * 60)
    print("📦 Step 1: 데이터 생성 및 모델 학습")
    print("=" * 60)

    source = SimulationSource(n_samples=n_samples)
    df = source.process()

    preprocess = PreprocessStage(fit=True)
    processed = preprocess.process(df)

    inference = InferenceStage()
    inference.train_models(processed["features"], processed["labels"])

    # ── Step 2: 탐지 파이프라인 실행 ──
    print("\n" + "=" * 60)
    print("🔍 Step 2: 탐지 파이프라인 실행")
    print("=" * 60)

    pipeline = Pipeline("MorpheusMini-Detection")
    pipeline.add_stage(SimulationSource(n_samples=n_samples, seed=99))  # 다른 시드로 새 데이터
    pipeline.add_stage(PreprocessStage(fit=False))
    pipeline.add_stage(InferenceStage())
    pipeline.add_stage(PostprocessStage(db_path=db_path))

    result = pipeline.run()

    # ── 최종 요약 ──
    print_final_summary(result)
    return result


def run_train(n_samples, db_path):
    """모델 학습만 수행"""

    print("\n🎓 학습 모드: 모델을 학습합니다\n")

    source = SimulationSource(n_samples=n_samples)
    df = source.process()

    preprocess = PreprocessStage(fit=True)
    processed = preprocess.process(df)

    inference = InferenceStage()
    inference.train_models(processed["features"], processed["labels"])

    print("\n✅ 모든 모델 학습 완료!")


def run_detect(n_samples, db_path):
    """저장된 모델로 탐지 수행"""

    print("\n🔍 탐지 모드: 저장된 모델로 탐지합니다\n")

    pipeline = Pipeline("MorpheusMini-Detection")
    pipeline.add_stage(SimulationSource(n_samples=n_samples))
    pipeline.add_stage(PreprocessStage(fit=False))
    pipeline.add_stage(InferenceStage())
    pipeline.add_stage(PostprocessStage(db_path=db_path))

    result = pipeline.run()
    print_final_summary(result)
    return result


def run_dashboard():
    """Streamlit 대시보드 실행"""
    print("\n📊 대시보드를 시작합니다...")
    dashboard_path = os.path.join(os.path.dirname(__file__), "dashboard.py")
    os.system(f"streamlit run {dashboard_path}")


def print_final_summary(result):
    """최종 결과 요약을 출력합니다."""
    report = result.get("report", {})
    summary = report.get("summary", {})
    performance = result.get("model_performance", {})

    print("\n" + "═" * 60)
    print("🏆 최종 결과 요약")
    print("═" * 60)

    print(f"""
  📊 트래픽 분석
  ─────────────
  총 트래픽:    {summary.get('total_traffic', 0):,}
  정상:         {summary.get('normal', 0):,}
  이상 탐지:    {summary.get('anomaly', 0):,}
  이상 비율:    {summary.get('anomaly_rate', 0):.1%}
""")

    # 공격 유형별 통계
    attack_dist = report.get("attack_distribution", {})
    if attack_dist:
        print("  🎯 공격 유형별 탐지")
        print("  ─────────────")
        for atk_name, count in sorted(attack_dist.items(), key=lambda x: -x[1]):
            bar = "█" * min(int(count / 10), 30)
            print(f"  {atk_name:20s}: {count:5d} {bar}")

    # 모델 성능
    if performance:
        print("\n  🤖 모델 성능 비교")
        print("  ─────────────")
        print(f"  {'모델':20s} {'Accuracy':>10s} {'Precision':>10s} {'Recall':>10s} {'F1':>10s}")
        print(f"  {'─'*60}")
        for name, perf in performance.items():
            print(f"  {name:20s} {perf['accuracy']:>10.4f} {perf['precision']:>10.4f} "
                  f"{perf['recall']:>10.4f} {perf['f1_score']:>10.4f}")

    # 알림 요약
    n_alerts = report.get("total_alerts", 0)
    n_critical = report.get("critical_alerts", 0)
    print(f"\n  🚨 알림: {n_alerts}건 (긴급: {n_critical}건)")

    print("\n" + "═" * 60)
    print("  💡 다음 단계:")
    print("  ─────────────")
    print("  1. python run.py --mode dashboard  →  웹 대시보드 실행")
    print("  2. python run.py --mode detect     →  새 데이터 탐지")
    print("  3. 실제 pcap 파일을 CSV로 변환하여 적용")
    print("═" * 60)


def main():
    parser = argparse.ArgumentParser(
        description="🛡️ Morpheus Mini - NVIDIA Morpheus-Inspired Network Anomaly Detection"
    )
    parser.add_argument(
        "--mode",
        choices=["train", "detect", "demo", "dashboard"],
        default="demo",
        help="실행 모드 (default: demo)",
    )
    parser.add_argument(
        "--samples",
        type=int,
        default=PIPELINE_CONFIG["default_samples"],
        help=f"샘플 수 (default: {PIPELINE_CONFIG['default_samples']})",
    )
    parser.add_argument(
        "--db",
        type=str,
        default=DB_PATH,
        help=f"데이터베이스 경로 (default: {DB_PATH})",
    )

    args = parser.parse_args()

    print(BANNER)

    start_time = time.time()

    if args.mode == "demo":
        run_demo(args.samples, args.db)
    elif args.mode == "train":
        run_train(args.samples, args.db)
    elif args.mode == "detect":
        run_detect(args.samples, args.db)
    elif args.mode == "dashboard":
        run_dashboard()

    elapsed = time.time() - start_time
    print(f"\n⏱️  총 실행 시간: {elapsed:.1f}초")


if __name__ == "__main__":
    main()
