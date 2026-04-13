"""
run.py - Morpheus Mini 메인 실행 파일 (통합본)
================================================
NVIDIA Morpheus에서 영감을 받은 네트워크 이상탐지 AI 시스템.
방화벽 패킷 차단 GUI 포함.
"""

import argparse
import sys
import os
import time
from tkinter import *
import tkinter.messagebox as tms
from datetime import datetime
from threading import Thread

# 프로젝트 루트를 path에 추가
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

# Scapy는 선택적 임포트
try:
    from scapy.all import sniff, conf, IP as ScapyIP
    SCAPY_AVAILABLE = True
except ImportError:
    SCAPY_AVAILABLE = False
    print("⚠️  scapy 미설치 - 패킷 스니핑 기능 비활성화")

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


# ──────────────────────────────────────────────
#  방화벽 GUI 클래스
# ──────────────────────────────────────────────

class FirewallGUI:
    """Tkinter 기반 IP 방화벽 + 패킷 스니핑 GUI"""

    def add_firewall_rule(self, rule_name, ip):
        os.system(f'netsh advfirewall firewall add rule name={rule_name} dir=out action=block remoteip={ip}')
        os.system(f'netsh advfirewall firewall add rule name={rule_name} dir=in action=block remoteip={ip}')

    def __init__(self):
        self.root = Tk()
        self.root.title("🛡️ Morpheus Mini - IP 방화벽 프로그램")
        self.root.geometry("640x520")
        self.root.configure(bg="#1a1a2e")

        # ── 타이틀 ──
        Label(
            self.root,
            text="🛡️ Morpheus Mini — 방화벽 제어판",
            font=("Consolas", 14, "bold"),
            fg="#00d4ff",
            bg="#1a1a2e"
        ).pack(pady=(15, 5))

        Label(
            self.root,
            text="NVIDIA Morpheus-Inspired Network Anomaly Detection",
            font=("Consolas", 9),
            fg="#666699",
            bg="#1a1a2e"
        ).pack(pady=(0, 15))

        # ── 방화벽 섹션 ──
        fw_frame = Frame(self.root, bg="#16213e", relief=RIDGE, bd=1)
        fw_frame.pack(fill=X, padx=20, pady=5)

        Label(fw_frame, text="📡 패킷 차단 규칙 생성",
              font=("Consolas", 11, "bold"), fg="#00d4ff", bg="#16213e").pack(pady=(10, 5))
        Label(fw_frame, text="차단할 IP 입력  (예: 192.168.x.x)",
              font=("Consolas", 9), fg="#aaaacc", bg="#16213e").pack()

        self.en3 = Entry(fw_frame, width=20, font=("Consolas", 10),
                         bg="#0f3460", fg="#ffffff", insertbackground="white")
        self.en3.pack(pady=4)

        Label(fw_frame, text="포트 번호", font=("Consolas", 9),
              fg="#aaaacc", bg="#16213e").pack()
        self.en1 = Entry(fw_frame, width=20, font=("Consolas", 10),
                         bg="#0f3460", fg="#ffffff", insertbackground="white")
        self.en1.pack(pady=4)

        Button(
            fw_frame,
            text="🔒 차단 규칙 생성",
            command=self.msgbox,
            font=("Consolas", 10, "bold"),
            bg="#e94560", fg="white",
            activebackground="#c73652", activeforeground="white",
            relief=FLAT, padx=10, pady=6, cursor="hand2"
        ).pack(pady=(8, 12))

        # ── 확장자 추출 섹션 ──
        ext_frame = Frame(self.root, bg="#16213e", relief=RIDGE, bd=1)
        ext_frame.pack(fill=X, padx=20, pady=5)

        Label(ext_frame, text="📁 확장자 추출",
              font=("Consolas", 11, "bold"), fg="#00d4ff", bg="#16213e").pack(pady=(10, 5))
        Label(ext_frame, text="폴더 경로 입력  (예: C:\\Users\\user1\\...)",
              font=("Consolas", 9), fg="#aaaacc", bg="#16213e").pack()

        self.en2 = Entry(ext_frame, width=40, font=("Consolas", 10),
                         bg="#0f3460", fg="#ffffff", insertbackground="white")
        self.en2.pack(pady=4)

        Button(
            ext_frame,
            text="🔍 확인",
            command=self.Button_click2,
            font=("Consolas", 10, "bold"),
            bg="#00b4d8", fg="white",
            activebackground="#0096c7", activeforeground="white",
            relief=FLAT, padx=10, pady=6, cursor="hand2"
        ).pack(pady=(8, 12))

        # ── 상태 표시 ──
        self.status_var = StringVar(value="대기 중...")
        Label(self.root, textvariable=self.status_var,
              font=("Consolas", 9), fg="#44ff88", bg="#1a1a2e").pack(pady=8)

    def sniff_filter(self):
        if not SCAPY_AVAILABLE:
            self.status_var.set("⚠️ scapy 미설치 - 스니핑 불가")
            return
        self.status_var.set("📡 패킷 캡처 중...")
        sniff(filter='tcp', prn=self.inbound_filter,
              count=100, store=False, opened_socket=conf.L3socket())
        sniff(filter='tcp', prn=self.outbound_filter,
              count=40, store=False, opened_socket=conf.L3socket())
        self.status_var.set("✅ 패킷 캡처 완료")

    def Button_click(self):
        en3 = self.en3.get()
        en1 = self.en1.get()
        if not en3 or not en1:
            tms.showwarning("입력 오류", "IP와 포트를 모두 입력하세요.")
            return
        os.system(
            f'netsh advfirewall firewall add rule name=TCP/{en1} '
            f'protocol=TCP dir=in localport={en1} action=block remoteip={en3}'
        )
        os.system(
            f'netsh advfirewall firewall add rule name=TCP/{en1} '
            f'protocol=TCP dir=out localport={en1} action=block remoteip={en3}'
        )
        thr1 = Thread(target=self.sniff_filter, daemon=True)
        thr1.start()

    def msgbox(self):
        port = self.en1.get()
        ip = self.en3.get()
        if not port or not ip:
            tms.showwarning("입력 오류", "IP와 포트를 모두 입력하세요.")
            return
        tms.showinfo(
            "방화벽 패킷 차단 규칙 생성",
            f"{ip}:{port} 패킷 차단 규칙 생성 성공!"
        )
        self.Button_click()

    def Button_click2(self):
        path = self.en2.get()
        if not path or not os.path.isdir(path):
            tms.showwarning("경로 오류", f"유효한 폴더 경로를 입력하세요.\n입력값: {path}")
            return
        tms.showinfo('현재 폴더 경로', f'현재 폴더 경로: {path}')
        ext_list = ['.txt', '.jpg', '.png']
        found = [f for f in os.listdir(path) if any(f.endswith(e) for e in ext_list)]
        if found:
            for f in found:
                tms.showinfo('확장자 파일 발견', f)
        else:
            tms.showinfo('결과', '해당 확장자 파일 없음')

    def inbound_filter(self, packet):
        now = str(datetime.now())[:19]
        if SCAPY_AVAILABLE and ScapyIP in packet and packet[ScapyIP].dst == self.en3.get():
            with open('inbound.txt', 'a') as f:
                f.write(now + '\t' + str(packet.summary()) + '\n')

    def outbound_filter(self, packet):
        now = str(datetime.now())[:19]
        if SCAPY_AVAILABLE and ScapyIP in packet and packet[ScapyIP].src == self.en3.get():
            with open('outbound.txt', 'a') as f:
                f.write(now + '\t' + str(packet.summary()) + '\n')

    def run(self):
        self.root.mainloop()


# ──────────────────────────────────────────────
#  Morpheus Mini 파이프라인 함수들
# ──────────────────────────────────────────────

def run_demo(n_samples, db_path):
    """전체 데모: 데이터 생성 → 학습 → 탐지 → 리포트"""
    print("\n🚀 데모 모드: 전체 파이프라인을 실행합니다\n")

    print("=" * 60)
    print("📦 Step 1: 데이터 생성 및 모델 학습")
    print("=" * 60)

    source = SimulationSource(n_samples=n_samples)
    df = source.process()

    preprocess = PreprocessStage(fit=True)
    processed = preprocess.process(df)

    inference = InferenceStage()
    inference.train_models(processed["features"], processed["labels"])

    print("\n" + "=" * 60)
    print("🔍 Step 2: 탐지 파이프라인 실행")
    print("=" * 60)

    pipeline = Pipeline("MorpheusMini-Detection")
    pipeline.add_stage(SimulationSource(n_samples=n_samples, seed=99))
    pipeline.add_stage(PreprocessStage(fit=False))
    pipeline.add_stage(InferenceStage())
    pipeline.add_stage(PostprocessStage(db_path=db_path))

    result = pipeline.run()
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


def run_streamlit_dashboard():
    """Streamlit 웹 대시보드 실행"""
    print("\n📊 Streamlit 대시보드를 시작합니다...")
    dashboard_path = os.path.join(os.path.dirname(__file__), "dashboard.py")
    os.system(f"streamlit run {dashboard_path}")


def run_firewall_gui():
    """Tkinter 방화벽 GUI 실행"""
    print("\n🔥 방화벽 GUI를 시작합니다...")
    gui = FirewallGUI()
    gui.run()


def print_final_summary(result):
    """최종 결과 요약 출력"""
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

    attack_dist = report.get("attack_distribution", {})
    if attack_dist:
        print("  🎯 공격 유형별 탐지")
        print("  ─────────────")
        for atk_name, count in sorted(attack_dist.items(), key=lambda x: -x[1]):
            bar = "█" * min(int(count / 10), 30)
            print(f"  {atk_name:20s}: {count:5d} {bar}")

    if performance:
        print("\n  🤖 모델 성능 비교")
        print("  ─────────────")
        print(f"  {'모델':20s} {'Accuracy':>10s} {'Precision':>10s} {'Recall':>10s} {'F1':>10s}")
        print(f"  {'─'*60}")
        for name, perf in performance.items():
            print(
                f"  {name:20s} {perf['accuracy']:>10.4f} {perf['precision']:>10.4f} "
                f"{perf['recall']:>10.4f} {perf['f1_score']:>10.4f}"
            )

    n_alerts = report.get("total_alerts", 0)
    n_critical = report.get("critical_alerts", 0)
    print(f"\n  🚨 알림: {n_alerts}건 (긴급: {n_critical}건)")

    print("\n" + "═" * 60)
    print("  💡 다음 단계:")
    print("  ─────────────")
    print("  1. python run.py --mode dashboard   →  Streamlit 웹 대시보드")
    print("  2. python run.py --mode firewall    →  방화벽 GUI")
    print("  3. python run.py --mode detect      →  새 데이터 탐지")
    print("  4. 실제 pcap 파일을 CSV로 변환하여 적용")
    print("═" * 60)


# ──────────────────────────────────────────────
#  진입점
# ──────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(
        description="🛡️ Morpheus Mini - NVIDIA Morpheus-Inspired Network Anomaly Detection"
    )
    parser.add_argument(
        "--mode",
        choices=["train", "detect", "demo", "dashboard", "firewall"],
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
        run_streamlit_dashboard()
    elif args.mode == "firewall":
        run_firewall_gui()

    elapsed = time.time() - start_time
    if args.mode not in ("dashboard", "firewall"):
        print(f"\n⏱️  총 실행 시간: {elapsed:.1f}초")


if __name__ == "__main__":
    main()
