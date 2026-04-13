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

# Scapy는 선택적 임포트 (없어도 나머지 기능은 동작)
try:
    from scapy.all import sniff, conf, IP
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
        self.en3.insert(0, "IP 주소")

        Label(fw_frame, text="포트 번호", font=("Consolas", 9),
              fg="#aaaacc", bg="#16213e").pack()
        self.en1 = Entry(fw_frame, width=20, font=("Consolas", 10),
                         bg="#0f3460", fg="#ffffff", insertbackground="white")
        self.en1.pack(pady=4)
        self.en1.insert(0, "Port")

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
