# firewall_gui_v4.py
import os
import sys
import time
import json
import queue
import threading
from datetime import datetime
from collections import defaultdict, deque

import tkinter as tk
from tkinter import ttk, messagebox

# ── scapy ─────────────────────
try:
    from scapy.all import sniff, IP, IPv6, TCP, UDP, ICMP, ARP, DNS
    SCAPY_OK = True
except:
    SCAPY_OK = False

# ── Kafka ─────────────────────
try:
    from kafka import KafkaProducer
    KAFKA_OK = True
except:
    KAFKA_OK = False


# ── 포트 정의 ─────────────────
KNOWN_PORTS = {
    80:"HTTP",443:"HTTPS",53:"DNS",22:"SSH",21:"FTP",
    3389:"RDP",3306:"MySQL"
}


# ── 패킷 파서 ─────────────────
def parse_packet(pkt):
    now = datetime.now().strftime("%H:%M:%S.%f")[:-3]

    info = {
        "time": now,
        "src_ip": "—",
        "dst_ip": "—",
        "proto": "OTHER",
        "sport": "—",
        "dport": "—",
        "size": len(pkt),
        "service": "—",
        "flags": "—",
        "alert": "",
        "_tag": "OTHER"
    }

    if IP in pkt:
        info["src_ip"] = pkt[IP].src
        info["dst_ip"] = pkt[IP].dst

    if TCP in pkt:
        info["proto"] = "TCP"
        info["sport"] = pkt[TCP].sport
        info["dport"] = pkt[TCP].dport

        flags = pkt[TCP].flags
        f = []
        if flags & 0x02: f.append("SYN")
        if flags & 0x10: f.append("ACK")
        info["flags"] = " ".join(f)

    elif UDP in pkt:
        info["proto"] = "UDP"
        info["sport"] = pkt[UDP].sport
        info["dport"] = pkt[UDP].dport

    elif ICMP in pkt:
        info["proto"] = "ICMP"

    elif ARP in pkt:
        info["proto"] = "ARP"

    if info["dport"] in KNOWN_PORTS:
        info["service"] = KNOWN_PORTS[info["dport"]]

    return info


# ── 휴리스틱 탐지 ─────────────
class BasicDetector:
    def __init__(self):
        self.syn = defaultdict(list)

    def analyze(self, info):
        if info["proto"] == "TCP" and "SYN" in info["flags"]:
            now = time.time()
            lst = self.syn[info["src_ip"]]
            lst.append(now)
            lst[:] = [t for t in lst if now - t < 5]

            if len(lst) > 30:
                return "⚠ SYN Flood"

        return None


# ── AI 탐지 ───────────────────
class AIAnomalyDetector:
    def __init__(self):
        self.history = defaultdict(lambda: deque(maxlen=100))

    def analyze(self, info):
        src = info["src_ip"]
        now = time.time()

        hist = self.history[src]
        hist.append(now)

        if len(hist) > 10:
            duration = hist[-1] - hist[0]
            if duration == 0:
                return None

            pps = len(hist) / duration

            if pps > 50:
                return f"🔥 AI Flood ({pps:.1f}/s)"

        return None


# ── GUI ───────────────────────
class FirewallGUI:

    def __init__(self):
        if not SCAPY_OK:
            print("scapy 필요")
            sys.exit(1)

        self.root = tk.Tk()
        self.root.title("Morpheus v4")

        self.tree = ttk.Treeview(self.root,
            columns=("time","src","dst","proto","alert"),
            show="headings")

        for c in self.tree["columns"]:
            self.tree.heading(c, text=c)

        self.tree.pack(fill=tk.BOTH, expand=True)

        self.queue = queue.Queue()

        self.detector = BasicDetector()
        self.ai = AIAnomalyDetector()

        self.blocked = set()

        # Kafka
        self.kafka = None
        if KAFKA_OK:
            try:
                self.kafka = KafkaProducer(
                    bootstrap_servers="localhost:9092",
                    value_serializer=lambda v: json.dumps(v).encode()
                )
                print("Kafka 연결 OK")
            except:
                pass

        btn = tk.Button(self.root, text="START", command=self.start)
        btn.pack()

        self.root.after(100, self.update_ui)

    # ── 자동 차단 ─────────────
    def auto_block(self, ip, reason):
        if ip in self.blocked:
            return

        print("AUTO BLOCK:", ip, reason)
        self.blocked.add(ip)

        os.system(f'netsh advfirewall firewall add rule name="AUTO_{ip}" dir=in action=block remoteip={ip} 2>nul')

    # ── 패킷 처리 ─────────────
    def handle(self, pkt):
        info = parse_packet(pkt)

        if info["src_ip"] in self.blocked:
            info["alert"] = "BLOCKED"
        else:
            a1 = self.detector.analyze(info)
            a2 = self.ai.analyze(info)

            alert = a1 or a2
            info["alert"] = alert or ""

            if alert and "Flood" in alert:
                self.auto_block(info["src_ip"], alert)

        # Kafka 전송
        if self.kafka:
            try:
                self.kafka.send("packets", info)
            except:
                pass

        self.queue.put(info)

    # ── 캡처 ────────────────
    def start(self):
        threading.Thread(target=self.sniff_thread, daemon=True).start()

    def sniff_thread(self):
        sniff(prn=self.handle, store=False)

    # ── UI 업데이트 ─────────
    def update_ui(self):
        try:
            while True:
                info = self.queue.get_nowait()
                self.tree.insert("", 0, values=(
                    info["time"],
                    info["src_ip"],
                    info["dst_ip"],
                    info["proto"],
                    info["alert"]
                ))
        except:
            pass

        self.root.after(100, self.update_ui)

    def run(self):
        self.root.mainloop()


# ── 실행 ─────────────────────
if __name__ == "__main__":
    app = FirewallGUI()
    app.run()
