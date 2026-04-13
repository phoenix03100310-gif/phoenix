"""
firewall_gui.py - Morpheus Mini 방화벽 GUI v3.0
================================================
실제 네트워크 패킷을 scapy로 캡처하여 실시간 표시.
Windows + Npcap 환경 필수.

필요 패키지:
  pip install scapy
  Npcap: https://npcap.com (설치 시 "WinPcap API-compatible Mode" 체크)

실행 방법:
  관리자 권한으로 실행 필요 (패킷 캡처 권한)
  python firewall_gui.py
  또는
  python run.py --mode firewall
"""

import os
import sys
import time
import queue
import threading
from datetime import datetime
from collections import defaultdict
import tkinter as tk
from tkinter import ttk, messagebox

# ── scapy 임포트 ──────────────────────────────────────
try:
    from scapy.all import (
        sniff, get_if_list, conf,
        IP, IPv6, TCP, UDP, ICMP, ARP, DNS, Raw
    )
    SCAPY_OK = True
except ImportError:
    SCAPY_OK = False
    print("❌ scapy 미설치: pip install scapy")


# ── Windows 인터페이스 목록 ──────────────────────────
def get_interfaces():
    """사용 가능한 네트워크 인터페이스 목록 반환"""
    if not SCAPY_OK:
        return [("scapy 없음", "scapy 없음")]
    try:
        from scapy.arch.windows import get_windows_if_list
        ifaces = get_windows_if_list()
        result = []
        for iface in ifaces:
            name = iface.get("name") or iface.get("guid", "unknown")
            desc = iface.get("description", "")
            result.append((name, desc))
        return result if result else [("\\Device\\NPF_Loopback", "Loopback")]
    except Exception:
        try:
            return [(i, i) for i in get_if_list()]
        except Exception:
            return [("\\Device\\NPF_Loopback", "Loopback")]


# ── 프로토콜 색상 ────────────────────────────────────
PROTO_COLORS = {
    "TCP":  "#00d4ff",
    "UDP":  "#a29bfe",
    "ICMP": "#ffd32a",
    "ARP":  "#00b894",
    "DNS":  "#fd79a8",
    "IPv6": "#74b9ff",
    "OTHER":"#888888",
}

KNOWN_PORTS = {
    80:    "HTTP",     443:  "HTTPS",   53:   "DNS",
    22:    "SSH",      21:   "FTP",     25:   "SMTP",
    110:   "POP3",     143:  "IMAP",    3389: "RDP",
    8080:  "HTTP-Alt", 3306: "MySQL",   5432: "PgSQL",
    27017: "MongoDB",  6379: "Redis",   8443: "HTTPS-Alt",
    445:   "SMB",      137:  "NetBIOS", 23:   "Telnet",
    69:    "TFTP",     123:  "NTP",     161:  "SNMP",
}


# ── 패킷 파서 ────────────────────────────────────────
def parse_packet(pkt):
    """scapy 패킷 → dict 변환"""
    now = datetime.now().strftime("%H:%M:%S.%f")[:-3]

    info = {
        "time":    now,
        "src_ip":  "—",
        "dst_ip":  "—",
        "proto":   "OTHER",
        "sport":   "—",
        "dport":   "—",
        "size":    len(pkt),
        "service": "—",
        "flags":   "—",
        "alert":   "",
        "_tag":    "OTHER",
        "raw":     pkt.summary(),
    }

    # IP 레이어
    if IP in pkt:
        info["src_ip"] = pkt[IP].src
        info["dst_ip"] = pkt[IP].dst
        info["proto"]  = "IP"
    elif IPv6 in pkt:
        info["src_ip"] = pkt[IPv6].src
        info["dst_ip"] = pkt[IPv6].dst
        info["proto"]  = "IPv6"
        info["_tag"]   = "IPv6"

    # 전송 레이어
    if TCP in pkt:
        info["proto"]  = "TCP"
        info["sport"]  = pkt[TCP].sport
        info["dport"]  = pkt[TCP].dport
        info["_tag"]   = "TCP"

        flags = pkt[TCP].flags
        flag_parts = []
        if flags & 0x02: flag_parts.append("SYN")
        if flags & 0x10: flag_parts.append("ACK")
        if flags & 0x01: flag_parts.append("FIN")
        if flags & 0x04: flag_parts.append("RST")
        if flags & 0x08: flag_parts.append("PSH")
        info["flags"] = " ".join(flag_parts) if flag_parts else "—"

        for port in (pkt[TCP].sport, pkt[TCP].dport):
            if port in KNOWN_PORTS:
                info["service"] = KNOWN_PORTS[port]
                break

    elif UDP in pkt:
        info["proto"]  = "UDP"
        info["sport"]  = pkt[UDP].sport
        info["dport"]  = pkt[UDP].dport
        info["_tag"]   = "UDP"

        for port in (pkt[UDP].sport, pkt[UDP].dport):
            if port in KNOWN_PORTS:
                info["service"] = KNOWN_PORTS[port]
                break

        if DNS in pkt:
            info["proto"]   = "DNS"
            info["_tag"]    = "DNS"
            info["service"] = "DNS"
            try:
                if pkt[DNS].qr == 0 and pkt[DNS].qd:
                    qname = pkt[DNS].qd.qname.decode(errors="replace").rstrip(".")
                    info["flags"] = qname
            except Exception:
                pass

    elif ICMP in pkt:
        info["proto"]  = "ICMP"
        info["_tag"]   = "ICMP"
        icmp_types = {
            0: "Echo Reply", 8: "Echo Req",
            3: "Unreachable", 11: "TTL Exceeded"
        }
        info["service"] = icmp_types.get(pkt[ICMP].type, f"Type {pkt[ICMP].type}")

    elif ARP in pkt:
        info["proto"]   = "ARP"
        info["_tag"]    = "ARP"
        info["src_ip"]  = pkt[ARP].psrc
        info["dst_ip"]  = pkt[ARP].pdst
        info["service"] = "Who has?" if pkt[ARP].op == 1 else "Is at"

    return info


# ── 간이 이상탐지 엔진 ───────────────────────────────
class AnomalyDetector:
    """
    휴리스틱 기반 실시간 이상탐지.
    SYN Flood / ICMP Flood / Port Scan 탐지.
    """
    THRESHOLD_SYN  = 30   # 5초 내 SYN 횟수
    THRESHOLD_ICMP = 50   # 5초 내 ICMP 횟수
    THRESHOLD_PORT = 20   # 5초 내 고유 목적지 포트 수
    WINDOW_SEC     = 5

    def __init__(self):
        self._lock     = threading.Lock()
        self._syn_ts   = defaultdict(list)   # src → [timestamp]
        self._icmp_ts  = defaultdict(list)
        self._port_ts  = defaultdict(list)
        self._port_set = defaultdict(set)    # src → {dport}

    def _purge(self, lst, now):
        return [t for t in lst if now - t < self.WINDOW_SEC]

    def analyze(self, info: dict):
        """이상 유형 문자열 반환. 정상이면 None."""
        now   = time.time()
        src   = info["src_ip"]
        proto = info["proto"]
        flags = info.get("flags", "")
        dport = info.get("dport", "—")

        with self._lock:
            if proto == "TCP" and "SYN" in flags and "ACK" not in flags:
                self._syn_ts[src] = self._purge(self._syn_ts[src], now)
                self._syn_ts[src].append(now)
                if len(self._syn_ts[src]) > self.THRESHOLD_SYN:
                    return "⚠ SYN Flood"

            if proto == "ICMP":
                self._icmp_ts[src] = self._purge(self._icmp_ts[src], now)
                self._icmp_ts[src].append(now)
                if len(self._icmp_ts[src]) > self.THRESHOLD_ICMP:
                    return "⚠ ICMP Flood"

            if proto in ("TCP", "UDP") and dport != "—":
                self._port_ts[src] = self._purge(self._port_ts[src], now)
                self._port_ts[src].append(now)
                if len(self._port_ts[src]) > 2:
                    self._port_set[src].add(dport)
                    if len(self._port_set[src]) > self.THRESHOLD_PORT:
                        return "⚠ Port Scan"

        return None


# ── 메인 GUI ─────────────────────────────────────────
class FirewallGUI:

    MAX_ROWS = 500
    DRAIN_MS = 80

    def __init__(self):
        if not SCAPY_OK:
            print("❌ scapy가 없어서 실행할 수 없습니다.")
            sys.exit(1)

        self.root = tk.Tk()
        self.root.title("🛡️  Morpheus Mini — 실시간 패킷 캡처")
        self.root.geometry("1200x750")
        self.root.configure(bg="#080c14")

        self.pkt_queue   = queue.Queue()
        self.blocked_ips = set()
        self.capturing   = False
        self.cap_thread  = None
        self.detector    = AnomalyDetector()

        self.total_cnt  = 0
        self.proto_cnt  = defaultdict(int)
        self.alert_cnt  = 0
        self.all_pkts   = []

        self.iface_list = get_interfaces()

        self._build_ui()
        self._schedule_drain()

    # ── UI 빌드 ─────────────────────────────────────
    def _build_ui(self):
        hdr = tk.Frame(self.root, bg="#080c14")
        hdr.pack(fill=tk.X, padx=18, pady=(14, 4))

        tk.Label(hdr, text="🛡️  Morpheus Mini  ·  실시간 패킷 캡처",
                 font=("Consolas", 15, "bold"),
                 fg="#00d4ff", bg="#080c14").pack(side=tk.LEFT)

        self.status_lbl = tk.Label(hdr, text="● 대기 중",
                                   font=("Consolas", 10),
                                   fg="#555577", bg="#080c14")
        self.status_lbl.pack(side=tk.RIGHT, padx=8)

        tk.Label(self.root,
                 text="Windows  ·  Npcap  ·  scapy  ·  관리자 권한 필요",
                 font=("Consolas", 8), fg="#333355", bg="#080c14"
                 ).pack(anchor="w", padx=20)

        pane = tk.PanedWindow(self.root, orient=tk.HORIZONTAL,
                              bg="#080c14", sashwidth=5)
        pane.pack(fill=tk.BOTH, expand=True, padx=10, pady=8)

        left  = tk.Frame(pane, bg="#080c14", width=290)
        right = tk.Frame(pane, bg="#080c14")
        pane.add(left,  minsize=270)
        pane.add(right, minsize=600)

        self._build_left(left)
        self._build_right(right)

    # ── 왼쪽 패널 ────────────────────────────────────
    def _build_left(self, p):
        # 인터페이스 선택
        c = self._card(p, "🌐  네트워크 인터페이스")
        tk.Label(c, text="캡처 인터페이스 선택",
                 font=("Consolas", 8), fg="#555577", bg="#111827").pack(anchor="w")

        self.iface_var = tk.StringVar()
        names = [desc or name for name, desc in self.iface_list]
        if names:
            self.iface_var.set(names[0])

        ttk.Combobox(c, textvariable=self.iface_var, values=names,
                     font=("Consolas", 8), state="readonly"
                     ).pack(fill=tk.X, pady=(2, 6))

        tk.Label(c, text="BPF 필터  (예: tcp port 80, udp, icmp)",
                 font=("Consolas", 8), fg="#555577", bg="#111827").pack(anchor="w")
        self.bpf_entry = tk.Entry(c, font=("Consolas", 9),
                                  bg="#0a1628", fg="#ffffff",
                                  insertbackground="white", relief=tk.FLAT)
        self.bpf_entry.pack(fill=tk.X, ipady=4, pady=(2, 8))

        btn_row = tk.Frame(c, bg="#111827")
        btn_row.pack(fill=tk.X)
        self._btn(btn_row, "▶  캡처 시작", self.start_capture, "#00b4d8"
                  ).pack(side=tk.LEFT, expand=True, fill=tk.X, padx=(0, 3))
        self._btn(btn_row, "■  중지", self.stop_capture, "#444466"
                  ).pack(side=tk.LEFT, expand=True, fill=tk.X)

        # 통계
        sc = self._card(p, "📊  실시간 통계")
        self.sv_total   = self._stat(sc, "총 패킷",    "#ffffff")
        self.sv_tcp     = self._stat(sc, "TCP",        PROTO_COLORS["TCP"])
        self.sv_udp     = self._stat(sc, "UDP",        PROTO_COLORS["UDP"])
        self.sv_icmp    = self._stat(sc, "ICMP",       PROTO_COLORS["ICMP"])
        self.sv_dns     = self._stat(sc, "DNS",        PROTO_COLORS["DNS"])
        self.sv_arp     = self._stat(sc, "ARP",        PROTO_COLORS["ARP"])
        self.sv_other   = self._stat(sc, "기타",       PROTO_COLORS["OTHER"])
        ttk.Separator(sc, orient="horizontal").pack(fill=tk.X, pady=4)
        self.sv_alert   = self._stat(sc, "⚠ 이상탐지", "#ff6b6b")
        self.sv_blocked = self._stat(sc, "🚫 차단 IP",  "#00d4ff")

        # IP 차단
        fc = self._card(p, "🔒  IP 차단 규칙")
        tk.Label(fc, text="차단할 IP 주소",
                 font=("Consolas", 8), fg="#555577", bg="#111827").pack(anchor="w")
        self.block_ip_entry = tk.Entry(fc, font=("Consolas", 9),
                                       bg="#0a1628", fg="#fff",
                                       insertbackground="white", relief=tk.FLAT)
        self.block_ip_entry.pack(fill=tk.X, ipady=4, pady=(2, 4))

        brow = tk.Frame(fc, bg="#111827")
        brow.pack(fill=tk.X)
        self._btn(brow, "🔒 차단", self.add_block,    "#e94560"
                  ).pack(side=tk.LEFT, expand=True, fill=tk.X, padx=(0, 3))
        self._btn(brow, "🗑 해제",  self.remove_block, "#444466"
                  ).pack(side=tk.LEFT, expand=True, fill=tk.X)

        self.block_lb = tk.Listbox(fc, font=("Consolas", 9),
                                   bg="#0a1628", fg="#ff6b6b",
                                   selectbackground="#e94560",
                                   height=5, relief=tk.FLAT)
        self.block_lb.pack(fill=tk.X, pady=(6, 0))

        # 필터
        fic = self._card(p, "🔍  패킷 필터")
        self.filter_var = tk.StringVar(value="ALL")
        row = tk.Frame(fic, bg="#111827")
        row.pack(fill=tk.X)
        for label, val in [("전체","ALL"),("TCP","TCP"),("UDP","UDP"),
                            ("ICMP","ICMP"),("DNS","DNS"),("⚠이상","ALERT")]:
            tk.Radiobutton(row, text=label, variable=self.filter_var, value=val,
                           command=self._apply_filter,
                           font=("Consolas", 8), fg="#aaaacc", bg="#111827",
                           selectcolor="#111827",
                           activebackground="#111827").pack(side=tk.LEFT, padx=2)

    # ── 오른쪽 패널 (테이블) ─────────────────────────
    def _build_right(self, p):
        top = tk.Frame(p, bg="#080c14")
        top.pack(fill=tk.X, pady=(4, 4))

        tk.Label(top, text="실시간 패킷 스트림",
                 font=("Consolas", 11, "bold"),
                 fg="#ccccee", bg="#080c14").pack(side=tk.LEFT)

        self._btn(top, "🗑  로그 초기화", self._clear, "#222244").pack(side=tk.RIGHT)

        cols = ("time","src_ip","dst_ip","proto",
                "sport","dport","size","service","flags","alert")
        heads = {
            "time":    "시간",      "src_ip":  "출발지 IP",
            "dst_ip":  "목적지 IP", "proto":   "프로토콜",
            "sport":   "출발포트",  "dport":   "목적포트",
            "size":    "크기",      "service": "서비스",
            "flags":   "플래그/정보","alert":  "이상탐지",
        }
        widths = {
            "time":80, "src_ip":115, "dst_ip":115, "proto":60,
            "sport":60,"dport":60,   "size":55,    "service":75,
            "flags":115,"alert":100,
        }

        style = ttk.Style()
        style.theme_use("clam")
        style.configure("Pkt.Treeview",
                        background="#0a1220", foreground="#ccccee",
                        rowheight=22, fieldbackground="#0a1220",
                        font=("Consolas", 9))
        style.configure("Pkt.Treeview.Heading",
                        background="#111827", foreground="#00d4ff",
                        font=("Consolas", 9, "bold"), relief="flat")
        style.map("Pkt.Treeview",
                  background=[("selected","#1a3a5c")],
                  foreground=[("selected","#ffffff")])

        tf = tk.Frame(p, bg="#0a1220")
        tf.pack(fill=tk.BOTH, expand=True)

        self.tree = ttk.Treeview(tf, columns=cols, show="headings",
                                 style="Pkt.Treeview")
        for col in cols:
            self.tree.heading(col, text=heads[col],
                              command=lambda c=col: self._sort_by(c))
            self.tree.column(col, width=widths[col], anchor="center")

        for proto, color in PROTO_COLORS.items():
            self.tree.tag_configure(proto, foreground=color)
        self.tree.tag_configure("ALERT",   foreground="#ff4757", background="#1a0a0a")
        self.tree.tag_configure("BLOCKED", foreground="#555577", background="#0a0a12")

        vsb = ttk.Scrollbar(tf, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=vsb.set)
        vsb.pack(side=tk.RIGHT, fill=tk.Y)
        self.tree.pack(fill=tk.BOTH, expand=True)

        self.tree.bind("<Double-1>", self._on_double_click)

        self.ctx_menu = tk.Menu(self.root, tearoff=0,
                                bg="#111827", fg="#ccccee",
                                activebackground="#1a3a5c",
                                font=("Consolas", 9))
        self.ctx_menu.add_command(label="🔒  출발지 IP 차단", command=self._ctx_block_src)
        self.ctx_menu.add_command(label="🔒  목적지 IP 차단", command=self._ctx_block_dst)
        self.ctx_menu.add_separator()
        self.ctx_menu.add_command(label="📋  패킷 정보 복사", command=self._ctx_copy)
        self.tree.bind("<Button-3>", self._show_ctx_menu)

        self.statusbar = tk.Label(p,
                                  text="캡처 시작 버튼을 누르면 실제 패킷이 실시간으로 표시됩니다.",
                                  font=("Consolas", 8), fg="#333355", bg="#080c14",
                                  anchor="w")
        self.statusbar.pack(fill=tk.X, pady=(4, 0))

    # ── 캡처 ────────────────────────────────────────
    def start_capture(self):
        if self.capturing:
            return

        selected_desc = self.iface_var.get()
        iface_name = None
        for name, desc in self.iface_list:
            if (desc or name) == selected_desc:
                iface_name = name
                break
        if not iface_name:
            iface_name = selected_desc

        bpf = self.bpf_entry.get().strip() or None

        self.capturing = True
        self.status_lbl.config(text="● 캡처 중", fg="#00b894")

        self.cap_thread = threading.Thread(
            target=self._capture_loop,
            args=(iface_name, bpf),
            daemon=True
        )
        self.cap_thread.start()

    def _capture_loop(self, iface, bpf):
        try:
            sniff(
                iface=iface,
                filter=bpf,
                prn=self._on_packet,
                store=False,
                stop_filter=lambda _: not self.capturing,
            )
        except Exception as e:
            self.pkt_queue.put({"_error": str(e)})

    def _on_packet(self, pkt):
        """캡처 콜백 — 파싱 후 큐에 넣기"""
        try:
            info = parse_packet(pkt)
            if (info["src_ip"] in self.blocked_ips or
                    info["dst_ip"] in self.blocked_ips):
                info["alert"] = "🚫 BLOCKED"
                info["_tag"]  = "BLOCKED"
            else:
                alert = self.detector.analyze(info)
                info["alert"] = alert or ""
                if alert:
                    info["_tag"] = "ALERT"
            self.pkt_queue.put(info)
        except Exception:
            pass

    def stop_capture(self):
        self.capturing = False
        self.status_lbl.config(text="● 중지됨", fg="#ff6b6b")

    # ── 큐 드레인 ────────────────────────────────────
    def _schedule_drain(self):
        self._drain()
        self.root.after(self.DRAIN_MS, self._schedule_drain)

    def _drain(self):
        batch = []
        try:
            while True:
                batch.append(self.pkt_queue.get_nowait())
        except queue.Empty:
            pass

        if not batch:
            return

        for info in batch:
            if "_error" in info:
                self.statusbar.config(
                    text=f"❌ 캡처 오류: {info['_error']}  "
                         "(관리자 권한 및 Npcap 설치 확인)",
                    fg="#ff4757"
                )
                self.capturing = False
                self.status_lbl.config(text="● 오류", fg="#ff4757")
                continue
            self.all_pkts.append(info)
            self.total_cnt += 1
            self.proto_cnt[info["proto"]] += 1
            if info.get("alert", "").startswith("⚠"):
                self.alert_cnt += 1

        self._insert_rows(batch)
        self._update_stats()

        last = next((i for i in reversed(batch) if "_error" not in i), None)
        if last:
            self.statusbar.config(
                text=f"최신: {last['src_ip']} → {last['dst_ip']}  "
                     f"[{last['proto']}]  {last['service']}  {last['time']}",
                fg="#333355"
            )

    def _insert_rows(self, packets):
        filt = self.filter_var.get()
        for info in packets:
            if "_error" in info:
                continue
            if filt == "TCP"   and info["proto"] != "TCP":   continue
            if filt == "UDP"   and info["proto"] != "UDP":   continue
            if filt == "ICMP"  and info["proto"] != "ICMP":  continue
            if filt == "DNS"   and info["proto"] != "DNS":   continue
            if filt == "ALERT" and not info.get("alert","").startswith("⚠"):
                continue

            tag = info.get("_tag", info["proto"])
            self.tree.insert("", 0, values=(
                info["time"],
                info["src_ip"],  info["dst_ip"],
                info["proto"],
                info["sport"],   info["dport"],
                f"{info['size']}B",
                info["service"], info.get("flags","—"),
                info.get("alert",""),
            ), tags=(tag,))

        children = self.tree.get_children()
        if len(children) > self.MAX_ROWS:
            for old in children[self.MAX_ROWS:]:
                self.tree.delete(old)

    def _update_stats(self):
        self.sv_total.set(f"{self.total_cnt:,}")
        self.sv_tcp.set(f"{self.proto_cnt['TCP']:,}")
        self.sv_udp.set(f"{self.proto_cnt['UDP']:,}")
        self.sv_icmp.set(f"{self.proto_cnt['ICMP']:,}")
        self.sv_dns.set(f"{self.proto_cnt['DNS']:,}")
        self.sv_arp.set(f"{self.proto_cnt['ARP']:,}")
        other = self.total_cnt - sum(
            self.proto_cnt[p] for p in ("TCP","UDP","ICMP","DNS","ARP"))
        self.sv_other.set(f"{max(other, 0):,}")
        self.sv_alert.set(f"{self.alert_cnt:,}")
        self.sv_blocked.set(f"{len(self.blocked_ips)}")

    # ── 필터 / 정렬 ──────────────────────────────────
    def _apply_filter(self):
        for item in self.tree.get_children():
            self.tree.delete(item)
        self._insert_rows(self.all_pkts[-self.MAX_ROWS:])

    def _sort_by(self, col):
        items = [(self.tree.set(iid, col), iid)
                 for iid in self.tree.get_children()]
        items.sort(key=lambda x: x[0])
        for idx, (_, iid) in enumerate(items):
            self.tree.move(iid, "", idx)

    # ── 차단 규칙 ────────────────────────────────────
    def add_block(self):
        ip = self.block_ip_entry.get().strip()
        if not ip:
            messagebox.showwarning("입력 오류", "차단할 IP를 입력하세요.")
            return
        self.blocked_ips.add(ip)
        self.block_lb.insert(tk.END, ip)
        os.system(
            f'netsh advfirewall firewall add rule name="Morpheus_Block_{ip}" '
            f'dir=in action=block remoteip={ip} 2>nul'
        )
        os.system(
            f'netsh advfirewall firewall add rule name="Morpheus_Block_{ip}" '
            f'dir=out action=block remoteip={ip} 2>nul'
        )
        messagebox.showinfo("차단 완료",
                            f"✅  {ip} 차단 규칙 생성\nWindows 방화벽에 규칙 추가 완료.")

    def remove_block(self):
        sel = self.block_lb.curselection()
        if not sel:
            messagebox.showinfo("선택 없음", "해제할 IP를 선택하세요.")
            return
        ip = self.block_lb.get(sel[0])
        self.blocked_ips.discard(ip)
        self.block_lb.delete(sel[0])
        os.system(
            f'netsh advfirewall firewall delete rule name="Morpheus_Block_{ip}" 2>nul'
        )
        messagebox.showinfo("해제 완료", f"{ip} 차단 해제")

    # ── 컨텍스트 메뉴 ────────────────────────────────
    def _show_ctx_menu(self, event):
        row = self.tree.identify_row(event.y)
        if row:
            self.tree.selection_set(row)
            self.ctx_menu.post(event.x_root, event.y_root)

    def _selected_vals(self):
        sel = self.tree.selection()
        return self.tree.item(sel[0], "values") if sel else None

    def _ctx_block_src(self):
        vals = self._selected_vals()
        if vals:
            self.block_ip_entry.delete(0, tk.END)
            self.block_ip_entry.insert(0, vals[1])
            self.add_block()

    def _ctx_block_dst(self):
        vals = self._selected_vals()
        if vals:
            self.block_ip_entry.delete(0, tk.END)
            self.block_ip_entry.insert(0, vals[2])
            self.add_block()

    def _ctx_copy(self):
        vals = self._selected_vals()
        if vals:
            self.root.clipboard_clear()
            self.root.clipboard_append("  ".join(str(v) for v in vals))

    def _on_double_click(self, event):
        vals = self._selected_vals()
        if not vals:
            return
        src = vals[1]
        if messagebox.askyesno("IP 차단", f"출발지 IP  {src}  를 즉시 차단하시겠습니까?"):
            self.blocked_ips.add(src)
            self.block_lb.insert(tk.END, src)
            os.system(
                f'netsh advfirewall firewall add rule name="Morpheus_Block_{src}" '
                f'dir=in action=block remoteip={src} 2>nul'
            )

    # ── 초기화 ──────────────────────────────────────
    def _clear(self):
        for item in self.tree.get_children():
            self.tree.delete(item)
        self.all_pkts.clear()
        self.total_cnt = 0
        self.proto_cnt.clear()
        self.alert_cnt = 0
        self._update_stats()

    # ── 위젯 헬퍼 ────────────────────────────────────
    def _card(self, parent, title):
        outer = tk.Frame(parent, bg="#111827")
        outer.pack(fill=tk.X, padx=6, pady=4)
        tk.Label(outer, text=title, font=("Consolas", 9, "bold"),
                 fg="#00d4ff", bg="#111827").pack(anchor="w", padx=10, pady=(7,3))
        inner = tk.Frame(outer, bg="#111827")
        inner.pack(fill=tk.X, padx=10, pady=(0,8))
        return inner

    def _btn(self, parent, text, cmd, color):
        return tk.Button(parent, text=text, command=cmd,
                         font=("Consolas", 9, "bold"),
                         bg=color, fg="white",
                         activebackground=color, activeforeground="white",
                         relief=tk.FLAT, padx=8, pady=5, cursor="hand2")

    def _stat(self, parent, label, color):
        row = tk.Frame(parent, bg="#111827")
        row.pack(fill=tk.X, pady=1)
        tk.Label(row, text=label, font=("Consolas", 8),
                 fg="#555577", bg="#111827", width=10, anchor="w").pack(side=tk.LEFT)
        var = tk.StringVar(value="0")
        tk.Label(row, textvariable=var, font=("Consolas", 9, "bold"),
                 fg=color, bg="#111827").pack(side=tk.RIGHT)
        return var

    def run(self):
        self.root.mainloop()


# ── 단독 실행 ─────────────────────────────────────────
if __name__ == "__main__":
    print("""
 ╔══════════════════════════════════════════════════╗
 ║   🛡️  Morpheus Mini — 실시간 패킷 캡처 GUI       ║
 ║                                                  ║
 ║   ⚠️  실행 전 확인사항:                          ║
 ║   1. 관리자 권한으로 실행 (우클릭 → 관리자)      ║
 ║   2. Npcap 설치: https://npcap.com               ║
 ║      ☑ "WinPcap API-compatible Mode" 체크 필수   ║
 ║   3. pip install scapy                           ║
 ╚══════════════════════════════════════════════════╝
""")
    app = FirewallGUI()
    app.run()
