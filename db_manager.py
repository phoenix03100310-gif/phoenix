"""
db_manager.py - SQLite 데이터베이스 관리자
==========================================
탐지 결과, 스캔 세션, 모델 성능을 SQLite에 저장합니다.
기존 security_ai.db 스키마와 호환됩니다.
"""

import sqlite3
import os
from datetime import datetime


class DBManager:
    """SQLite 데이터베이스 관리자"""

    def __init__(self, db_path):
        self.db_path = db_path
        self.conn = None

    def _connect(self):
        """DB 연결"""
        if self.conn is None:
            os.makedirs(os.path.dirname(self.db_path), exist_ok=True) if os.path.dirname(self.db_path) else None
            self.conn = sqlite3.connect(self.db_path)
            self.conn.row_factory = sqlite3.Row
        return self.conn

    def init_db(self):
        """테이블을 생성합니다 (없으면)."""
        conn = self._connect()
        cursor = conn.cursor()

        # 트래픽 로그 테이블
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS traffic_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                bytes_sent REAL,
                bytes_received REAL,
                packets INTEGER,
                duration REAL,
                src_port INTEGER,
                dst_port INTEGER,
                unique_dst_ips INTEGER,
                failed_connections INTEGER,
                actual_type TEXT,
                is_attack INTEGER
            )
        """)

        # 스캔 세션 테이블
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS scan_sessions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                total_traffic INTEGER,
                normal_count INTEGER,
                attack_count INTEGER,
                iso_accuracy REAL,
                rf_accuracy REAL,
                attacks_detected TEXT
            )
        """)

        # 탐지 결과 테이블
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS detection_results (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                session_id INTEGER,
                sample_index INTEGER,
                attack_type TEXT,
                confidence REAL,
                timestamp TEXT,
                FOREIGN KEY (session_id) REFERENCES scan_sessions(id)
            )
        """)

        # 모델 성능 테이블
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS model_performance (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                model_name TEXT,
                accuracy REAL,
                precision_score REAL,
                recall REAL,
                f1_score REAL,
                timestamp TEXT
            )
        """)

        conn.commit()

    def save_scan_session(self, total_traffic, normal_count, anomaly_count, timestamp=None):
        """스캔 세션을 저장하고 session_id를 반환합니다."""
        conn = self._connect()
        cursor = conn.cursor()
        ts = timestamp or datetime.now().strftime("%Y-%m-%d %H:%M:%S")

        cursor.execute("""
            INSERT INTO scan_sessions (timestamp, total_traffic, normal_count, attack_count)
            VALUES (?, ?, ?, ?)
        """, (ts, total_traffic, normal_count, anomaly_count))
        conn.commit()
        return cursor.lastrowid

    def save_detection_result(self, session_id, sample_index, attack_type, confidence, timestamp=None):
        """개별 탐지 결과를 저장합니다."""
        conn = self._connect()
        cursor = conn.cursor()
        ts = timestamp or datetime.now().strftime("%Y-%m-%d %H:%M:%S")

        cursor.execute("""
            INSERT INTO detection_results (session_id, sample_index, attack_type, confidence, timestamp)
            VALUES (?, ?, ?, ?, ?)
        """, (session_id, sample_index, attack_type, confidence, ts))
        conn.commit()

    def save_model_performance(self, model_name, accuracy, precision, recall, f1_score, timestamp=None):
        """모델 성능 기록을 저장합니다."""
        conn = self._connect()
        cursor = conn.cursor()
        ts = timestamp or datetime.now().strftime("%Y-%m-%d %H:%M:%S")

        cursor.execute("""
            INSERT INTO model_performance (model_name, accuracy, precision_score, recall, f1_score, timestamp)
            VALUES (?, ?, ?, ?, ?, ?)
        """, (model_name, accuracy, precision, recall, f1_score, ts))
        conn.commit()

    def save_traffic_logs(self, df, timestamp=None):
        """트래픽 로그를 벌크 저장합니다."""
        conn = self._connect()
        cursor = conn.cursor()
        ts = timestamp or datetime.now().strftime("%Y-%m-%d %H:%M:%S")

        from config import ATTACK_TYPES
        rows = []
        for _, row in df.iterrows():
            label = int(row.get("label", 0))
            actual_type = ATTACK_TYPES.get(label, "unknown")
            is_attack = 0 if label == 0 else 1
            rows.append((
                ts,
                float(row.get("bytes_sent", 0)),
                float(row.get("bytes_received", 0)),
                int(row.get("packets", 0)),
                float(row.get("duration", 0)),
                int(row.get("src_port", 0)),
                int(row.get("dst_port", 0)),
                int(row.get("unique_dst_ips", 0)),
                int(row.get("failed_connections", 0)),
                actual_type,
                is_attack,
            ))

        cursor.executemany("""
            INSERT INTO traffic_logs
            (timestamp, bytes_sent, bytes_received, packets, duration,
             src_port, dst_port, unique_dst_ips, failed_connections, actual_type, is_attack)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, rows)
        conn.commit()

    def get_recent_sessions(self, limit=10):
        """최근 스캔 세션을 조회합니다."""
        conn = self._connect()
        cursor = conn.cursor()
        cursor.execute("""
            SELECT * FROM scan_sessions ORDER BY id DESC LIMIT ?
        """, (limit,))
        return [dict(row) for row in cursor.fetchall()]

    def get_model_performance(self, limit=20):
        """최근 모델 성능을 조회합니다."""
        conn = self._connect()
        cursor = conn.cursor()
        cursor.execute("""
            SELECT * FROM model_performance ORDER BY id DESC LIMIT ?
        """, (limit,))
        return [dict(row) for row in cursor.fetchall()]

    def get_detection_results(self, session_id=None, limit=100):
        """탐지 결과를 조회합니다."""
        conn = self._connect()
        cursor = conn.cursor()
        if session_id:
            cursor.execute("""
                SELECT * FROM detection_results WHERE session_id = ? ORDER BY id DESC LIMIT ?
            """, (session_id, limit))
        else:
            cursor.execute("""
                SELECT * FROM detection_results ORDER BY id DESC LIMIT ?
            """, (limit,))
        return [dict(row) for row in cursor.fetchall()]

    def get_attack_stats(self):
        """공격 유형별 통계를 조회합니다."""
        conn = self._connect()
        cursor = conn.cursor()
        cursor.execute("""
            SELECT attack_type, COUNT(*) as count, AVG(confidence) as avg_confidence
            FROM detection_results
            GROUP BY attack_type
            ORDER BY count DESC
        """)
        return [dict(row) for row in cursor.fetchall()]

    def close(self):
        """DB 연결을 닫습니다."""
        if self.conn:
            self.conn.close()
            self.conn = None
