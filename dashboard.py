"""
dashboard.py - Streamlit 웹 대시보드
=====================================
Morpheus Mini 탐지 결과를 시각화하는 대시보드.
실행: streamlit run dashboard.py
"""

import sys
import os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import streamlit as st
import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
from datetime import datetime

from config import DB_PATH, DASHBOARD_CONFIG, ATTACK_TYPES
from db_manager import DBManager


# ── 페이지 설정 ──
st.set_page_config(
    page_title=DASHBOARD_CONFIG["page_title"],
    page_icon=DASHBOARD_CONFIG["page_icon"],
    layout=DASHBOARD_CONFIG["layout"],
)


def load_data(db_path):
    """DB에서 데이터를 로드합니다."""
    db = DBManager(db_path)
    try:
        db._connect()
        sessions = db.get_recent_sessions(limit=50)
        detections = db.get_detection_results(limit=1000)
        performance = db.get_model_performance(limit=50)
        attack_stats = db.get_attack_stats()
        db.close()
        return sessions, detections, performance, attack_stats
    except Exception as e:
        st.error(f"DB 로드 실패: {e}")
        return [], [], [], []


def main():
    # ── 헤더 ──
    st.title("🛡️ Morpheus Mini - 네트워크 이상탐지 대시보드")
    st.caption("NVIDIA Morpheus-Inspired Network Anomaly Detection AI | by Phoenix")

    # DB 경로 선택
    db_path = st.sidebar.text_input("📁 DB 경로", value=DB_PATH)

    if not os.path.exists(db_path):
        st.warning(f"⚠️ DB 파일이 없습니다: {db_path}")
        st.info("먼저 `python run.py --mode demo`를 실행하여 데이터를 생성하세요.")
        return

    sessions, detections, performance, attack_stats = load_data(db_path)

    # ═══════════════════════════════════════
    # 📊 Overview
    # ═══════════════════════════════════════
    st.header("📊 Overview")

    if sessions:
        latest = sessions[0]
        col1, col2, col3, col4 = st.columns(4)
        col1.metric("총 트래픽", f"{latest.get('total_traffic', 0):,}")
        col2.metric("정상", f"{latest.get('normal_count', 0):,}")
        col3.metric("이상 탐지", f"{latest.get('attack_count', 0):,}")

        total = latest.get('total_traffic', 1)
        attack_count = latest.get('attack_count', 0)
        rate = attack_count / max(total, 1) * 100
        col4.metric("이상 비율", f"{rate:.1f}%")

        # 정상 vs 이상 파이 차트
        fig_pie = px.pie(
            values=[latest.get('normal_count', 0), latest.get('attack_count', 0)],
            names=["정상", "이상"],
            color_discrete_sequence=["#2ecc71", "#e74c3c"],
            title="트래픽 분류 비율",
        )
        st.plotly_chart(fig_pie, use_container_width=True)
    else:
        st.info("스캔 세션 데이터가 없습니다.")

    # ═══════════════════════════════════════
    # 🎯 공격 유형별 분포
    # ═══════════════════════════════════════
    st.header("🎯 공격 유형별 분포")

    if attack_stats:
        df_attacks = pd.DataFrame(attack_stats)
        fig_bar = px.bar(
            df_attacks,
            x="attack_type",
            y="count",
            color="attack_type",
            title="공격 유형별 탐지 건수",
            labels={"attack_type": "공격 유형", "count": "탐지 건수"},
            color_discrete_sequence=px.colors.qualitative.Set2,
        )
        st.plotly_chart(fig_bar, use_container_width=True)

        # 평균 신뢰도
        if "avg_confidence" in df_attacks.columns:
            fig_conf = px.bar(
                df_attacks,
                x="attack_type",
                y="avg_confidence",
                color="attack_type",
                title="공격 유형별 평균 탐지 신뢰도",
                labels={"attack_type": "공격 유형", "avg_confidence": "평균 신뢰도"},
            )
            st.plotly_chart(fig_conf, use_container_width=True)
    else:
        st.info("공격 통계 데이터가 없습니다.")

    # ═══════════════════════════════════════
    # 🤖 모델 성능 비교
    # ═══════════════════════════════════════
    st.header("🤖 모델 성능 비교")

    if performance:
        df_perf = pd.DataFrame(performance)

        # 최신 성능만 (모델별 마지막 기록)
        latest_perf = df_perf.drop_duplicates(subset=["model_name"], keep="first")

        if not latest_perf.empty:
            metrics = ["accuracy", "precision_score", "recall", "f1_score"]
            metric_labels = ["Accuracy", "Precision", "Recall", "F1-Score"]

            fig_radar = go.Figure()
            for _, row in latest_perf.iterrows():
                values = [row.get(m, 0) for m in metrics]
                values.append(values[0])  # 닫기
                fig_radar.add_trace(go.Scatterpolar(
                    r=values,
                    theta=metric_labels + [metric_labels[0]],
                    fill="toself",
                    name=row["model_name"],
                ))

            fig_radar.update_layout(
                polar=dict(radialaxis=dict(visible=True, range=[0, 1])),
                showlegend=True,
                title="모델별 성능 레이더 차트",
            )
            st.plotly_chart(fig_radar, use_container_width=True)

            # 테이블
            st.dataframe(latest_perf[["model_name"] + metrics].rename(columns={
                "model_name": "모델",
                "accuracy": "Accuracy",
                "precision_score": "Precision",
                "recall": "Recall",
                "f1_score": "F1-Score",
            }), use_container_width=True)
    else:
        st.info("모델 성능 데이터가 없습니다.")

    # ═══════════════════════════════════════
    # 📋 탐지 로그
    # ═══════════════════════════════════════
    st.header("📋 최근 탐지 로그")

    if detections:
        df_det = pd.DataFrame(detections)
        st.dataframe(
            df_det[["id", "attack_type", "confidence", "timestamp"]].rename(columns={
                "id": "ID",
                "attack_type": "공격 유형",
                "confidence": "신뢰도",
                "timestamp": "시간",
            }),
            use_container_width=True,
            height=400,
        )
    else:
        st.info("탐지 로그가 없습니다.")

    # ═══════════════════════════════════════
    # 📈 세션 히스토리
    # ═══════════════════════════════════════
    st.header("📈 스캔 세션 히스토리")

    if sessions and len(sessions) > 1:
        df_sessions = pd.DataFrame(sessions)
        fig_timeline = go.Figure()
        fig_timeline.add_trace(go.Scatter(
            x=df_sessions["timestamp"],
            y=df_sessions["attack_count"],
            mode="lines+markers",
            name="이상 탐지",
            line=dict(color="#e74c3c"),
        ))
        fig_timeline.add_trace(go.Scatter(
            x=df_sessions["timestamp"],
            y=df_sessions["normal_count"],
            mode="lines+markers",
            name="정상",
            line=dict(color="#2ecc71"),
        ))
        fig_timeline.update_layout(
            title="스캔 세션별 탐지 추이",
            xaxis_title="시간",
            yaxis_title="건수",
        )
        st.plotly_chart(fig_timeline, use_container_width=True)

    # ── 푸터 ──
    st.markdown("---")
    st.caption("🛡️ Morpheus Mini v2.0 | NVIDIA Morpheus-Inspired | Built by Phoenix")


if __name__ == "__main__":
    main()
