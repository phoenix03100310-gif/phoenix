"""
pipeline.py - Morpheus 스타일 파이프라인 엔진
=============================================
NVIDIA Morpheus의 스테이지 기반 파이프라인 아키텍처를 참고하여
Source → Preprocess → Inference → Postprocess 순서로
데이터를 처리하는 파이프라인을 구현합니다.
"""

import time
from typing import Any, List


class Stage:
    """
    파이프라인 스테이지 기본 클래스.
    모든 스테이지는 이 클래스를 상속하고 process() 메서드를 구현합니다.
    """

    def __init__(self, name="Stage"):
        self.name = name
        self._elapsed = 0.0

    def process(self, data: Any) -> Any:
        """
        데이터를 처리하고 다음 스테이지로 전달할 결과를 반환합니다.

        Args:
            data: 이전 스테이지에서 전달된 데이터

        Returns:
            처리된 데이터
        """
        raise NotImplementedError("각 스테이지는 process()를 구현해야 합니다.")

    @property
    def elapsed(self):
        return self._elapsed

    def __repr__(self):
        return f"<{self.__class__.__name__}: {self.name}>"


class Pipeline:
    """
    Morpheus 스타일 파이프라인 엔진.
    스테이지를 순차적으로 연결하여 데이터를 처리합니다.

    사용 예시:
        pipeline = Pipeline("detection")
        pipeline.add_stage(SourceStage())
        pipeline.add_stage(PreprocessStage())
        pipeline.add_stage(InferenceStage())
        pipeline.add_stage(PostprocessStage())
        result = pipeline.run(initial_data)
    """

    def __init__(self, name="MorpheusMiniPipeline"):
        self.name = name
        self.stages: List[Stage] = []
        self._total_elapsed = 0.0

    def add_stage(self, stage: Stage) -> "Pipeline":
        """
        파이프라인에 스테이지를 추가합니다.

        Args:
            stage: 추가할 스테이지

        Returns:
            self (체이닝 지원)
        """
        self.stages.append(stage)
        return self

    def run(self, data: Any = None) -> Any:
        """
        파이프라인을 실행합니다. 모든 스테이지를 순차적으로 처리합니다.

        Args:
            data: 초기 입력 데이터

        Returns:
            최종 처리 결과
        """
        if not self.stages:
            raise ValueError("❌ 파이프라인에 스테이지가 없습니다!")

        print(f"\n{'='*60}")
        print(f"🚀 파이프라인 '{self.name}' 실행 시작")
        print(f"   스테이지 수: {len(self.stages)}")
        print(f"{'='*60}")

        pipeline_start = time.time()
        result = data

        for i, stage in enumerate(self.stages, 1):
            print(f"\n{'─'*50}")
            print(f"  📌 [{i}/{len(self.stages)}] {stage.name} 실행 중...")
            print(f"{'─'*50}")

            stage_start = time.time()
            try:
                result = stage.process(result)
                stage._elapsed = time.time() - stage_start
                print(f"  ✅ {stage.name} 완료 ({stage._elapsed:.2f}초)")
            except Exception as e:
                stage._elapsed = time.time() - stage_start
                print(f"  ❌ {stage.name} 실패: {e}")
                raise

        self._total_elapsed = time.time() - pipeline_start

        print(f"\n{'='*60}")
        print(f"🏁 파이프라인 완료! 총 소요시간: {self._total_elapsed:.2f}초")
        self._print_summary()
        print(f"{'='*60}\n")

        return result

    def _print_summary(self):
        """파이프라인 실행 요약을 출력합니다."""
        print(f"\n  📊 스테이지별 소요시간:")
        for stage in self.stages:
            bar_len = int(stage.elapsed / max(self._total_elapsed, 0.001) * 30)
            bar = "█" * bar_len + "░" * (30 - bar_len)
            print(f"     {stage.name:20s} │{bar}│ {stage.elapsed:.2f}s")

    @property
    def total_elapsed(self):
        return self._total_elapsed

    def __repr__(self):
        stage_names = " → ".join(s.name for s in self.stages)
        return f"<Pipeline '{self.name}': {stage_names}>"
