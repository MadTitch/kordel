"""Kordel 4계층 두뇌 (외부 파이썬 패키지 0개, 표준 라이브러리만 사용).

  Tier 1  apple    macOS 26 내장 온디바이스 모델 (FoundationModels)
  Tier 2  local    이 맥에서 도는 오픈모델 (llama-server / MLX / Ollama)
  Tier 3  cloud    macOS 키체인으로 연결한 공식 클라우드 계정
  Tier 4  cli      이미 설치된 claude / codex 구독 CLI
  Tier 0  offline  모델 없이 도는 검색·레시피·출고·도장
"""

__version__ = "0.3.0-p3"
