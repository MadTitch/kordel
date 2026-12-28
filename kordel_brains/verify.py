"""작은 모델이 만든 사실과 결론을 새 대화에서 따로 한 번 더 묻는 검사.

4B급 모델은 '중도금'을 물으면 비슷한 '계약금' 문장을 가져와 그럴듯하게 답한다. 답을 만든 대화 안에서 되물으면
자기 답을 편들기 때문에, 앞 대화를 모르는 새 대화에 문장과 주장만 보여 주고 '예/아니요'로 받는다.

문구는 개발용 문장으로 고른 것이다(evidence/judge_wording.txt). 보기를 넣지 않은 문구는 맞는 답까지 거절했다.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Callable, Sequence

from .texts import KO, Texts
from .words import sentence


def heading(anchor: str) -> str:
    m = re.search(r"\((.+)\)\s*$", str(anchor or ""))
    return m.group(1) if m else ""


def cite(name: str, anchor: str, text: str) -> str:
    title, head = Path(name).stem.replace("_", " "), heading(anchor)
    where = title if not head or head.lower() in title.lower() else f"{title} {head}"
    return f"「{where}」 {' '.join(str(text).split())[:400]}"


class ModelVerifier:
    def __init__(self, ask: Callable[[str, str], str], texts: Texts = KO) -> None:
        self.ask = ask  # (지침, 질문) → 모델의 짧은 답
        self.t = texts
        self.checks = 0

    def _yes(self, rule: str, text: str) -> bool:
        self.checks += 1
        return self.ask(rule, text).strip().lower().lstrip("'\"“‘*( ").startswith(("예", "네", "yes"))

    def claim_ok(self, key: str, value: str, name: str, anchor: str, text: str) -> bool:
        where, _, body = cite(name, anchor, text).partition("」 ")
        whole = sentence(value) or len(value) > 0.8 * len(body)  # 값이 문장 통째면 'A는 …합니다이다'가 되어 판정이 흔들린다
        said = (self.t.claim_whole if whole else self.t.claim_part).format(key=key.replace("_", " "), value=value)
        return self._yes(self.t.claim_rule, self.t.claim_line.format(where=f"{where}」", body=body, said=said))

    def row_ok(self, question: str, proof: str) -> bool:
        """표의 한 줄은 문장보다 뜻이 덜 드러난다. '재고 36개'를 '필요한 수 36개'로 읽지 않도록 한 번 더 묻는다."""
        return self._yes(self.t.row_rule, self.t.row_line.format(q=question, proof=proof))

    def answer_ok(self, request: str, evidence: Sequence[str]) -> bool:
        return self._yes(self.t.answer_rule, self.t.answer_line.format(q=request, proof=" ".join(evidence)))
