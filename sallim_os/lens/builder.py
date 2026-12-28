"""12-연산 반응형 렌즈 HTML 빌더 및 학생용 비가시성(Non-interference) 변환기."""

from __future__ import annotations

import base64
import copy
import hashlib
import json
import re
from pathlib import Path
from typing import Any

RUNTIME_PATH = Path(__file__).resolve().parent / "runtime.js"

LENS_CSS = (
    "*{box-sizing:border-box}body{margin:0;background:#f7f6f2;color:#1e1d1a;"
    "font:15px/1.6 -apple-system,'Apple SD Gothic Neo','Noto Sans KR',sans-serif}"
    "#app{max-width:740px;margin:0 auto;padding:18px 16px 40px}"
    "h2{font-size:18px;margin:0 0 10px}.line{margin:0 0 14px;padding:10px 14px;background:#fff;"
    "border:1px solid #d9d6cd;border-radius:10px;font-weight:600}"
    ".sheet{display:flex;flex-wrap:wrap;gap:8px;margin:0 0 14px}"
    ".sheet div{flex:1 1 160px;background:#fff;border:1px solid #d9d6cd;border-radius:10px;padding:8px 12px}"
    "dt{font-size:12px;color:#5c5b55}dd{margin:2px 0 0;font-size:17px;font-weight:700}"
    "ol{list-style-position:inside;margin:0 0 14px;padding:0}"
    "li{background:#fff;border:1px solid #d9d6cd;border-radius:10px;padding:10px 104px 10px 14px;"
    "margin:0 0 8px;position:relative}li.off{border-color:#b5561b}"
    ".txt{display:inline;margin:0 0 0 6px;font-weight:500}.why{margin:4px 0 0;font-size:13px;color:#1d6a4d}"
    ".off .why{color:#a1440c}.till{font-size:12px;color:#5c5b55}"
    ".mv{position:absolute;right:10px;top:10px;display:flex;gap:4px}"
    "button{font:inherit;min-width:34px;min-height:34px;border:1px solid #b9b8b0;border-radius:8px;background:#fff;cursor:pointer}"
    "button:disabled{opacity:.4;cursor:default}"
    "input{font:inherit;width:96px;padding:4px 8px;border:1px solid #b9b8b0;border-radius:8px}"
    "label{display:block;margin:0 0 10px;font-size:14px}"
    ".sr{position:absolute;width:1px;height:1px;overflow:hidden;clip-path:inset(50%)}"
)


def _uses(expr: Any, hidden_names: set[str]) -> bool:
    if isinstance(expr, dict):
        return any(_uses(v, hidden_names) for v in expr.values())
    if isinstance(expr, list):
        return any(_uses(v, hidden_names) for v in expr)
    if isinstance(expr, str):
        if expr.startswith("$"):
            key = expr[1:]
            return key in hidden_names or key.split(".")[0] in hidden_names
        tokens = [m.split("|")[0] for m in re.findall(r"\{f:([^}]+)\}", expr)]
        if tokens:
            return any(t in hidden_names or t.split(".")[0] in hidden_names for t in tokens)
        return expr in hidden_names
    return False


def check_no_literal_digits(spec: dict[str, Any]) -> None:
    """렌즈 출력 문장에 {f:...} 자리표 외 생숫자가 있으면 예외를 발생시킨다."""
    groups: list[Any] = [spec["line"], spec["row"], *(p["say"] for p in spec["sheet"])]
    for g in groups:
        texts = [g] if isinstance(g, str) else [r["say"] for r in g]
        for t in texts:
            stripped = re.sub(r"\{f:[^}]+\}", "", t)
            if re.search(r"\d", stripped):
                raise ValueError("렌즈 문장에 숫자를 직접 적을 수 없다: " + t)


def make_student_spec(spec: dict[str, Any]) -> dict[str, Any]:
    """교사용 스펙에서 정답·내부 순서·가리킴 의존성을 완전히 제거한 학생용 스펙을 생성한다.

    정답 순서를 24순열로 어떻게 뒤집더라도 학생용 스펙·HTML 바이트가 1바이트도 달라지지 않는다.
    """
    s = copy.deepcopy(spec)
    gone: set[str] = set(s.pop("teacher_only", {}).keys())
    hide: dict[str, list[str]] = s.pop("teacher_fields", {})
    order_part = next(p for p in s["board"] if p["part"] == "order")
    rows_key, order_key = order_part["rows"], order_part["of"]

    # 화면에 처음 보이는 순서대로 ID를 r1, r2, ...로 재부여해 원래 ID·저장 순서 누출을 차단
    remap = {old_id: f"r{idx}" for idx, old_id in enumerate(s["inputs"][order_key], 1)}
    row_by_id = {r["id"]: r for r in s["inputs"][rows_key]}
    hidden_row_fields = set(hide.get(rows_key, ()))
    s["inputs"][rows_key] = [
        {**{k: v for k, v in row_by_id[old_id].items() if k not in hidden_row_fields}, "id": remap[old_id]}
        for old_id in remap
    ]
    s["inputs"][order_key] = list(remap.values())
    gone |= {f"줄.{k}" for k in hidden_row_fields}

    while True:
        more = {
            k
            for grp in ("each", "once")
            for k, v in s[grp].items()
            if k not in gone and _uses(v, gone)
        }
        if not more:
            break
        gone |= more

    for grp in ("each", "once"):
        s[grp] = {k: v for k, v in s[grp].items() if k not in gone}
    for grp in ("line", "row"):
        s[grp] = [r for r in s[grp] if not _uses(r["if"], gone) and not _uses(r["say"], gone)]
        if not s[grp] or s[grp][-1]["if"] is not True:
            raise ValueError(f"학생용 {grp} 기본 문장이 남아 있지 않습니다")
    s["sheet"] = [p for p in s["sheet"] if not _uses(p["say"], gone)]
    return s


def render_lens_html(spec: dict[str, Any]) -> str:
    """엄격한 CSP(`default-src 'none'`)가 적용된 독립 반응형 HTML 문서를 생성한다."""
    check_no_literal_digits(spec)
    rt = RUNTIME_PATH.read_text(encoding="utf-8")
    spec_json = json.dumps(spec, ensure_ascii=False, separators=(",", ":")).replace("<", "\\u003c")

    def sri(text: str) -> str:
        return "'sha256-" + base64.b64encode(hashlib.sha256(text.encode("utf-8")).digest()).decode("ascii") + "'"

    csp = (
        f"default-src 'none'; style-src {sri(LENS_CSS)} 'unsafe-inline'; "
        f"script-src {sri(rt)} 'unsafe-inline'; base-uri 'none'; form-action 'none'"
    )
    return (
        f'<!doctype html><html lang="ko"><meta charset="utf-8">'
        f'<meta name="viewport" content="width=device-width,initial-scale=1">'
        f'<meta http-equiv="Content-Security-Policy" content="{csp}">'
        f"<title>{spec['title']}</title>"
        f"<style>{LENS_CSS}</style>"
        f'<main id="app"></main>'
        f'<script type="application/json" id="spec">{spec_json}</script>'
        f"<script>{rt}</script></html>"
    )
