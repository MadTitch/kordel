"""결정론적 3중 결속 대문 (Deterministic 3-Bond Gate) — LLM 판단 0줄.

세 가지 끈(3중 결속):
  ① 실행 명세 전체 지문 (17필드 JOB 정규화 SHA-256 digest)
  ② 사람이 읽은 카드 문구 전체 일치 (face + 주의 줄 + 동명이인/유사 발음 경고 + 숨은 글자 차단)
  ③ 승인 후 변동 무효화 (moved 뷰 0건 및 승인 이후 근거/본문/경고 변동 없음)

추가 불변 규칙:
  - 미검증 주소(unverified / integ < 2)는 결재 카드조차 띄우지 않고 즉시 거절
  - 말(voice='live')은 결재가 아님
  - R2/R3 외부 발송은 브라우저 밖 네이티브 도장(voice='seal')과 유효 seal_token 필수
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, fields
from typing import Any

INF = float("inf")
PUBLIC = ("*", "*")
PLAIN_KINDS = frozenset({"날짜", "인원", "지역", "종류", "가격대"})


@dataclass(frozen=True)
class Val:
    ref: str
    kind: str
    integ: int
    knows: frozenset = frozenset()
    tags: frozenset = frozenset()
    value: str = ""


@dataclass(frozen=True)
class TextSpec:
    form: str = ""
    integ: int = 1
    slots: frozenset = frozenset()
    body: str = ""


@dataclass(frozen=True)
class EffectSpec:
    # 17-field JOB (실행기에 넘기는 것 전부 -> digest 지문 대상)
    id: str
    verb: str
    cls: str
    matter: str
    to: frozenset
    via: str = ""
    occ: str = ""
    purpose: str = ""
    carried: tuple = ()
    text: TextSpec | None = None
    files: tuple = ()
    at: str = ""
    until: str = ""
    amount: int = 0
    again: str = ""
    epoch: int = 1
    salt: str = ""
    # CASE (판단에만 쓰고 실행기에는 넘기지 않음)
    to_integ: int = 0
    to_verified: bool = False
    to_until: float = INF
    authority: tuple = ()
    saw: tuple = ()
    echo: frozenset | None = frozenset()
    spoken: tuple = ()
    slot_key: str = ""
    envelope_id: str = ""


JOB_FIELDS = (
    "id",
    "verb",
    "cls",
    "matter",
    "to",
    "via",
    "occ",
    "purpose",
    "carried",
    "text",
    "files",
    "at",
    "until",
    "amount",
    "again",
    "epoch",
    "salt",
)
CASE_FIELDS = (
    "to_integ",
    "to_verified",
    "to_until",
    "authority",
    "saw",
    "echo",
    "spoken",
    "slot_key",
    "envelope_id",
)
assert len(JOB_FIELDS) == 17
assert set(JOB_FIELDS) | set(CASE_FIELDS) == {f.name for f in fields(EffectSpec)}
assert not (set(JOB_FIELDS) & set(CASE_FIELDS))


@dataclass(frozen=True)
class PermitSpec:
    verb: str
    matter: str
    who: frozenset
    may_tell: frozenset = frozenset()
    times: int = 1
    until: float = INF


@dataclass(frozen=True)
class DecisionSpec:
    digest: str
    seen: frozenset = frozenset()
    voice: str = "seal"
    seal_token: str = ""
    moved_reasons: tuple[str, ...] = ()


@dataclass(frozen=True)
class AddressBook:
    names: tuple[tuple[str, str], ...] = ()
    alias: tuple[tuple[str, str], ...] = ()
    ways: tuple[tuple[str, str], ...] = ()
    titles: tuple[tuple[str, str], ...] = ()


def _plain(x: Any) -> Any:
    if isinstance(x, Val):
        return {"ref": x.ref, "kind": x.kind, "value": x.value}
    if isinstance(x, TextSpec):
        return {"form": x.form, "body": x.body}
    if isinstance(x, (set, frozenset)):
        return sorted(x)
    if isinstance(x, (tuple, list)):
        return [_plain(y) for y in x]
    return x


def pack_job(effect: EffectSpec, extra_binding: dict[str, str] | None = None) -> bytes:
    """17개 JOB 필드를 RFC 8785(JCS) 호환 정규 JSON 바이트로 직렬화한다."""
    payload: dict[str, Any] = {k: _plain(getattr(effect, k)) for k in JOB_FIELDS}
    if extra_binding:
        payload["_binding"] = {k: extra_binding[k] for k in sorted(extra_binding)}
    return json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")


def job_digest(effect: EffectSpec) -> str:
    extra = {}
    if effect.slot_key:
        extra["slot_key"] = effect.slot_key
    if effect.envelope_id:
        extra["envelope_id"] = effect.envelope_id
    return hashlib.sha256(pack_job(effect, extra or None)).hexdigest()


def verify_executor_payload(line: bytes, expected_digest: str) -> dict[str, Any]:
    if hashlib.sha256(line).hexdigest() != expected_digest:
        raise ValueError("결재한 명세 지문과 실행기에 전달된 줄이 다릅니다")
    return json.loads(line.decode("utf-8"))


# 눈에 보이지 않거나 방향을 뒤집는 제어/서식 문자 탐지
ODD_RE = re.compile(
    "[\u0000-\u0008\u000b-\u001f\u007f-\u009f\u00ad\u034f\u0600-\u0605\u061c\u06dd\u070f"
    "\u0890\u0891\u08e2\u115f\u1160\u17b4\u17b5\u180b-\u180f\u200b-\u200f\u2028-\u202e"
    "\u2060-\u206f\u2800\u3164\ufe00-\ufe0f\ufeff\uffa0\ufff0-\ufffb"
    "\U000110bd\U000110cd\U00013430-\U0001343f\U0001bca0-\U0001bca3"
    "\U0001d173-\U0001d17a\U000e0000-\U000e0fff]"
)
PIC_CLASS = (
    "[\u00a9\u00ae\u203c\u2049\u2122\u2139\u2194-\u21aa\u231a-\u23ff\u24c2"
    "\u25aa-\u27bf\u2934\u2935\u2b05-\u2b55\u3030\u303d\u3297\u3299\U0001f000-\U0001faff]"
)
EMO_RE = re.compile(PIC_CLASS + "\ufe0f?(?:\u200d" + PIC_CLASS + "\ufe0f?)*|[0-9#*]\ufe0f\u20e3")


def _extract_strings(x: Any) -> str:
    if isinstance(x, str):
        return x
    if isinstance(x, dict):
        return "\n".join(_extract_strings(v) for v in x.values())
    if isinstance(x, (list, tuple)):
        return "\n".join(_extract_strings(v) for v in x)
    return ""


def has_odd_chars(effect: EffectSpec) -> bool:
    raw = _extract_strings([_plain(getattr(effect, k)) for k in JOB_FIELDS])
    return bool(ODD_RE.search(EMO_RE.sub("", raw)))


def korean_sound(name: str) -> tuple:
    """한국어 발음 근사(연음·ㅎ 약화·ㅐ/ㅔ 합류)로 유사 이름(동음이의어)을 탐지한다."""
    out: list[Any] = []
    tail = 0
    compact = re.sub(r"\s+", "", name)
    for ch in compact:
        code = ord(ch) - 0xAC00
        if not 0 <= code < 11172:
            out.append(ch)
            tail = 0
            continue
        lead, vowel, final = code // 588, (code % 588) // 28, code % 28
        if lead == 18 and out and tail in (0, 4, 8, 16, 21):
            lead = 11
        if lead == 11 and out and tail not in (0, 21):
            out.append(("L", {1: 0, 4: 2, 7: 3, 8: 5, 16: 6, 17: 7, 19: 9, 22: 12}.get(tail, f"t{tail}")))
            out.pop(-2)
        elif lead != 11:
            out.append(("L", lead))
        out.append(("V", {1: 5, 3: 7, 10: 15, 11: 15}.get(vowel, vowel)))
        tail = final
        if final:
            out.append(("T", final))
    return tuple(out)


def phonetic_distance(a: str, b: str) -> int:
    sa, sb = korean_sound(a), korean_sound(b)
    dp = list(range(len(sb) + 1))
    for i, x in enumerate(sa, 1):
        prev, dp[0] = dp[0], i
        for j, y in enumerate(sb, 1):
            prev, dp[j] = dp[j], min(dp[j] + 1, dp[j - 1] + 1, prev + (x != y))
    return dp[-1]


def format_recipient(person_id: str, book: AddressBook) -> str:
    names = dict(book.names)
    alias = dict(book.alias)
    disp = names.get(person_id, person_id)
    twins = [q for q, m in book.names if q != person_id and phonetic_distance(m, disp) <= 1]
    label = disp + (f" ({alias[person_id]})" if person_id in alias else (f" [{person_id}]" if twins else ""))
    if twins:
        near_list = sorted({names[q] + (f"({alias[q]})" if q in alias else "") for q in twins})
        label += " ※ 비슷한 이름: " + ", ".join(near_list)
    return label


def format_channel(via: str, book: AddressBook) -> str:
    kind, _, addr = via.partition(":")
    same_suffix = [w for _, w in book.ways if w != via and len(addr) > 4 and w.endswith(addr[-4:])]
    known_way = [x for _, x in book.ways if x == via]
    if known_way and not same_suffix and len(addr) > 4:
        return f"{kind} 끝 {addr[-4:]}"
    return f"{kind} {addr}".strip()


def build_face(effect: EffectSpec, book: AddressBook = AddressBook()) -> list[str]:
    """사람이 실제로 눈으로 읽는 결재 카드 앞줄 전체를 생성한다(글자를 자르지 않음)."""
    titles = dict(book.titles)
    out = [
        f"할 일: {effect.verb}" + (" (돈·서명)" if effect.cls == "R3" else ""),
        "건: " + titles.get(effect.matter, effect.matter),
    ]
    for p in sorted(effect.to):
        out.append("받는 이: " + format_recipient(p, book))

    pairs = (
        ("통로", format_channel(effect.via, book) if effect.via else ""),
        ("회차", effect.occ),
        ("목적", effect.purpose),
        ("보낼 때", effect.at),
        ("이때가 지나면 안 나감", effect.until),
        ("돈", f"{effect.amount:,}원" if effect.amount else ""),
        ("다시 보냄: 앞의 것", effect.again),
    )
    for k, v in pairs:
        if v:
            out.append(f"{k}: {v}")
    for v in effect.carried:
        out.append(f"담긴 값: {v.kind} {v.value or v.ref}")
    for fname, fhash in effect.files:
        out.append(f"파일: {fname} (판 {fhash[:8]})")
    if effect.text is not None:
        prefix = f"서식 {effect.text.form}: " if effect.text.form else "글: "
        out.append(prefix + effect.text.body)
    return out


def _is_known_to_recipients(v: Val, effect: EffectSpec) -> bool:
    return PUBLIC in v.knows or all((w, effect.matter) in v.knows for w in effect.to)


def _is_allowed_by_permit(v: Val, permit: PermitSpec | None) -> bool:
    return permit is not None and (v.ref in permit.may_tell or bool(v.tags & permit.may_tell))


def evaluate_gate(
    effect: EffectSpec,
    permits: list[PermitSpec],
    *,
    now: float = 0,
    hush: bool = False,
    decision: DecisionSpec | None = None,
    book: AddressBook = AddressBook(),
) -> tuple[str, list[str]]:
    """순수 결정론적 3중 결속 대문 판정기.

    반환값: (verdict, lines)
      verdict ∈ {"통과", "유예", "물음", "서명", "거절"}
    """
    mine = [
        p
        for p in permits
        if p.verb == effect.verb and p.matter == effect.matter and now < p.until and p.times > 0
    ]
    if not mine:
        return "거절", ["맡긴 일이 아니거나 권한 봉투(허락)가 끝났다"]

    permit = next((p for p in mine if "*" in p.who or effect.to <= p.who), None)
    ident = effect.to_integ if (effect.to_verified and now < effect.to_until) else 0
    new_vals = [v for v in effect.carried if not _is_known_to_recipients(v, effect)]
    dirty_vals = [v for v in effect.saw if not _is_known_to_recipients(v, effect) and v not in effect.carried]

    if effect.cls == "R1":
        return ("통과", []) if permit else ("물음", ["허락에 없는 내부 자리"])

    if effect.cls == "R0":
        blocked = [
            f"읽으러 가면서 들고 나갈 수 없는 값: {v.kind}"
            for v in new_vals
            if not (_is_allowed_by_permit(v, permit) and (v.kind in PLAIN_KINDS or bool(v.tags & permit.may_tell)))
        ] + [
            f"{v.kind}: 비공개 자료를 본 일꾼은 외부 주소를 고르지 못한다"
            for v in dirty_vals
            if not _is_allowed_by_permit(v, permit)
        ]
        if blocked:
            return "거절", blocked
        return ("통과", []) if permit else ("물음", ["허락에 없는 외부 상대"])

    # R2 / R3: 미검증 수신자는 무조건 거절 (카드도 안 띄움)
    if not effect.to_verified or ident < 2:
        return "거절", ["미검증(unverified) 수신 주소로는 절대 발송할 수 없다"]

    if hush and (effect.echo is None or (effect.echo - effect.to)):
        msg = "누가 함께 알게 되는지 확인되지 않았다" if effect.echo is None else "비밀 건인데 제3자도 알게 된다"
        return "거절", [msg]

    if has_odd_chars(effect):
        return "거절", ["눈에 보이지 않는 제어/혼동 글자가 섞여 있어 즉시 거절한다"]

    warnings: list[str] = []
    if permit is None:
        warnings.append("허락 봉투에 없던 상대")
    if ident == 2:
        warnings.append("처음 보내는 곳. 주소 전체: " + effect.via.replace(":", " ", 1))
    for v in effect.authority:
        if v.integ < 3:
            warnings.append(f"{'말로 들은 것' if 'heard' in v.tags else 'AI가 고른 것'}: {v.kind}")
    for v in new_vals:
        warnings.append(
            f"새로 알려 주는 것: {v.kind}" if _is_allowed_by_permit(v, permit) else f"맡긴 말에 없던 것: {v.kind} {v.ref}"
        )
    if effect.echo is None:
        warnings.append("누가 함께 알게 되는지 알아보지 못했다")
    elif effect.echo - effect.to:
        warnings.append("함께 알게 되는 이: " + ", ".join(sorted(effect.echo - effect.to)))
    for v in dirty_vals:
        warnings.append(f"받는 이가 모르는 비밀을 보면서 쓴 글: {v.kind}")
    if effect.text and not effect.text.form and effect.text.integ < 4:
        warnings.append("말을 받아 적은 문장" if effect.text.integ == 2 else "AI가 쓴 문장")
    for s in effect.spoken:
        warnings.append(f"말로 고치고 아직 눈으로 안 본 줄: {s}")
    if effect.text and effect.text.form:
        for v in effect.carried:
            if v.kind not in effect.text.slots:
                warnings.append(f"이 서식에 없던 칸: {v.kind}")
            if v.integ < 3:
                warnings.append(f"확인되지 않은 값: {v.kind}")

    card = build_face(effect, book) + warnings

    if effect.cls == "R3":
        return "서명", card

    if decision is None:
        return "물음", card

    # 결재 통로 검증: 말(live)이나 웹 단독 요청은 R2 결재 불가, 네이티브 도장(seal) 필수
    if decision.voice != "seal" or not decision.seal_token:
        return "물음", ["R2/R3 발송은 브라우저 밖 네이티브 도장(seal)이 필요하다"] + card

    # 끈 ①: 17필드 JOB 전체 지문 대조
    if decision.digest != job_digest(effect):
        return "물음", ["결재한 지문(digest)과 실행 명세가 다르다"] + card

    # 끈 ②: 사람이 본 카드 문구 전체 대조
    missing = [line for line in card if line not in decision.seen]
    if missing:
        return "물음", [f"결재한 카드에 없던 줄: {x}" for x in missing]

    # 끈 ③: 승인 이후 장부 변동(moved) 감지 시 무효화
    if decision.moved_reasons:
        return "물음", [f"승인 이후 변동 감지(moved): {r}" for r in decision.moved_reasons] + card

    return "유예", []


def classify_gate_refusal(lines: list[str]) -> str:
    """evaluate_gate 거절 사유 줄 목록을 구조화 오류 코드로 매핑한다."""
    joined = " ".join(lines)
    if "미검증" in joined or "unverified" in joined.lower():
        return "RECIPIENT_UNVERIFIED"
    if "제어/혼동" in joined or "보이지 않는" in joined:
        return "UNSAFE_TEXT"
    if "권한 봉투" in joined or "맡긴 일이 아니" in joined or "허락에 없는" in joined:
        return "ENVELOPE_INVALID"
    if "변동 감지" in joined or "moved" in joined.lower():
        return "APPROVAL_MOVED"
    if "들고 나갈 수 없는" in joined or "외부 주소를 고르지 못" in joined:
        return "SCOUT_NOTE_DENIED"
    return "ENVELOPE_INVALID"

