"""모델에게 묻지 않고 글자로만 하는 대조. 같은 값인지, 원문에 있는 말만 했는지를 본다."""

from __future__ import annotations

import re
import unicodedata
from typing import Iterable


def squash(text: str) -> str:
    """전각·자모 분리·띄어쓰기 차이를 없앤 비교용 글자."""
    return re.sub(r"\s+", "", unicodedata.normalize("NFKC", str(text))).lower()


def contains_value(text: str, value: str) -> bool:
    """원문에 값이 있는가. 숫자는 더 큰 숫자의 일부('30'과 '301호')를, 로마자는 더 긴 낱말의 일부('art'와 'party')를 맞은 것으로 치지 않는다."""
    flat = [(c, i) for i, ch in enumerate(str(text)) for c in squash(ch)]
    hay, needle = "".join(c for c, _ in flat), squash(value)
    if not needle:
        return False
    at = hay.find(needle)
    while at >= 0:
        end = at + len(needle)
        cut_left = needle[0].isdigit() and re.search(r"\d[.,]?$", hay[:at])
        cut_right = needle[-1].isdigit() and re.match(r"[.,]?\d", hay[end:])
        if _LATIN(needle[0]) and at and _LATIN(hay[at - 1]) and flat[at][1] - flat[at - 1][1] == 1:
            cut_left = True
        if _LATIN(needle[-1]) and end < len(hay) and _LATIN(hay[end]) and flat[end][1] - flat[end - 1][1] == 1:
            cut_right = True
        if not cut_left and not cut_right:
            return True
        at = hay.find(needle, at + 1)
    return False


def _LATIN(c: str) -> bool:
    return "a" <= c <= "z"


def original_span(text: str, value: str) -> str:
    """띄어쓰기나 전각만 다르게 옮겨 적은 값을 원문 글자 그대로 되돌린다. 찾지 못하면 받은 값을 돌려준다."""
    flat = [(c, i) for i, ch in enumerate(text) for c in squash(ch)]
    needle = squash(value)
    at = "".join(c for c, _ in flat).find(needle)
    if not needle or at < 0:
        return value
    a, b = flat[at][1], flat[at + len(needle) - 1][1] + 1
    if text[a].isdigit() and a and text[a - 1] in "$₩€£¥":  # 모델이 빠뜨린 통화 기호와 단위를 되살린다
        a -= 1
    if text[b - 1].isdigit() and b < len(text) and text[b] in "%원":
        b += 1
    return text[a:b]



def closest_span(text: str, value: str) -> str:
    """가운데를 건너뛰고 옮겨 적은 값을 원문에 그대로 이어져 있는 가장 긴 토막으로 바꾼다.

    작은 모델은 'Rent is $1,950 and is due on the first day'를 'Rent is due on the first day'로 옮긴다. 낱말이 모두 원문에
    같은 순서로 있고, 건너뛴 자리에 부정이나 한도가 없을 때만 고친다. 고칠 수 없으면 빈 글이다.
    """
    src = [(m.group(), m.start()) for m in re.finditer(r"\S+", text)]
    keys, want = [_bare(w) for w, _ in src], [b for w in value.split() if (b := _bare(w))]
    at: list[int] = []
    for w in want:
        i = next((i for i in range(at[-1] + 1 if at else 0, len(src)) if keys[i] == w), None)
        if i is None:
            return ""
        at.append(i)
    if len(want) < 3:
        return ""
    skipped = " ".join(src[i][0] for i in range(at[0], at[-1]) if i not in at)
    if _NOT.search(skipped) or any(squash(x) in squash(skipped) for x in _LIMITS):
        return ""
    runs: list[list[int]] = [[at[0]]]
    for i in at[1:]:
        runs[-1].append(i) if i == runs[-1][-1] + 1 else runs.append([i])
    with_num = [r for r in runs if any(re.search(r"\d", keys[i]) for i in r)]
    if len(with_num) > 1:
        return ""
    run = with_num[0] if with_num else max(runs, key=len)
    if not with_num and len(run) < max(2, len(want) / 2):
        return ""
    last, start = src[run[-1]]
    tail = re.sub(r"[.,:;!?)\"'”’]+$", "", last)
    tail = re.sub(r"(?<=.)(입니다|이에요|예요|이며|이고|은|는|을|를)$", "", tail)
    return text[src[run[0]][1] : start + len(tail)]


def _bare(word: str) -> str:
    w = squash(word).strip(".,:;!?()\"'“”‘’「」")
    return (_ENDING.sub("", w) or w) if re.search(r"[가-힣]", w) else w


_ASKING = re.compile(r"^(얼마|몇|언제|며칠|어디|어느|누구|누가|무엇|무슨|어떤|어떻게|왜|뭐|뭘|뭔|알려|있어|있나|있는|있을|없어|해줘|말해|그럼|혹시)")
_ENDING = re.compile(r"(입니다|습니다|니다|이에요|예요|이며|이고|이라고|라고|에서는|에서|에게|으로|까지|부터|마다|은|는|이|가|을|를|에|의|도|만|과|와|로|요)$")
_LIMITS = ("이상", "이하", "초과", "미만", "이내", "까지", "부터", "at least", "at most", "up to", "more than", "less than", "until", "only", "except", "minimum", "maximum")
_BOUNDS = ("까지", "부터", "마다", "이상", "이하", "초과", "미만", "이내", "안에", "이후", "이전", "않", "없", "못")
_SHORT = frozenset("월주연년일약반")  # '월 5만 원'과 '석 달에 5만 원'을 가르는 한 글자
_NOT = re.compile(r"않|없|못|아니|금지|\b(?:not?|never|cannot|without)\b|n[’']t\b", re.I)
# 뜻을 바꾸지 않아 원문에 없어도 되는 영어 낱말. per·every·until·only·not처럼 뜻을 바꾸는 말은 일부러 뺐다
_GLUE = frozenset("a an the is are was were be been being it its this that these those there here and of to for in on at by with from as you your i my we our they their will would can could may do does did has have had".split())
_ASKING_EN = _GLUE | frozenset("what which who whom whose when where why how much many long far often tell me please show find give any some if or us he she his her about should need know get".split())


_UNKNOWN = re.compile(
    r"(정보|내용|언급|기록|명시|기재|표기|나와|나오|적혀|포함|확인|찾|알)[^.!?\n]{0,25}(없|않|못)"
    r"|\b(?:not?|cannot|unable|couldn[’']t|can[’']t|do(?:es)?n[’']t|did ?n[’']t|isn[’']t|aren[’']t)\b[^.!?,;\n]{0,40}\b(?:found|find|stated?|says?|mention\w*|listed|specif\w+|provided|information|contain\w*|recorded|indicat\w*|details|determine|confirm\w*|verified)\b",
    re.I,
)


def says_unknown(text: str) -> bool:
    """'문서에 없다'는 결론인가. 이런 답에는 댈 근거 문장이 없다."""
    return _UNKNOWN.search(text) is not None


HANDLE = re.compile(r"(?<![A-Za-z0-9])D\d{1,3}(?![A-Za-z0-9])")
_AFTER_NAME = {"을": "를", "은": "는", "과": "와", "이": "가"}  # 'D1을' → '안내.md를'. 확장자는 거의 모두 모음으로 끝난다


def named_docs(text: str, names: dict[str, str]) -> str:
    """답 글의 '문서 D2'처럼 앱 안에서만 쓰는 번호를 주인이 아는 파일 이름으로 바꾼다."""
    for h, name in names.items():
        stem, _, ext = name.rpartition(".")
        own = r"[_\s]+".join(re.escape(x) for x in re.split(r"[_\s]+", stem or name)) + (rf"(?:\.{re.escape(ext)})?" if stem else "")
        head = rf"(?:(?:문서|파일|\b[Dd]ocuments?|\b[Ff]iles?)\s*)?(?<![A-Za-z0-9]){h}(?![A-Za-z0-9])"
        # 번호 바로 뒤에 이름이 또 나오면 번호만 뺀다: '문서 D4(사용설명서.md)를' → '사용설명서.md를'
        text = re.sub(rf"{head}\s*(?P<open>[(\[「“\"'‘])?\s*(?P<own>{own})(?(open)\s*[)\]」”\"'’])", lambda m: m["own"], text)
        text = re.sub(rf"{head}(?P<tail>[을은과이](?=[\s,.]|$))?", lambda m: name + _AFTER_NAME.get(m["tail"] or "", ""), text)
    return text


def other_script(question: str, answer: str) -> bool:
    """질문은 한글인데 답이 로마자뿐이거나, 질문에는 한글이 없는데 답이 거의 한글인가. 따옴표 안의 원문은 세지 않는다."""
    body = re.sub(r"[“\"‘'「][^”\"’'」\n]*[”\"’'」]", "", answer)
    ko, la = len(re.findall(r"[가-힣]", body)), len(re.findall(r"[A-Za-z]", body))
    if re.search(r"[가-힣]", question):
        return ko == 0 and la >= 20
    return ko >= 4 and ko > la / 2


def same_facts(a: str, b: str) -> bool:
    """옮겨 적은 글이 숫자와 부정을 그대로 지켰는가."""
    nums = lambda t: sorted(n.rstrip(",.").replace(",", "") for n in re.findall(r"\d[\d,]*(?:\.\d+)?", t))  # noqa: E731
    return nums(a) == nums(b) and bool(_NOT.search(a)) == bool(_NOT.search(b))


def _stem(w: str) -> str:
    """영어 낱말의 꼬리(-s, -ed, -ing)만 뗀다. 'fees'와 'fee', 'parking'과 'parked'를 같은 말로 보려는 것뿐이다."""
    for tail in ("ing", "ies", "ed", "es", "s"):
        if w.endswith(tail) and len(w) - len(tail) >= 3:
            return w[: -len(tail)]
    return w


def _has_word(text: str, word: str) -> bool:
    return re.search(rf"\b{re.escape(_stem(word.lower()))}", unicodedata.normalize("NFKC", text).lower()) is not None


def sentence(text: str) -> bool:
    """표의 행이나 제목이 아니라 그대로 읽어 줄 수 있는 문장인가."""
    return re.search(r"((다|요|죠|까|오)[.!?]?|[a-z)%’'\"”][.!?]|\d[.!?])$", text.strip(), re.I) is not None


def key_words(question: str) -> list[str]:
    """질문에서 묻는 말을 뺀 알맹이 낱말. '몇 살부터'·'얼마나 자주'는 통째로 묻는 말이다."""
    left = re.sub(r"몇 [가-힣]+|얼마나 (?:자주|오래)", " ", question)
    return [w for w in re.findall(r"[가-힣A-Za-z0-9]+", left) if len(w) >= 2 and not _ASKING.match(w) and w.lower() not in _ASKING_EN]


# 거의 모든 문서에 있어서, 이 줄에 없다고 다른 이야기라고 볼 수 없는 낱말. '모두'는 needs_sum이 따로 본다
_COMMON = re.compile(r"(?:시간|요일|날짜|시|해야|비용|가격|금액|요금|값|이름|선생님|모두|전부)(?:은|는|이|가|을|를|에|도|부터|까지)?|(?:cost|price|hour|day|time|date|total|name)s?|per", re.I)


def telling_words(question: str) -> list[str]:
    """질문이 무엇에 대한 것인지 가려 주는 낱말. '비용'·'요일'·'cost'처럼 어디에나 있는 말은 뺀다."""
    return [w for w in key_words(question) if not _COMMON.fullmatch(w)]


def is_name(word: str, question: str, lines: Iterable[str]) -> bool:
    """사람·물건 이름인가. 영어는 문장 가운데의 대문자로, 그 밖에는 표의 한 칸이 통째로 질문에 들어 있는지로 안다."""
    if word[:1].isupper() and word.isascii() and not question.lstrip().startswith(word):
        return True
    stem, asked = squash(_ENDING.sub("", word)), squash(question)
    return bool(stem) and any(stem in (cell := squash(c.partition(": ")[2])) and cell in asked for t in lines if " | " in t for c in t.split(" | "))


def mentions(text: str, word: str) -> bool:
    """조사가 달라도 앞 두 글자 이상이 같으면 같은 낱말로 본다. 말끝만 다른 동사도 그렇다. 번호(103동·E3)는 정확히 같아야 한다."""
    w, hay = squash(word), squash(text)
    run = re.match(r"[a-z]*\d[\d,.]*", w)
    if run:
        return contains_value(text, run.group(0).rstrip(".,"))
    if w.isascii():
        return _has_word(text, w)
    return any(w[:n] in hay for n in range(len(w), 1, -1)) or _same_verb(text, w)


_FUSED = {"\u1167": "\u1175", "\u116f": "\u116e", "\u116a": "\u1169", "\u116b": "\u116c"}  # 걸려=걸리+어, 바꿔=바꾸+어, 내놔=내노+아, 돼=되+어


def _same_verb(text: str, word: str) -> bool:
    """반말로 끝난 질문의 동사가 다른 말끝으로 나오는가: '넣어'와 '넣습니다', '걸려'와 '걸립니다', '끝나'와 '끝납니다'. 자모로 풀어 앞부분만 댄다."""
    stem = unicodedata.normalize("NFD", word)
    if len(word) < 2 or not "\u1161" <= stem[-1] <= "\u1175":
        return False
    stem = stem[:-2] if stem[-2:] in ("\u110b\u1161", "\u110b\u1165") else stem[:-1] + _FUSED.get(stem[-1], stem[-1])
    # 한 글자만 남으면('열어'의 '열') '열두 시'와 헷갈리지 않게 동사 말끝이 붙은 것만 친다
    tail = "" if len(re.findall("[\u1100-\u1112]", stem)) > 1 else unicodedata.normalize("NFD", "(?:습니|으[세시면]|었|았)")
    return re.search(rf"(?<![\u1100-\u11ff]){stem}{tail}", unicodedata.normalize("NFD", unicodedata.normalize("NFKC", text))) is not None


def root(word: str) -> str:
    """`mentions`가 같은 낱말로 치는 가장 짧은 꼴. 이 꼴로 검색해야 빠지는 줄이 없다."""
    w = squash(word)
    run = re.match(r"[a-z]*\d[\d,.]*", w)
    return run.group(0).rstrip(".,") if run else _stem(w) if w.isascii() else w[:2]


def spelled_out(question: str, text: str, title: str) -> bool:
    """질문의 알맹이가 모두 그 문장(모자라면 문서 제목)에 있는가. 얼마·몇·언제를 물었다면 그런 수도 있어야 한다.

    '비용'·'cost'처럼 어디에나 있는 낱말은 없어도 된다.
    """
    words = telling_words(question)
    return all(mentions(f"{text} {title}", w) for w in words) and any(mentions(text, w) for w in words) and _has_amount(question, text)


_NATIVE = r"(?<![가-힣])(?:한|두|세|네|다섯|여섯|일곱|여덟|아홉|열)"  # 뒤에 단위까지 와야 수다. '세제'와 '열쇠'도 이 글자로 시작한다
_UNITS = {"시": r"시(?!간)|:\d", "명": "명|사람|인", "살": "살|세", "번": "번|회", "퍼센트": "%|퍼센트", "킬로": "kg|km|킬로", "달": "달|개월", "개월": "달|개월"}
_AMOUNT = re.compile(
    rf"\d|{_NATIVE}(?: |[시명번달개주살권분장층박잔])|하루|이틀|사흘|나흘|[월화수목금토일]요일|무료|공짜|\b(?:one|two|three|four|five|six|seven|eight|nine|ten|twelve|half|once|twice|free|noon|midnight"
    r"|(?:mon|tues|wednes|thurs|fri|satur|sun)days?|january|february|march|april|(?-i:May)|june|july|august|september|october|november|december)\b",
    re.I,
)


def _has_amount(question: str, text: str) -> bool:
    """얼마·몇·언제를 물었다면 그 줄에 그런 수가 있는가. '몇 시에 산책해?'에 '하루 두 번'은 답이 아니다. 표의 칸에는 단위가 없으니 수만 본다."""
    asked = re.search(r"몇 ?(시간|시|명|살|번|퍼센트|킬로|개월|달|개|권|분|주|년|일|층|장|대)", question)
    if asked and " | " not in text:
        return re.search(rf"(?:\d|{_NATIVE}) ?(?:{_UNITS.get(asked[1], asked[1])})", text) is not None
    return not re.search(r"얼마|몇|언제|며칠|\bhow (?:much|many|long|often)\b|\bwhen\b", question, re.I) or _AMOUNT.search(text) is not None


def drops_limit(answer: str, text: str) -> bool:
    """원문의 '이상·까지·at least' 같은 조건이 답에서 빠졌는가. '만 26세 이상'과 '26세'는 다른 말이다."""
    return any(squash(x) in squash(text) and squash(x) not in squash(answer) for x in _LIMITS)


_VALUE = re.compile(r"얼마|몇|언제|며칠|어디|어느|어떤|어떻게|누구|누가|무엇|무슨|뭐|뭘|뭔|왜|\b(?:what|which|who|whom|whose|when|where|why|how)\b", re.I)


def yes_or_no(question: str) -> bool:
    """'강아지 데려가도 돼?'처럼 된다·안 된다로 답할 질문인가."""
    return not _VALUE.search(question)


def related(question: str, text: str) -> bool:
    """답은 아니더라도 보여 줄 만한 문장인가: 알맹이 낱말이 절반 넘게 겹친다."""
    words = key_words(question)
    return bool(words) and 2 * sum(mentions(text, w) for w in words) >= len(words)


def faithful(answer: str, sources: str) -> bool:
    """모델이 다듬은 문장이 원문과 질문에 있는 말로만 되어 있는가. '석 달에'를 '매달'로, 'not allowed'를 'allowed'로 바꾸는 실수를 잡는다."""
    hay = squash(sources)
    if bool(_NOT.search(answer)) != bool(_NOT.search(sources)):
        return False
    for w in re.findall(r"[가-힣A-Za-z0-9,.:%]+", answer):
        w = squash(w).strip(".,:")
        if w.isalpha() and w.isascii():
            if w not in _GLUE and not _has_word(sources, w):
                return False
            continue
        if any(b in w and b not in hay for b in _BOUNDS):
            return False
        stem = _ENDING.sub("", w)
        if stem in _SHORT and stem not in hay:
            return False
        if re.search(r"\d", stem):
            if not contains_value(sources, stem) and not all(contains_value(sources, n) for n in re.findall(r"\d[\d,.]*", stem)):
                return False
        elif len(stem) >= 2 and stem not in hay and stem not in ("해당", "경우", "문서"):
            return False
    return True


_COST = re.compile(r"얼마|요금|비용|가격|금액|\b(?:how much|costs?|prices?|pay|fees?)\b", re.I)
_SUM = re.compile(
    r"모두|(?<![가-힣])총(?!무|장|회|괄)|합계|합쳐|합치|합하|(?:다|전부) ?(?:해서|하면)|통틀어|도합|연간|(?<!\d)1년|한 해|일 년"
    r"|\b(?:total|altogether|in all|all together|combined|whole|entire|yearly|annual(?:ly)?|(?:a|per|each|every) (?:full |single |calendar )?year)\b",
    re.I,
)
_MANY = re.compile(
    r"(?:\d+|(?<![가-힣])(?:두|세|네|다섯|여섯|일곱|여덟|아홉|열)) ?(?:박|명|인분|인|개월|달|년(?= ?(?:치|동안|간))|주|장|권|개|시간|잔|병|켤레|마리|대(?!기|리|표|신|상|회|학|여|출|금))(?!실|용|승|석|차|째|소|급|생|월|쯤)"
    r"|\b(?:\d+|two|three|four|five|six|seven|eight|nine|ten|twelve) (?:nights?|people|persons?|guests?|adults?|children|kids|months?|years?|weeks?|days?|hours?|tickets?|copies|boxes|items?)\b",
    re.I,
)


def needs_sum(question: str, lines: Iterable[str]) -> bool:
    """값을 더하거나 곱해야 나오는 금액을 묻는데 문서에는 단가만 있는가. '2박에 모두 얼마'의 답으로 1박 값을 확정하지 않으려는 것이다."""
    if not _COST.search(question):
        return False
    many = [squash(m.group()) for m in _MANY.finditer(question) if not re.match(r"1\D", m.group())]
    if not many and not _SUM.search(question):
        return False
    says = lambda t, m: re.search(rf"(?<!\d){re.escape(m.removesuffix('s'))}", squash(t).replace("-", ""))  # noqa: E731  '3 days'와 '3-day pass'
    return not any(_SUM.search(t) or (many and all(says(t, m) for m in many)) for t in lines)


def without_amounts(question: str) -> str:
    """'3개월'·'2박'·'1년' 같은 수량을 뺀 검색어. 검색기는 검색어의 숫자가 없는 문장을 모두 거르기 때문에, 하나도 못 찾았을 때 쓴다.

    '103동'이나 '3월 5일'처럼 대상을 가리키는 숫자는 빼지 않는다. 빼면 102동 문장이 답으로 나온다.
    """
    left = re.sub(r"\d+ ?년(?!도|생|급|차)(?:치|간|동안)?", " ", _MANY.sub(" ", question))
    return " ".join(re.sub(r"(?<!\S)(?:치|간|동안|이면|이|은|는|을|를|에|의|으로|짜리)(?!\S)", " ", left).split())


def off_target(text: str, value: str, question: str, answer: str) -> bool:
    """한 줄에 값이 여럿인데 질문과 덜 맞는 토막의 값을 골랐는가. '입실 2시, 퇴실 11시'에서 나가는 시각으로 2시를 고르는 일을 막는다.

    질문의 낱말로 가릴 수 없으면, 따로 쓴 모델의 답에도 그 값만 있을 때 맞다고 본다.
    """
    cells = text.split(" | ")
    parts = cells[1:] if len(cells) > 1 else re.split(r"[,;]\s+|(?<=[고며])\s+|\s+(?:and|but|while)\s+", text)
    num = r"\d[\d,.:]*"
    if re.search(num, value):
        parts = [p for p in parts if re.search(num, p)]
    mine = [p for p in parts if contains_value(p, value)]
    if len(parts) < 2 or not mine:
        return False
    words = key_words(question)
    fit = [sum(mentions(p, w) for w in words) for p in parts]
    own = max(n for p, n in zip(parts, fit) if p in mine)
    if own < max(fit):
        return True
    tied = [p for p, n in zip(parts, fit) if n == own and p not in mine]
    others = {n.rstrip(",.:") for p in tied for n in re.findall(num, p)} - {n.rstrip(",.:") for p in mine for n in re.findall(num, p)}
    return bool(tied) and (not contains_value(answer, value) or any(contains_value(answer, n) for n in others))


_LEFT = re.compile(
    r"(?:(?<![가-힣\d])(?:만|최대|최소|월|하루|매일|매주|매달|매월|매년|오전|오후|아침|낮|저녁|밤|새벽|(?:시간|인|명|개|건|대|회|일)당|(?:하루|[가-힣]{1,2} ?[가-힣]{1,2})마다|(?:한|두|세|석|네) [가-힣]{1,3}에)|\d{1,2}월|\d{4}년|\d[\d,]*(?:억|만|천)"
    r"|\b(?:at least|at most|up to|(?:no )?(?:more|less|later) than|over|under|only|until|within|by|from|before|after)) $",
    re.I,
)
_RIGHT = re.compile(
    r" ?(?:(?:이상|이하|초과|미만|이내|안에|전까지|까지|부터|마다)(?=[\s.,)]|[은는이의만로에]|입니|여야|$)|(?:am|pm|a\.m\.|p\.m\.)(?![a-z]))"
    r"| (?:(?:per|an?|each|every) (?:(?:two|three|four|six|\d+) )?(?:month|year|week|day|hour|night|person|guest|visit|mile|item)s?|or (?:more|less|older|younger|later)|and (?:up|over))\b",
    re.I,
)


def full_value(text: str, value: str) -> str:
    """값 바로 옆에 붙은 한도·단위·주기를 원문에서 함께 떼어 온다: '26세'→'만 26세 이상', '3시'→'오후 3시', '$20'→'$20 an hour'.

    작은 모델은 값을 짧게 자르는데, 장부에 적힌 사실은 다음 두뇌가 그대로 이어받으므로 조건이 빠지면 틀린 말이 된다.
    """
    a = text.find(value)
    if a < 0 or not value or " | " in text or len(value) > 0.8 * len(text):
        return value
    b = a + len(value)
    if value[-1].isdigit() and (m := re.match(r"[가-힣]{1,8}|[A-Za-z]{1,3}\b", text[b:])):
        unit = m.group()
        for _ in range(3):
            unit = _ENDING.sub("", unit)
        b += len(unit) if len(unit) <= 3 else 0
    while (m := _RIGHT.match(text[b:])):
        b += m.end()
    while (m := _LEFT.search(text[:a])):
        a = m.start()
    return text[a:b].strip()


def column_name(text: str, value: str) -> str:
    """표의 한 줄에서 값이 든 칸의 이름. '품목: 베어링 | 납품일: 3월 12일'의 3월 12일이면 '베어링 납품일'이다. 표가 아니면 빈 글."""
    cells = [c.partition(": ") for c in text.split(" | ")]
    if len(cells) < 2:
        return ""
    col = next((k for k, _, v in cells[1:] if v and contains_value(v, value)), "")
    return f"{cells[0][2] or cells[0][0]} {col}".strip() if col else ""
