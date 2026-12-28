"""HWP 5.0 (OLE2 레코드 트리) & HWPX (OWPML XML) 무손실 구조 파서.

해결한 실전 결함:
  - HWP 5.0:
    * 레코드 level 기반 계층 트리 복원 (단순 tag 67 평면 스캔 탈피)
    * DocInfo 글자 모양(21번) 밑줄 판정: (속성 >> 2 & 3) in (1, 3) (2는 없음!)
    * DocInfo 문단 모양(25번) + 번호 틀(23번) + 글머리(24번) 자동 문항 번호 복원
    * 표(HWPTAG_TABLE 77번 행·열 + 72번 셀 좌표/병합) → 2차원 구조 표(ParsedTable) + 마크다운 표 복원
    * 확장 제어문자(1,2,3,11,12,14~18,21~23)와 71번(CTRL_HEADER) 자식 순서 1:1 매칭 → 순서 뒤섞임 0건
    * 그림 자리 ⟦그림⟧, 수식 ⟦수식 ...⟧, 미주/각주 ⟦주N⟧ 본문 분리(endnote)
    * 최소 합성 HWP5 파일(DocInfo/tag 66 생략) 하위호환 폴백 지원
  - HWPX:
    * <hp:t> 내부 <hp:tab/>, <hp:lineBreak/>, <hp:nbSpace/> 뒤 tail 텍스트 100% 보존(글자 손실 0자)
    * 런 결합 시 가짜 공백 제거
    * 중첩 <hp:p>(표 셀·글상자) 중복 수집 제거(중복 0건)
    * Contents/section<N>.xml 숫자순 정렬
    * 표 2차원 구조 + 밑줄 + 자동 번호 + 미주 분리
"""

from __future__ import annotations

import collections
import re
import struct
import xml.etree.ElementTree as ET
import zipfile
import zlib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .common import ParsedBlock, ParsedTable, ParseResult, normalize_nfc, number_questions

OLE2_MAGIC = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
FREESECT = 0xFFFFFFFF
ENDOFCHAIN = 0xFFFFFFFE
FATSECT = 0xFFFFFFFD
DIFSECT = 0xFFFFFFFC

# HWP 5.0 8-UTF16 제어문자 중 CTRL_HEADER(71) 자식과 순서대로 짝짓는 코드
HWP_EXT_CTRL = frozenset({1, 2, 3, 11, 12, 14, 15, 16, 17, 18, 21, 22, 23})
# 8-UTF16 인라인 제어문자(자식 없음, 9=탭)
HWP_INL_CTRL = frozenset({4, 5, 6, 7, 8, 9, 19, 20})

_HWPX_NUM_KIND = {
    k: i
    for i, k in enumerate(
        (
            "DIGIT",
            "CIRCLED_DIGIT",
            "ROMAN_CAPITAL",
            "ROMAN_SMALL",
            "LATIN_CAPITAL",
            "LATIN_SMALL",
            "CIRCLED_LATIN_CAPITAL",
            "CIRCLED_LATIN_SMALL",
            "HANGUL_SYLLABLE",
            "CIRCLED_HANGUL_SYLLABLE",
        )
    )
}


def _u4(data: bytes, offset: int) -> int:
    return struct.unpack_from("<I", data, offset)[0]


def _u2(data: bytes, offset: int) -> int:
    return struct.unpack_from("<H", data, offset)[0]


def _local_tag(elem: ET.Element) -> str:
    return elem.tag.rsplit("}", 1)[-1]


def _format_num(n: int, kind: int) -> str:
    if kind == 1 and 1 <= n <= 20:
        return chr(0x245F + n)
    if kind in (4, 5) and 1 <= n <= 26:
        return chr((64 if kind == 4 else 96) + n)
    if kind in (6, 7) and 1 <= n <= 26:
        return chr((0x24B5 if kind == 6 else 0x24CF) + n)
    if kind in (8, 9) and 1 <= n <= 14:
        return "가나다라마바사아자차카타파하"[n - 1]
    if kind in (2, 3) and 1 <= n <= 20:
        roman = (
            (["", "X"][n // 10 % 2] if n < 20 else "")
            + ("XX" if n == 20 else ["", "I", "II", "III", "IV", "V", "VI", "VII", "VIII", "IX"][n % 10])
        )
        return roman if kind == 2 else roman.lower()
    return str(n)


class _OLE2Reader:
    """순수 파이썬 OLE2 Compound File(CFBF) 리더."""

    def __init__(self, data: bytes) -> None:
        if len(data) < 512 or data[:8] != OLE2_MAGIC:
            raise ValueError("Not a valid OLE2 Compound File (HWP 5.0)")
        self.data = data
        sec_shift, mini_shift = struct.unpack_from("<HH", data, 30)
        self.sec_size = 1 << sec_shift
        self.mini_sec_size = 1 << mini_shift
        self.first_dir_sec = struct.unpack_from("<I", data, 48)[0]
        self.mini_cutoff = struct.unpack_from("<I", data, 56)[0]
        self.first_minifat_sec = struct.unpack_from("<I", data, 60)[0]
        self.num_minifat_secs = struct.unpack_from("<I", data, 64)[0]
        self.first_difat_sec = struct.unpack_from("<I", data, 68)[0]
        self.num_difat_secs = struct.unpack_from("<I", data, 72)[0]

        self.fat = self._load_fat()
        self.entries = self._load_directory()
        self.minifat = self._load_minifat()
        self.ministream = self._load_ministream()
        self.streams = self._build_stream_map()

    def _sector_bytes(self, sec_id: int) -> bytes:
        offset = (sec_id + 1) * self.sec_size
        return self.data[offset : offset + self.sec_size]

    def _load_fat(self) -> list[int]:
        difat: list[int] = list(struct.unpack_from("<109I", self.data, 76))
        sec = self.first_difat_sec
        count = 0
        ints_per_sec = self.sec_size // 4
        while sec not in (ENDOFCHAIN, FREESECT) and count < self.num_difat_secs:
            raw = self._sector_bytes(sec)
            if len(raw) < self.sec_size:
                break
            vals = struct.unpack_from(f"<{ints_per_sec}I", raw, 0)
            difat.extend(vals[:-1])
            sec = vals[-1]
            count += 1

        fat: list[int] = []
        for fat_sec in difat:
            if fat_sec in (FREESECT, ENDOFCHAIN, FATSECT, DIFSECT):
                continue
            raw = self._sector_bytes(fat_sec)
            if len(raw) < self.sec_size:
                continue
            fat.extend(struct.unpack_from(f"<{ints_per_sec}I", raw, 0))
        return fat

    def _read_fat_chain(self, start_sec: int, max_len: int | None = None) -> bytes:
        if start_sec in (ENDOFCHAIN, FREESECT):
            return b""
        chunks: list[bytes] = []
        seen: set[int] = set()
        sec = start_sec
        while sec not in (ENDOFCHAIN, FREESECT) and sec < len(self.fat) and sec not in seen:
            seen.add(sec)
            chunks.append(self._sector_bytes(sec))
            sec = self.fat[sec]
        raw = b"".join(chunks)
        return raw[:max_len] if max_len is not None else raw

    def _load_directory(self) -> list[dict[str, Any]]:
        dir_bytes = self._read_fat_chain(self.first_dir_sec)
        entries: list[dict[str, Any]] = []
        for off in range(0, len(dir_bytes), 128):
            chunk = dir_bytes[off : off + 128]
            if len(chunk) < 128:
                break
            name_len = struct.unpack_from("<H", chunk, 64)[0]
            obj_type = chunk[66]
            left_id, right_id, child_id = struct.unpack_from("<iii", chunk, 68)
            start_sec = struct.unpack_from("<I", chunk, 116)[0]
            size = struct.unpack_from("<Q", chunk, 120)[0]
            if self.sec_size == 512:
                size = size & 0xFFFFFFFF
            raw_name = chunk[: max(0, min(64, name_len - 2))]
            try:
                name = raw_name.decode("utf-16le", errors="ignore")
            except Exception:
                name = ""
            entries.append(
                {
                    "name": name,
                    "type": obj_type,
                    "left": left_id,
                    "right": right_id,
                    "child": child_id,
                    "start": start_sec,
                    "size": size,
                }
            )
        return entries

    def _load_minifat(self) -> list[int]:
        if self.first_minifat_sec in (ENDOFCHAIN, FREESECT) or self.num_minifat_secs == 0:
            return []
        raw = self._read_fat_chain(self.first_minifat_sec, self.num_minifat_secs * self.sec_size)
        n = len(raw) // 4
        return list(struct.unpack_from(f"<{n}I", raw, 0))

    def _load_ministream(self) -> bytes:
        if not self.entries or self.entries[0]["type"] != 5:
            return b""
        root = self.entries[0]
        return self._read_fat_chain(root["start"], root["size"])

    def _read_minifat_chain(self, start_sec: int, size: int) -> bytes:
        if start_sec in (ENDOFCHAIN, FREESECT) or not self.minifat:
            return b""
        chunks: list[bytes] = []
        seen: set[int] = set()
        sec = start_sec
        while sec not in (ENDOFCHAIN, FREESECT) and sec < len(self.minifat) and sec not in seen:
            seen.add(sec)
            off = sec * self.mini_sec_size
            chunks.append(self.ministream[off : off + self.mini_sec_size])
            sec = self.minifat[sec]
        return b"".join(chunks)[:size]

    def _build_stream_map(self) -> dict[str, dict[str, Any]]:
        result: dict[str, dict[str, Any]] = {}
        if not self.entries:
            return result

        def walk(idx: int, prefix: str) -> None:
            if idx < 0 or idx >= len(self.entries):
                return
            ent = self.entries[idx]
            if ent["left"] >= 0:
                walk(ent["left"], prefix)
            if ent["right"] >= 0:
                walk(ent["right"], prefix)
            path = f"{prefix}/{ent['name']}" if prefix else ent["name"]
            if ent["type"] == 2:
                result[path] = ent
            elif ent["type"] in (1, 5) and ent["child"] >= 0:
                next_prefix = "" if ent["type"] == 5 else path
                walk(ent["child"], next_prefix)

        root = self.entries[0]
        if root["child"] >= 0:
            walk(root["child"], "")
        return result

    def read_stream(self, name: str) -> bytes:
        ent = self.streams[name]
        size = ent["size"]
        if size < self.mini_cutoff and self.ministream and self.minifat:
            return self._read_minifat_chain(ent["start"], size)
        return self._read_fat_chain(ent["start"], size)


@dataclass
class _Record:
    tag: int
    level: int
    data: bytes
    children: list[_Record] = field(default_factory=list)


@dataclass
class _Obj:
    kind: str
    rows: int = 0
    cols: int = 0
    cells: list[tuple[int, int, int, int, list[_Para]]] = field(default_factory=list)
    paras: list[_Para] = field(default_factory=list)
    text: str = ""
    kids: list[_Obj] = field(default_factory=list)
    meta: dict[str, Any] = field(default_factory=dict)


@dataclass
class _Para:
    items: list[tuple[Any, ...]] = field(default_factory=list)
    head: str = ""


class _HangulDocBase:
    def __init__(self) -> None:
        self.counters: dict[Any, list[int | None]] = {}
        self.underlines: set[Any] = set()
        self.sections: list[list[_Para]] = []

    def bump_number(self, key: Any, lv: int, levels: dict[int, tuple[str, int, int]]) -> str:
        c = self.counters.setdefault(key, [None] * 10)
        lvl = lambda j: levels.get(j, ("", 0, 1))
        c[lv] = lvl(lv)[2] if c[lv] is None else (c[lv] + 1)
        c[lv + 1 :] = [None] * (9 - lv)
        out = lvl(lv)[0]
        for j in range(10):
            val = c[j] if c[j] is not None else (lvl(j)[2] or 1)
            out = out.replace(f"^{j + 1}", _format_num(val, lvl(j)[1]))
        return out


class _Hwp5Model(_HangulDocBase):
    def __init__(self, ole: _OLE2Reader) -> None:
        super().__init__()
        header = ole.read_stream("FileHeader")
        if not header.startswith(b"HWP Document File"):
            raise ValueError("Invalid HWP 5.0 FileHeader signature")
        flags = _u4(header, 36)
        if flags & 2:
            raise ValueError("E_ENCRYPTED: 암호가 걸린 HWP 5.0 문서입니다")
        compressed = bool(flags & 1)

        def get_stream(name: str) -> bytes:
            raw = ole.read_stream(name)
            return zlib.decompress(raw, -15) if compressed else raw

        self.para_shapes: list[tuple[int, int, int]] = []
        self.numberings: list[dict[int, tuple[str, int, int]]] = []
        self.bullets: list[str] = []

        if "DocInfo" in ole.streams:
            char_idx = 0
            for rec in self.parse_tree(get_stream("DocInfo"), flat=True):
                d = rec.data
                if rec.tag == 21 and len(d) >= 50:
                    # 밑줄 종류: 속성 >> 2 & 3 에서 1(글자 아래)과 3(글자 위)만 밑줄. 2는 '없음'!
                    if ((_u4(d, 46) >> 2) & 3) in (1, 3):
                        self.underlines.add(char_idx)
                    char_idx += 1
                elif rec.tag == 23:
                    levels: dict[int, tuple[str, int, int]] = {}
                    off = 0
                    for j in range(7):
                        if off + 14 > len(d):
                            break
                        attr = _u4(d, off)
                        ln = _u2(d, off + 12)
                        fmt = d[off + 14 : off + 14 + ln * 2].decode("utf-16le", "replace")
                        levels[j] = (fmt, (attr >> 5) & 15, 1)
                        off += 14 + ln * 2
                    if off + 30 <= len(d):
                        starts = list(struct.unpack_from("<7I", d, off + 2))
                    else:
                        s0 = _u2(d, off) if off + 2 <= len(d) else 1
                        starts = [s0] * 7
                    self.numberings.append({j: (v[0], v[1], starts[j]) for j, v in levels.items()})
                elif rec.tag == 24:
                    ch = d[12:14].decode("utf-16le", "replace") if len(d) >= 14 else "•"
                    self.bullets.append(ch)
                elif rec.tag == 25 and len(d) >= 4:
                    attr = _u4(d, 0)
                    h_type = (attr >> 23) & 3  # 1 개요, 2 번호, 3 글머리표
                    h_lv = (attr >> 25) & 7
                    h_id = _u2(d, 30) if len(d) >= 32 else 0
                    self.para_shapes.append((h_type, h_lv, h_id))

        sec_names = sorted(
            (n for n in ole.streams if n.startswith("BodyText/Section")),
            key=lambda s: int(s.replace("BodyText/Section", "") or "0"),
        )
        for sname in sec_names:
            body = get_stream(sname)
            roots = self.parse_tree(body)
            para_roots = [r for r in roots if r.tag == 66]
            if para_roots:
                self.sections.append([self._parse_para(r) for r in para_roots])
            else:
                # 최소 합성 HWP5 파일(tag 66 없이 tag 67만 있는 경우) 하위호환
                flat_recs = self.parse_tree(body, flat=True)
                sec_paras: list[_Para] = []
                for r in flat_recs:
                    if r.tag == 67:
                        fake = _Record(tag=66, level=0, data=b"\x00" * 16, children=[r])
                        sec_paras.append(self._parse_para(fake))
                self.sections.append(sec_paras)

    @staticmethod
    def parse_tree(buf: bytes, *, flat: bool = False) -> list[_Record]:
        out: list[_Record] = []
        stack: list[_Record] = []
        pos = 0
        n = len(buf)
        while pos + 4 <= n:
            hdr = _u4(buf, pos)
            pos += 4
            tag = hdr & 0x3FF
            lv = (hdr >> 10) & 0x3FF
            sz = (hdr >> 20) & 0xFFF
            if sz == 0xFFF:
                if pos + 4 > n:
                    break
                sz = _u4(buf, pos)
                pos += 4
            rec = _Record(tag=tag, level=lv, data=buf[pos : pos + sz])
            pos += sz
            while stack and stack[-1].level >= lv:
                stack.pop()
            if flat or not stack:
                out.append(rec)
            else:
                stack[-1].children.append(rec)
            stack.append(rec)
        return out

    def _para_head(self, shape_idx: int) -> str:
        h_type, lv, num_id = self.para_shapes[shape_idx] if shape_idx < len(self.para_shapes) else (0, 0, 0)
        if h_type == 3:
            return self.bullets[num_id - 1] if 0 < num_id <= len(self.bullets) else "•"
        if not h_type:
            return ""
        k = num_id - 1 if h_type == 2 else 0
        if not (0 <= k < len(self.numberings)):
            return ""
        return self.bump_number((h_type, num_id if h_type == 2 else 0), lv, self.numberings[k])

    def _parse_lists(self, kids: list[_Record]) -> list[tuple[bytes, list[_Para]]]:
        """LIST_HEADER(72) 뒤에 같은 단계로 이어지는 PARA_HEADER(66)들을 셀 문단으로 묶는다."""
        out: list[tuple[bytes, list[_Para]]] = []
        for rec in kids:
            if rec.tag == 72:
                out.append((rec.data, [self._parse_para(x) for x in rec.children if x.tag == 66]))
            elif rec.tag == 66 and out:
                out[-1][1].append(self._parse_para(rec))
        return out

    def _parse_para(self, rec: _Record) -> _Para:
        text_bytes = next((x.data for x in rec.children if x.tag == 67), b"")
        char_bytes = next((x.data for x in rec.children if x.tag == 68), b"")
        n_units = len(text_bytes) // 2
        units = struct.unpack(f"<{n_units}H", text_bytes[: n_units * 2]) if n_units else ()
        char_at = {
            pos: shape_id
            for i in range(0, len(char_bytes) - 7, 8)
            for pos, shape_id in [struct.unpack_from("<II", char_bytes, i)]
        }

        para_shape_id = _u2(rec.data, 8) if len(rec.data) >= 10 else 0
        para = _Para(head=self._para_head(para_shape_id))
        ctrl_iter = iter([x for x in rec.children if x.tag == 71])

        i = 0
        cur_shape = char_at.get(0, 0)
        buf: list[str] = []
        seen_pos = -1

        def flush() -> None:
            if buf:
                para.items.append(("t", "".join(buf), cur_shape))
                buf.clear()

        while i < n_units:
            for j in range(seen_pos + 1, i + 1):
                if j in char_at and char_at[j] != cur_shape:
                    flush()
                    cur_shape = char_at[j]
            seen_pos = i
            code = units[i]
            if code in HWP_EXT_CTRL:
                flush()
                ctrl_rec = next(ctrl_iter, None)
                obj = self._parse_ctrl(ctrl_rec) if ctrl_rec is not None else None
                i += 8
                if obj is not None:
                    para.items.append(("obj", obj))
            elif code in HWP_INL_CTRL:
                i += 8
                if code == 9:
                    flush()
                    para.items.append(("tab",))
            elif code == 10:
                flush()
                para.items.append(("br",))
                i += 1
            elif 0xD800 <= code < 0xDC00 and i + 1 < n_units:
                cp = 0x10000 + ((code - 0xD800) << 10) + (units[i + 1] - 0xDC00)
                buf.append(chr(cp))
                i += 2
            else:
                if code == 24:
                    buf.append("-")
                elif code == 30:
                    buf.append("\u00a0")
                elif code == 31:
                    buf.append("\u2002")
                elif code >= 32:
                    buf.append(chr(code))
                i += 1
        flush()
        for rem in ctrl_iter:
            obj = self._parse_ctrl(rem)
            if obj is not None:
                para.items.append(("obj", obj))
        return para

    def _parse_ctrl(self, ctrl_rec: _Record) -> _Obj | None:
        if len(ctrl_rec.data) < 4:
            return None
        cid = ctrl_rec.data[:4][::-1].decode("latin1")
        kids = ctrl_rec.children
        d = ctrl_rec.data

        def list_paras() -> list[_Para]:
            return [p for _, ps in self._parse_lists(kids) for p in ps]

        if cid == "tbl ":
            t_idx = next((i for i, x in enumerate(kids) if x.tag == 77), len(kids))
            if t_idx < len(kids) and len(kids[t_idx].data) >= 8:
                rows, cols = struct.unpack_from("<HH", kids[t_idx].data, 4)
            else:
                rows, cols = 0, 0
            # 캡션 등 앞쪽 LIST_HEADER 건너뛰고 77번 뒤의 셀만 수집
            cells = []
            for hdr_bytes, ps in self._parse_lists(kids[t_idx + 1 :]):
                if len(hdr_bytes) >= 16:
                    col_idx, row_idx, col_span, row_span = struct.unpack_from("<HHHH", hdr_bytes, 8)
                    cells.append((row_idx, col_idx, row_span, col_span, ps))
            return _Obj("table", rows=rows, cols=cols, cells=cells)

        if cid == "gso ":
            return self._parse_shape([x for x in kids if x.tag == 76])

        if cid in ("head", "foot", "fn  ", "en  ", "tcmt"):
            kind_map = {
                "head": "header",
                "foot": "footer",
                "fn  ": "footnote",
                "en  ": "endnote",
                "tcmt": "comment",
            }
            return _Obj(kind_map[cid], paras=list_paras())

        if cid == "eqed":
            eq_data = next((x.data for x in kids if x.tag == 88), b"\x00" * 6)
            ln = _u2(eq_data, 4) if len(eq_data) >= 6 else 0
            return _Obj("equation", text=eq_data[6 : 6 + ln * 2].decode("utf-16le", "replace"))

        if cid == "atno" and len(d) >= 10:
            attr = _u4(d, 4)
            n = _u2(d, 8)
            pr, sf = struct.unpack_from("<HH", d, 12) if len(d) >= 16 else (0, 0)
            txt = (chr(pr) if pr else "") + _format_num(n, (attr >> 4) & 255) + (chr(sf) if sf else "")
            return _Obj("autonum", text=txt)

        if cid in ("tcps", "tdut") and len(d) >= 6:
            ln = _u2(d, 4)
            return _Obj("overlap" if cid == "tcps" else "ruby", text=d[6 : 6 + ln * 2].decode("utf-16le", "replace"))

        if cid == "secd":
            ps = list_paras()
            return _Obj("masterpage", paras=ps) if ps else None

        return None

    def _parse_shape(self, comps: list[_Record]) -> _Obj:
        obj = _Obj("shape", meta={"pics": 0})
        for c in comps:
            obj.paras.extend(p for _, ps in self._parse_lists(c.children) for p in ps)
            obj.meta["pics"] += sum(1 for x in c.children if x.tag == 85)
            for sub in (x for x in c.children if x.tag == 76):
                q = self._parse_shape([sub])
                if q.paras or q.kids:
                    obj.kids.append(q)
                obj.meta["pics"] += q.meta.get("pics", 0)
        if obj.paras or obj.kids:
            obj.kind = "textbox"
        elif obj.meta.get("pics"):
            obj.kind = "picture"
        else:
            obj.kind = "drawing"
        return obj


class _HwpxModel(_HangulDocBase):
    def __init__(self, path: Path) -> None:
        super().__init__()
        self.para_shapes: dict[str, tuple[str, int, str]] = {}
        self.numberings: dict[str, dict[int, tuple[str, int, int]]] = {}
        self.bullets: dict[str, str] = {}

        with zipfile.ZipFile(path, "r") as zf:
            names = zf.namelist()
            if "Contents/header.xml" in names:
                hroot = ET.fromstring(zf.read("Contents/header.xml"))
                for elem in hroot.iter():
                    tag = _local_tag(elem)
                    if tag == "charPr":
                        if any(
                            _local_tag(ch) == "underline" and ch.get("type") not in (None, "NONE")
                            for ch in elem
                        ):
                            cid = elem.get("id")
                            if cid is not None:
                                self.underlines.add(cid)
                    elif tag == "paraPr":
                        pid = elem.get("id")
                        if pid is not None:
                            hd = next((c for c in elem.iter() if _local_tag(c) == "heading"), None)
                            if hd is not None:
                                self.para_shapes[pid] = (
                                    hd.get("type", "NONE"),
                                    int(hd.get("level", "0")),
                                    hd.get("idRef", "0"),
                                )
                            else:
                                self.para_shapes[pid] = ("NONE", 0, "0")
                    elif tag == "numbering":
                        nid = elem.get("id", "0")
                        lv_map: dict[int, tuple[str, int, int]] = {}
                        for ch in elem:
                            if _local_tag(ch) == "paraHead":
                                lv = int(ch.get("level", "1")) - 1
                                lv_map[lv] = (
                                    ch.text or "",
                                    _HWPX_NUM_KIND.get(ch.get("numFormat", "DIGIT"), 0),
                                    int(ch.get("start", "1")),
                                )
                        self.numberings[nid] = lv_map
                    elif tag == "bullet":
                        bid = elem.get("id", "0")
                        self.bullets[bid] = elem.get("char", "•")

            sec_files = sorted(
                (n for n in names if re.fullmatch(r"Contents/section\d+\.xml", n)),
                key=lambda n: int(re.search(r"(\d+)\.xml$", n).group(1)),  # type: ignore[union-attr]
            )
            for sec_name in sec_files:
                sroot = ET.fromstring(zf.read(sec_name))
                # 직계 <hp:p>만 순회 (표 셀·글상자 안의 중첩 <hp:p>는 객체 파서가 제자리에서 처리 → 중복 0건!)
                self.sections.append([self._parse_para(p) for p in sroot if _local_tag(p) == "p"])

    def _para_head(self, pid: str | None) -> str:
        h_type, lv, num_id = self.para_shapes.get(pid or "", ("NONE", 0, "0"))
        if h_type == "NONE":
            return ""
        if h_type == "BULLET":
            return self.bullets.get(num_id, "•")
        levels = self.numberings.get(num_id) or self.numberings.get("1") or {}
        return self.bump_number((h_type, num_id), lv, levels)

    def _sub_paras(self, elem: ET.Element) -> list[_Para]:
        return [
            self._parse_para(p)
            for child in elem
            if _local_tag(child) == "subList"
            for p in child
            if _local_tag(p) == "p"
        ]

    def _parse_para(self, p_elem: ET.Element) -> _Para:
        para = _Para(head=self._para_head(p_elem.get("paraPrIDRef")))
        for run in (r for r in p_elem if _local_tag(r) == "run"):
            c_ref = run.get("charPrIDRef", "0")
            for elem in run:
                tag = _local_tag(elem)
                if tag == "t":
                    if elem.text:
                        para.items.append(("t", elem.text, c_ref))
                    for inline in elem:
                        itag = _local_tag(inline)
                        if itag == "tab":
                            para.items.append(("tab",))
                        elif itag == "lineBreak":
                            para.items.append(("br",))
                        elif itag == "nbSpace":
                            para.items.append(("t", "\u00a0", c_ref))
                        elif itag == "fwSpace":
                            para.items.append(("t", "\u2002", c_ref))
                        elif itag == "hyphen":
                            para.items.append(("t", "-", c_ref))
                        # 핵심 버그 수정: <hp:tab/>, <hp:lineBreak/> 뒤 tail 텍스트 100% 보존!
                        if inline.tail:
                            para.items.append(("t", inline.tail, c_ref))
                elif tag == "ctrl":
                    for child in elem:
                        obj = self._parse_obj(child)
                        if obj is not None:
                            para.items.append(("obj", obj))
                else:
                    obj = self._parse_obj(elem)
                    if obj is not None:
                        para.items.append(("obj", obj))
        return para

    def _parse_obj(self, elem: ET.Element) -> _Obj | None:
        tag = _local_tag(elem)

        def _attr_int(parent: ET.Element, child_tag: str, attr: str, default: int) -> int:
            for ch in parent:
                if _local_tag(ch) == child_tag:
                    try:
                        return int(ch.get(attr, str(default)))
                    except ValueError:
                        return default
            return default

        if tag == "tbl":
            rows = int(elem.get("rowCnt", "0"))
            cols = int(elem.get("colCnt", "0"))
            cells = []
            for tr in elem:
                if _local_tag(tr) != "tr":
                    continue
                for tc in tr:
                    if _local_tag(tc) != "tc":
                        continue
                    r_idx = _attr_int(tc, "cellAddr", "rowAddr", 0)
                    c_idx = _attr_int(tc, "cellAddr", "colAddr", 0)
                    r_span = _attr_int(tc, "cellSpan", "rowSpan", 1)
                    c_span = _attr_int(tc, "cellSpan", "colSpan", 1)
                    cells.append((r_idx, c_idx, r_span, c_span, self._sub_paras(tc)))
            return _Obj("table", rows=rows, cols=cols, cells=cells)

        if tag in ("header", "footer", "footNote", "endNote", "hiddenComment"):
            kind_map = {
                "header": "header",
                "footer": "footer",
                "footNote": "footnote",
                "endNote": "endnote",
                "hiddenComment": "comment",
            }
            return _Obj(kind_map[tag], paras=self._sub_paras(elem))

        if tag == "equation":
            script = next((x.text or "" for x in elem if _local_tag(x) == "script"), "")
            return _Obj("equation", text=script)

        if tag == "autoNum":
            fmt = next((x for x in elem if _local_tag(x) == "autoNumFormat"), None)
            prefix = (fmt.get("prefixChar") or "") if fmt is not None else ""
            suffix = (fmt.get("suffixChar") or "") if fmt is not None else ""
            ntype = _HWPX_NUM_KIND.get(fmt.get("type", "DIGIT") if fmt is not None else "DIGIT", 0)
            return _Obj("autonum", text=prefix + _format_num(int(elem.get("num", "0")), ntype) + suffix)

        if tag in ("compose", "dutmal"):
            txt = elem.get("composeText") or next((x.text or "" for x in elem if _local_tag(x) == "mainText"), "")
            return _Obj("overlap" if tag == "compose" else "ruby", text=txt)

        if tag in ("pic", "rect", "ellipse", "line", "arc", "polygon", "curve", "connectLine", "container", "ole", "textart", "video"):
            obj = _Obj("shape", meta={"pics": int(tag == "pic")})
            obj.paras = [p for c in elem if _local_tag(c) == "drawText" for p in self._sub_paras(c)]
            if tag == "container":
                for c in elem:
                    sub = self._parse_obj(c)
                    if sub is not None:
                        if sub.paras or sub.kids:
                            obj.kids.append(sub)
                        obj.meta["pics"] += sub.meta.get("pics", 0)
            if obj.paras or obj.kids:
                obj.kind = "textbox"
            elif obj.meta["pics"]:
                obj.kind = "picture"
            else:
                obj.kind = "drawing"
            return obj

        return None


def _emit_hangul_model(doc: _HangulDocBase) -> ParseResult:
    """통합 한글 모델(_Hwp5Model / _HwpxModel)을 ParseResult(blocks + tables)로 평탄화한다."""
    res = ParseResult()
    cnt: collections.Counter[str] = collections.Counter()
    ord_idx = 0

    def add_block(
        kind: str,
        anchor: str,
        text: str,
        *,
        table_idx: int | None = None,
        row_idx: int | None = None,
    ) -> None:
        nonlocal ord_idx
        clean = normalize_nfc(text).strip()
        if not clean:
            return
        ord_idx += 1
        res.blocks.append(
            ParsedBlock(
                ord=ord_idx,
                kind=kind,
                anchor=anchor,
                text=clean,
                table_idx=table_idx,
                row_idx=row_idx,
            )
        )

    def flatten_para(p: _Para) -> tuple[str, list[_Obj]]:
        parts: list[str] = []
        if p.head and p.head.strip():
            parts.append(p.head + " ")
        later: list[_Obj] = []
        in_ul = False

        for item in p.items:
            tag = item[0]
            if tag == "t":
                text_seg = item[1]
                char_id = item[2]
                ul = (char_id in doc.underlines) and bool(text_seg.strip())
                if ul and not in_ul:
                    parts.append("<u>")
                elif in_ul and not ul:
                    parts.append("</u>")
                parts.append(text_seg)
                in_ul = ul
                continue

            if in_ul:
                parts.append("</u>")
                in_ul = False

            if tag == "tab":
                parts.append("\t")
            elif tag == "br":
                parts.append("\n")
            elif tag == "obj":
                obj: _Obj = item[1]
                if obj.kind in ("layout", "field"):
                    continue
                if obj.kind in ("autonum", "overlap", "ruby"):
                    parts.append(obj.text)
                elif obj.kind == "equation":
                    parts.append(f"⟦수식 {obj.text}⟧")
                elif obj.kind in ("header", "footer", "masterpage", "comment"):
                    later.append(obj)
                elif obj.kind in ("endnote", "footnote"):
                    cnt["note"] += 1
                    obj.meta["no"] = cnt["note"]
                    parts.append(f"⟦주{cnt['note']}⟧")
                    later.append(obj)
                elif obj.kind == "table" and obj.rows * obj.cols > 1:
                    cnt["tbl"] += 1
                    obj.meta["no"] = cnt["tbl"]
                    parts.append(f"⟦표{cnt['tbl']} {obj.rows}×{obj.cols}⟧")
                    later.append(obj)
                else:
                    box_paras = [q for c in obj.cells for q in c[4]] + obj.paras + [q for k in obj.kids for q in k.paras]
                    if len(box_paras) <= 2:
                        flat_list = [flatten_para(q) for q in box_paras]
                        has_nested = any(lt for _, lt in flat_list)
                        short = " ".join(a.strip() for a, _ in flat_list if a.strip()) if not has_nested else None
                    else:
                        short = None
                    if short and len(short) <= 14:
                        parts.append(short)
                    elif box_paras:
                        cnt["box"] += 1
                        obj.meta["no"] = cnt["box"]
                        parts.append(f"⟦상자{cnt['box']}⟧")
                        later.append(obj)
                    elif obj.kind == "picture" or obj.meta.get("pics"):
                        parts.append("⟦그림⟧")

        if in_ul:
            parts.append("</u>")
        return "".join(parts), later

    def walk(paras: list[_Para], where: str, kind: str) -> None:
        for i, p in enumerate(paras, 1):
            text, later = flatten_para(p)
            anchor = f"{where} {i}문단" if where else f"{i}문단"
            add_block(kind, anchor, text)

            for obj in later:
                if obj.kind in ("header", "footer", "masterpage", "comment"):
                    label = {
                        "header": "머리말",
                        "footer": "꼬리말",
                        "masterpage": "바탕쪽",
                        "comment": "숨은설명",
                    }[obj.kind]
                    walk(obj.paras, label, "aside")
                elif obj.kind in ("endnote", "footnote"):
                    walk(obj.paras, f"주{obj.meta['no']}", "endnote")
                elif obj.kind == "table" and obj.rows * obj.cols > 1:
                    tname = f"표{obj.meta['no']}"
                    grid: list[list[str]] = [[""] * obj.cols for _ in range(obj.rows)]
                    inner_objs: list[_Obj] = []
                    for r, c, rs, cs, cell_paras in obj.cells:
                        c_parts: list[str] = []
                        for qp in cell_paras:
                            ft, lt = flatten_para(qp)
                            if ft.strip():
                                c_parts.append(ft.strip())
                            inner_objs.extend(lt)
                        cell_text = normalize_nfc("\n".join(c_parts)).strip()
                        if 0 <= c < obj.cols:
                            # 세로 병합은 아래 행으로 내려 채우고, 가로 병합은 첫 열에만 보관
                            for y in range(max(0, r), min(obj.rows, r + max(1, rs))):
                                grid[y][c] = cell_text
                    ti = len(res.tables)
                    cols = [f"열{j + 1}" for j in range(obj.cols)]
                    res.tables.append(
                        ParsedTable(
                            name=tname,
                            rows_count=obj.rows,
                            cols_count=obj.cols,
                            header_row=None,
                            header_by=None,
                            columns=cols,
                            grid=grid,
                            rownos=list(range(1, obj.rows + 1)),
                        )
                    )
                    # 마크다운 표 요약 블록(kind='table') + 행 단위 검색 블록(kind='row')
                    md_lines: list[str] = []
                    for r_i, row in enumerate(grid):
                        row_line = " | ".join(cell.replace("\n", " ") for cell in row)
                        md_lines.append(f"| {row_line} |")
                        if r_i == 0:
                            md_lines.append("|" + "|".join(["---"] * obj.cols) + "|")
                    if any(any(cell for cell in row) for row in grid):
                        add_block("table", tname, "\n".join(md_lines), table_idx=ti, row_idx=0)
                    for r_i, row in enumerate(grid):
                        if any(row):
                            add_block(
                                "row",
                                f"{tname}!{r_i + 1}행",
                                " | ".join(cell.replace("\n", " ") for cell in row if cell),
                                table_idx=ti,
                                row_idx=r_i,
                            )
                    for inner in inner_objs:
                        in_paras = (
                            [q for c in inner.cells for q in c[4]]
                            + inner.paras
                            + [q for k in inner.kids for q in k.paras]
                        )
                        walk(in_paras, f"{tname} 안", "box")
                else:
                    b_paras = (
                        [q for c in obj.cells for q in c[4]]
                        + obj.paras
                        + [q for k in obj.kids for q in k.paras]
                    )
                    walk(b_paras, f"상자{obj.meta['no']}", "box")

    for sec_i, sec_paras in enumerate(doc.sections, 1):
        prefix = f"{sec_i}절" if len(doc.sections) > 1 else "1절"
        walk(sec_paras, prefix, "para")

    number_questions(res.blocks)
    if not res.blocks:
        res.ingest_status = "empty"
        res.ingest_note = "추출된 텍스트가 없습니다"
    return res


def parse_hwp(path: Path) -> ParseResult:
    """HWP 5.0 파일을 구조화 블록·표·문항 번호와 함께 파싱한다."""
    ole = _OLE2Reader(path.read_bytes())
    model = _Hwp5Model(ole)
    return _emit_hangul_model(model)


def parse_hwpx(path: Path) -> ParseResult:
    """HWPX 파일을 글자 손실 0·중복 0으로 구조화 파싱한다."""
    model = _HwpxModel(path)
    return _emit_hangul_model(model)
