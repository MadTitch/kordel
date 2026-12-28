"""PDF 구조 파서 — 문단 분할 · 스캔본(needs_ocr) 정직 감지 · macOS 온디바이스 Vision OCR."""

from __future__ import annotations

import json
import subprocess
import tempfile
from pathlib import Path

from ..native import ensure_native_binary, native_ocr, native_pdf_render, native_pdf_text
from .common import ParsedBlock, ParseResult, normalize_nfc, number_questions

# macOS 온디바이스 PDFKit → Vision OCR 경량 Swift 스크립트 (네이티브 pdf-render 부재 시 폴백)
_SWIFT_PDF_OCR_SCRIPT = r"""
import Foundation
import PDFKit
import Vision
import AppKit

let args = CommandLine.arguments
guard args.count >= 2 else {
    print("{\"ok\":false,\"error\":\"missing pdf path\"}")
    exit(1)
}
let url = URL(fileURLWithPath: args[1])
guard let doc = PDFDocument(url: url) else {
    print("{\"ok\":false,\"error\":\"cannot open pdf\"}")
    exit(1)
}
var pagesOut: [[String: Any]] = []
for i in 0..<doc.pageCount {
    guard let page = doc.page(at: i) else { continue }
    let bounds = page.bounds(for: .mediaBox)
    let scale: CGFloat = 2.0
    let w = max(1, Int(bounds.width * scale))
    let h = max(1, Int(bounds.height * scale))
    guard let ctx = CGContext(
        data: nil, width: w, height: h, bitsPerComponent: 8, bytesPerRow: 0,
        space: CGColorSpaceCreateDeviceRGB(),
        bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue
    ) else { continue }
    ctx.setFillColor(CGColor(red: 1, green: 1, blue: 1, alpha: 1))
    ctx.fill(CGRect(x: 0, y: 0, width: w, height: h))
    ctx.scaleBy(x: scale, y: scale)
    page.draw(with: .mediaBox, to: ctx)
    guard let cgImg = ctx.makeImage() else { continue }

    var lines: [String] = []
    let req = VNRecognizeTextRequest { r, _ in
        if let obs = r.results as? [VNRecognizedTextObservation] {
            for o in obs {
                if let top = o.topCandidates(1).first {
                    lines.append(top.string)
                }
            }
        }
    }
    req.recognitionLevel = .accurate
    req.recognitionLanguages = ["ko-KR", "en-US"]
    req.usesLanguageCorrection = true
    let handler = VNImageRequestHandler(cgImage: cgImg, options: [:])
    try? handler.perform([req])
    pagesOut.append(["page": i + 1, "text": lines.joined(separator: "\n")])
}
let payload: [String: Any] = ["ok": true, "pages": pagesOut]
if let data = try? JSONSerialization.data(withJSONObject: payload),
   let s = String(data: data, encoding: .utf8) {
    print(s)
}
"""


def _split_page_chunks(text: str, max_chars: int = 500) -> list[str]:
    """긴 PDF 한 쪽 텍스트를 검색하기 좋은 문단 크기(약 420~500자)로 나눈다."""
    lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
    if not lines:
        return []
    full = "\n".join(lines)
    if len(full) <= max_chars + 150:
        return [full]

    chunks: list[str] = []
    buf: list[str] = []
    buf_len = 0
    for ln in lines:
        if buf and buf_len + len(ln) + 1 > max_chars:
            chunks.append("\n".join(buf))
            buf = [ln]
            buf_len = len(ln)
        else:
            buf.append(ln)
            buf_len += len(ln) + 1
    if buf:
        chunks.append("\n".join(buf))
    return chunks


def _ocr_pdf_pages(path: Path, page_count: int) -> list[dict[str, object]]:
    """스캔 PDF 각 쪽을 macOS 온디바이스 Vision OCR로 읽는다.

    1) sallim_native에 pdf-render가 있으면(병합 후) 우선 사용 → native_ocr
    2) 없으면 macOS 내장 swift(PDFKit + Vision) 온디바이스 폴백 사용
    """
    # 1) sallim_native pdf-render(native_pdf_render) 최우선 사용
    if page_count > 0:
        try:
            ensure_native_binary()
            with tempfile.TemporaryDirectory(prefix="sallim-pdf-ocr-") as tmpdir:
                tmp = Path(tmpdir)
                first_png = tmp / "page_1.png"
                probe = native_pdf_render(path, 1, first_png, scale=2.0)
                if probe.get("ok") and first_png.exists():
                    pages_out: list[dict[str, object]] = []
                    for pno in range(1, page_count + 1):
                        png = first_png if pno == 1 else (tmp / f"page_{pno}.png")
                        if pno > 1:
                            r = native_pdf_render(path, pno, png, scale=2.0)
                            if not r.get("ok") or not png.exists():
                                continue
                        ocr = native_ocr(png)
                        if ocr.get("ok"):
                            txt = "\n".join(
                                normalize_nfc(b.get("text", "")).strip()
                                for b in ocr.get("blocks", [])
                                if b.get("text", "").strip()
                            )
                            pages_out.append({"page": pno, "text": txt})
                    return pages_out
        except Exception:
            pass

    # 2) macOS 온디바이스 swift(PDFKit + Vision) 폴백
    try:
        proc = subprocess.run(
            ["/usr/bin/swift", "-", str(path.resolve())],
            input=_SWIFT_PDF_OCR_SCRIPT,
            capture_output=True,
            text=True,
            timeout=120,
        )
        out = proc.stdout.strip()
        if proc.returncode == 0 and out:
            data = json.loads(out.splitlines()[-1])
            if data.get("ok"):
                return list(data.get("pages", []))
    except Exception:
        pass
    return []


def parse_pdf(path: Path, *, ocr_scans: bool = False) -> ParseResult:
    """PDF 텍스트 추출 + 스캔본(needs_ocr) 감지 + 선택적 Vision OCR 색인."""
    res_raw = native_pdf_text(path)
    if not res_raw.get("ok"):
        raise RuntimeError(f"PDFKit extraction failed: {res_raw}")

    pages = res_raw.get("pages", [])
    page_count = int(res_raw.get("page_count", len(pages)))
    out = ParseResult()

    non_ws_chars = sum(len("".join(normalize_nfc(p.get("text", "")).split())) for p in pages)
    avg_chars = (non_ws_chars / page_count) if page_count > 0 else 0.0

    # 스캔본 판정: 글자가 0자이거나 페이지당 평균 12자 미만
    is_scan = page_count > 0 and (non_ws_chars == 0 or avg_chars < 12.0)

    if is_scan:
        if not ocr_scans:
            out.ingest_status = "needs_ocr"
            out.ingest_note = f"글자 없는 스캔본 PDF ({page_count}쪽, 추출 {non_ws_chars}자) — Vision OCR 필요"
            return out

        ocr_pages = _ocr_pdf_pages(path, page_count)
        ord_idx = 0
        for op in ocr_pages:
            pno = int(op.get("page", 1))
            txt = normalize_nfc(str(op.get("text", ""))).strip()
            if not txt:
                continue
            for ci, chunk in enumerate(_split_page_chunks(txt), 1):
                ord_idx += 1
                anchor = f"{pno}쪽" if ci == 1 else f"{pno}쪽 {ci}문단"
                out.blocks.append(
                    ParsedBlock(
                        ord=ord_idx,
                        kind="pdf_ocr",
                        anchor=anchor,
                        text=f"[OCR] {chunk}",
                    )
                )
        if not out.blocks:
            out.ingest_status = "needs_ocr"
            out.ingest_note = f"Vision OCR 시도 후에도 텍스트 미추출 ({page_count}쪽)"
            return out
        number_questions(out.blocks)
        out.ingest_status = "indexed"
        out.ingest_note = f"Vision OCR 색인 완료 ({page_count}쪽, {len(out.blocks)}블록)"
        return out

    ord_idx = 0
    for p in pages:
        pno = int(p.get("page", 1))
        txt = normalize_nfc(p.get("text", "")).strip()
        if not txt:
            continue
        chunks = _split_page_chunks(txt)
        for ci, chunk in enumerate(chunks, 1):
            ord_idx += 1
            anchor = p.get("anchor", f"{pno}쪽") if len(chunks) == 1 else f"{pno}쪽 {ci}문단"
            out.blocks.append(
                ParsedBlock(
                    ord=ord_idx,
                    kind="pdf_page",
                    anchor=anchor,
                    text=chunk,
                )
            )

    if not out.blocks:
        out.ingest_status = "needs_ocr" if page_count > 0 else "empty"
        out.ingest_note = "추출된 텍스트 없음"
    else:
        number_questions(out.blocks)
    return out
