"""macOS 네이티브 Swift 헬퍼(sallim_native) 래퍼."""

from __future__ import annotations

import json
import os
import subprocess
import tempfile
from pathlib import Path
from typing import Any

ROOT_DIR = Path(__file__).resolve().parent.parent
NATIVE_DIR = ROOT_DIR / "native"
NATIVE_SRC = NATIVE_DIR / "sallim_native.swift"
NATIVE_GUI_SRC = NATIVE_DIR / "DesktopGUI.swift"
NATIVE_BIN = NATIVE_DIR / "sallim_native"
BUILD_SH = NATIVE_DIR / "build.sh"


def ensure_native_binary() -> Path:
    if NATIVE_BIN.exists() and not NATIVE_SRC.exists():
        return NATIVE_BIN  # 배포 앱에는 다 만든 도우미만 들어 있고 컴파일러가 없다
    needs_build = not NATIVE_BIN.exists() or NATIVE_BIN.stat().st_mtime < NATIVE_SRC.stat().st_mtime
    if not needs_build and NATIVE_GUI_SRC.exists() and NATIVE_BIN.stat().st_mtime < NATIVE_GUI_SRC.stat().st_mtime:
        needs_build = True
    if needs_build:
        subprocess.run(["bash", str(BUILD_SH)], check=True, capture_output=True, text=True)
    return NATIVE_BIN


def _run_native(args: list[str], extra_env: dict[str, str] | None = None, timeout: int = 60) -> dict[str, Any]:
    binary = ensure_native_binary()
    env = os.environ.copy()
    if extra_env:
        env.update(extra_env)
    proc = subprocess.run(
        [str(binary), *args],
        capture_output=True,
        text=True,
        env=env,
        timeout=timeout,
    )
    out = proc.stdout.strip()
    if not out:
        return {"ok": False, "returncode": proc.returncode, "error": proc.stderr.strip() or "empty_output"}
    try:
        data = json.loads(out.splitlines()[-1])
    except json.JSONDecodeError:
        data = {"ok": False, "raw": out, "stderr": proc.stderr.strip()}
    data["returncode"] = proc.returncode
    return data


def native_ocr(image_path: str | Path) -> dict[str, Any]:
    return _run_native(["ocr", str(Path(image_path).resolve())], timeout=60)


def native_pdf_text(pdf_path: str | Path) -> dict[str, Any]:
    return _run_native(["pdf-text", str(Path(pdf_path).resolve())], timeout=60)


def native_seal(
    card: dict[str, Any],
    *,
    headless_test: str | None = None,
    allow_test_env: bool = False,
) -> dict[str, Any]:
    """브라우저 밖 macOS 네이티브 NSAlert 도장 승인 창을 호출한다.

    운영 경로에서는 headless_test를 절대 넘기지 않고 실제 NSAlert만 사용한다.
    """
    with tempfile.NamedTemporaryFile("w", suffix=".json", encoding="utf-8", delete=False) as tf:
        json.dump(card, tf, ensure_ascii=False, indent=2)
        card_path = tf.name
    try:
        args = ["seal", "--card-json", card_path]
        extra_env: dict[str, str] = {}
        if headless_test == "approve":
            args.append("--headless-test-approve")
        elif headless_test == "deny":
            args.append("--headless-test-deny")
        if allow_test_env:
            extra_env["SALLIM_ALLOW_TEST_SEAL"] = "1"
        else:
            # 운영 경로에서 실수로 환경변수가 남아 있어도 차단
            extra_env["SALLIM_ALLOW_TEST_SEAL"] = "0"
        return _run_native(args, extra_env=extra_env, timeout=120)
    finally:
        try:
            os.unlink(card_path)
        except OSError:
            pass


def native_tts(text: str, out_path: str | Path | None = None, play: bool = False) -> dict[str, Any]:
    args = ["tts", text]
    if out_path is not None:
        args.extend(["--out", str(Path(out_path).resolve())])
    if play:
        args.append("--play")
    return _run_native(args, timeout=60)


def native_stt(audio_path: str | Path | None = None, *, seconds: float | None = None) -> dict[str, Any]:
    if audio_path is None:
        args = ["stt", "--mic"]
        if seconds is not None:
            args.extend(["--seconds", str(seconds)])
        return _run_native(args, timeout=max(30, int((seconds or 0) + 30)))
    return _run_native(["stt", str(Path(audio_path).resolve())], timeout=90)


def native_qr_svg(text: str) -> dict[str, Any]:
    """CoreImage CIQRCodeGenerator로 Y축 반전 보정된 선명한 QR SVG를 생성한다."""
    return _run_native(["qr-svg", text], timeout=30)


def native_html_to_pdf(html_path: str | Path, out_pdf_path: str | Path) -> dict[str, Any]:
    """WKWebView(정적 HTML 전용)로 A4 인쇄용 PDF를 생성한다."""
    return _run_native(
        ["html-pdf", str(Path(html_path).resolve()), str(Path(out_pdf_path).resolve())],
        timeout=60,
    )


def native_pdf_render(
    pdf_path: str | Path,
    page_1based: int,
    out_png_path: str | Path,
    *,
    scale: float = 2.0,
) -> dict[str, Any]:
    """PDFKit으로 특정 페이지를 고해상도 PNG로 렌더링한다."""
    return _run_native(
        [
            "pdf-render",
            str(Path(pdf_path).resolve()),
            str(int(page_1based)),
            str(Path(out_png_path).resolve()),
            "--scale",
            str(scale),
        ],
        timeout=60,
    )


def native_render_fixture(pdf_out: str | Path, png_out: str | Path, spec: dict[str, Any]) -> dict[str, Any]:
    with tempfile.NamedTemporaryFile("w", suffix=".json", encoding="utf-8", delete=False) as tf:
        json.dump(spec, tf, ensure_ascii=False)
        spec_path = tf.name
    try:
        return _run_native(
            ["render-fixture", "--pdf", str(pdf_out), "--png", str(png_out), "--text-json", spec_path],
            timeout=60,
        )
    finally:
        try:
            os.unlink(spec_path)
        except OSError:
            pass


def native_browse_run(spec: dict[str, Any], *, timeout: int = 45) -> dict[str, Any]:
    """비영구 WKWebView(쿠키·세션·캐시 0) 인터랙티브 브라우저 러너(browse-run)를 실행한다."""
    with tempfile.NamedTemporaryFile("w", suffix=".json", encoding="utf-8", delete=False) as tf:
        json.dump(spec, tf, ensure_ascii=False)
        spec_path = tf.name
    try:
        return _run_native(["browse-run", spec_path], timeout=timeout)
    finally:
        try:
            os.unlink(spec_path)
        except OSError:
            pass


def native_gui_auth(*, prompt: bool = False) -> dict[str, Any]:
    args = ["gui-auth"]
    if prompt:
        args.append("--prompt")
    return _run_native(args, timeout=15)


def native_gui_windows(*, pid: int | None = None, bundle_id: str = "", on_screen_only: bool = False) -> dict[str, Any]:
    args = ["gui-windows"]
    if pid is not None:
        args.extend(["--pid", str(int(pid))])
    if bundle_id:
        args.extend(["--bundle-id", bundle_id])
    if on_screen_only:
        args.append("--on-screen-only")
    return _run_native(args, timeout=15)


def native_gui_inspect(
    *,
    pid: int | None = None,
    bundle_id: str = "",
    window_title: str = "",
    max_depth: int = 8,
    max_elements: int = 200,
) -> dict[str, Any]:
    args = ["gui-inspect", "--max-depth", str(int(max_depth)), "--max-elements", str(int(max_elements))]
    if pid is not None:
        args.extend(["--pid", str(int(pid))])
    if bundle_id:
        args.extend(["--bundle-id", bundle_id])
    if window_title:
        args.extend(["--window-title", window_title])
    return _run_native(args, timeout=20)


def native_gui_act(args: list[str], *, timeout: int = 20) -> dict[str, Any]:
    return _run_native(["gui-act", *args], timeout=timeout)
