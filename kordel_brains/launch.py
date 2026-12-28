"""Kordel.app이 띄우는 진입점: `python3.12 -I -B launch.py --port 0 --db …`

앱 안의 파이썬은 -I로 돌아서 사용자 셸의 PYTHONPATH나 사용자 폴더의 패키지를 읽지 않는다. 그래서 코드 위치를 여기서 알려 준다.
"""

from __future__ import annotations

import os
import select
import signal
import sys
import threading
import time
from pathlib import Path

APP = Path(__file__).resolve().parents[1]  # Contents/Resources/app
HELPERS = APP.parents[1] / "Helpers"  # Contents/Helpers


def hide_vault_socket() -> None:
    """키체인 소켓은 표준입력으로 들어온다. 사본만 쥐고 표준입력은 비워서, 나중에 띄우는 CLI나 엔진에 소켓이 이어지지 않게 한다."""
    if os.environ.get("KORDEL_VAULT_FD") != "0":
        return
    os.environ["KORDEL_VAULT_FD"] = str(os.dup(0))  # 파이썬이 만든 사본은 자식에게 물려주지 않는다(PEP 446)
    null = os.open("/dev/null", os.O_RDONLY)
    os.dup2(null, 0)
    os.close(null)


def follow_parent() -> None:
    """앱이 강제 종료돼도 뒤에 남지 않는다."""
    parent = os.getppid()

    def wait() -> None:
        kq = select.kqueue()
        try:
            kq.control([select.kevent(parent, select.KQ_FILTER_PROC, select.KQ_EV_ADD, select.KQ_NOTE_EXIT)], 0)
            if os.getppid() == parent:
                kq.control(None, 1)
        except ProcessLookupError:
            pass  # 이미 끝났다
        os.kill(os.getpid(), signal.SIGTERM)
        time.sleep(5)
        os._exit(1)

    threading.Thread(target=wait, daemon=True).start()


def main() -> int:
    hide_vault_socket()
    follow_parent()
    sys.path.insert(0, str(APP))
    for name, tool in (("KORDEL_APPLE_LLM", HELPERS / "apple-llm"), ("KORDEL_LLAMA_SERVER", HELPERS / "engine" / "llama-server")):
        if tool.is_file():
            os.environ[name] = str(tool)
    from sallim_os.maru import run_daemon_cli

    return run_daemon_cli(sys.argv[1:])


if __name__ == "__main__":
    raise SystemExit(main())
