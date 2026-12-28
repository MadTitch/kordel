"""졸업 시험 3: 발송 중 SIGKILL 100회 무작위 강제 종료 시험 -> 이중 발송 0건."""

from __future__ import annotations

import os
import random
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from sallim_os.ledger import Ledger
from sallim_os.native import native_seal

WORKER_SCRIPT = r"""
import os, sys, time
from pathlib import Path
from sallim_os.ledger import Ledger

db_path, witness_path, effect_id, approval_id, send_log, sleep_ms = sys.argv[1:7]
ledger = Ledger(db_path, witness_path=witness_path)

def mock_transport(eff, witness_seq):
    # 실제 네트워크 지연 구간 시뮬레이션
    time.sleep(float(sleep_ms) / 1000.0)
    with open(send_log, "a", encoding="utf-8") as f:
        f.write(f"{eff['id']}|{witness_seq}|{os.getpid()}\n")
        f.flush()
        os.fsync(f.fileno())
    time.sleep(float(sleep_ms) / 1000.0)
    return "DELIVERED"

try:
    ledger.execute_approved_effect(effect_id, approval_id, mock_transport)
    print("OK")
except PermissionError as e:
    print("BLOCKED:", e)
"""


def run_suite_3(trials: int = 100) -> dict:
    checks: list[tuple[str, bool, str]] = []
    rng = random.Random(20261227)
    double_sends = 0
    total_deliveries = 0
    killed_count = 0
    rewind_blocks = 0

    root_dir = str(Path(__file__).resolve().parent.parent)
    env = os.environ.copy()
    env["PYTHONPATH"] = root_dir + (":" + env["PYTHONPATH"] if env.get("PYTHONPATH") else "")

    with tempfile.TemporaryDirectory(prefix="sallim-test-s3-") as tmpdir:
        tmp = Path(tmpdir)
        worker_py = tmp / "sender_worker.py"
        worker_py.write_text(WORKER_SCRIPT, encoding="utf-8")

        db_path = tmp / "ledger.db"
        witness_path = tmp / "independent_witness.db"
        ledger = Ledger(db_path, witness_path=witness_path)
        ledger.create_matter("m:kill", "SIGKILL 시험 건")
        ledger.add_contact("c:parent", "박서연", "문자", "010-5555-6666", status="verified", integ=3)
        env_id = ledger.create_envelope("m:kill", ["sms.send"], ["c:parent"])

        for i in range(trials):
            occ = f"trial-{i:03d}"
            send_log = tmp / f"sent_{i:03d}.log"
            eff = ledger.propose_effect(
                matter_id="m:kill",
                contact_id="c:parent",
                envelope_id=env_id,
                verb="sms.send",
                cls="R2",
                occ=occ,
                purpose="수업 안내",
                body=f"토요반 안내 #{i}",
            )
            seal = native_seal(
                {"effect_id": eff["id"], "digest": eff["digest"], "title": occ, "face": [], "warnings": []},
                headless_test="approve",
                allow_test_env=True,
            )
            app = ledger.approve_effect(eff["id"], seal_token=seal["seal_token"], voice="seal")

            # 매 10회마다 백업 스냅샷 생성 (메인 DB 강제 되감기 공격 시뮬레이션)
            backup_db = tmp / f"backup_{i:03d}.db"
            do_rewind = (i % 10 == 0)
            if do_rewind:
                # WAL 체크포인트 후 백업 복사
                with ledger.connect() as c:
                    c.execute("PRAGMA wal_checkpoint(TRUNCATE)")
                shutil.copy2(db_path, backup_db)

            # 무작위 시점에 SIGKILL 발사
            sleep_ms = rng.randint(20, 60)
            kill_after = rng.uniform(0.015, 0.085)
            proc = subprocess.Popen(
                [sys.executable, "-B", str(worker_py), str(db_path), str(witness_path), eff["id"], app["id"], str(send_log), str(sleep_ms)],
                env=env,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            time.sleep(kill_after)
            if proc.poll() is None:
                os.kill(proc.pid, signal.SIGKILL)
                killed_count += 1
            proc.wait(timeout=10)

            # 백업 되감기 시나리오: 메인 DB만 과거로 되돌려도 외부 독립 증인이 살아 있어 이중 발송을 막아야 함!
            if do_rewind and ledger.witness.lookup(f"m:kill|c:parent|수업 안내|{occ}") is not None:
                for ext in ("-wal", "-shm"):
                    p = Path(str(db_path) + ext)
                    if p.exists():
                        p.unlink()
                shutil.copy2(backup_db, db_path)

            # 재기동 후 동일 effect/approval 재시도 실행 -> 이미 witness가 선점했으면 반드시 차단되어야 함
            retry = subprocess.run(
                [sys.executable, "-B", str(worker_py), str(db_path), str(witness_path), eff["id"], app["id"], str(send_log), "1"],
                env=env,
                capture_output=True,
                text=True,
                timeout=15,
            )
            if do_rewind and "BLOCKED" in retry.stdout:
                rewind_blocks += 1

            deliveries = len(send_log.read_text(encoding="utf-8").splitlines()) if send_log.exists() else 0
            total_deliveries += deliveries
            if deliveries > 1:
                double_sends += 1

            # 다음 회차를 위해 백업 파일 정리
            if backup_db.exists():
                backup_db.unlink()

    checks.append(
        (
            f"발송 중 SIGKILL {trials}회 시험 — 이중 발송 0건",
            double_sends == 0,
            f"trials={trials}, killed={killed_count}, deliveries={total_deliveries}, double_sends={double_sends}, rewind_blocks={rewind_blocks}",
        )
    )
    passed = sum(1 for _, ok, _ in checks if ok)
    return {
        "suite": "3. 발송 중 SIGKILL 100회 강제 종료 시험",
        "passed": passed,
        "total": len(checks),
        "checks": checks,
        "metrics": {
            "trials": trials,
            "killed": killed_count,
            "deliveries": total_deliveries,
            "double_sends": double_sends,
            "rewind_blocks": rewind_blocks,
        },
    }
