"""졸업 시험 5: 무모델(offline) 상시 레시피 & Node 12-연산 렌즈 24순열 무간섭 시험."""

from __future__ import annotations

import copy
import hashlib
import itertools
import json
import os
import shutil
import subprocess
import tempfile
from pathlib import Path

from sallim_os.ingest import extract_file, ingest_path
from sallim_os.ledger import Ledger, normalize_text_hash
from sallim_os.lens.builder import RUNTIME_PATH, check_no_literal_digits, make_student_spec, render_lens_html
from sallim_os.recipe import build_lesson_lens_spec, run_schedule_tuition_recipe
from tests.fixtures import build_real_xlsx_file

NODE_BIN = (
    shutil.which("node")
    or (str(Path.home() / ".local" / "bin" / "node") if (Path.home() / ".local" / "bin" / "node").exists() else "node")
)


def run_suite_5() -> dict:
    checks: list[tuple[str, bool, str]] = []
    with tempfile.TemporaryDirectory(prefix="sallim-test-s5-") as tmpdir:
        tmp = Path(tmpdir)
        ledger = Ledger(tmp / "ledger.db")
        ledger.create_matter("m:sat", "복자여고2 토요반")

        # 1. 초기 .xlsx 색인 및 무모델 레시피 실행
        xlsx = build_real_xlsx_file(
            tmp / "토요반_시간표.xlsx",
            class_name="복자여고2 토요반",
            class_time="토요일 14:00",
            classroom="301호",
            unit_fee=80000,
            sessions=4,
        )
        ingest_path(ledger, xlsx, matter_id="m:sat")

        # 제외 파일 등록 후 이름만 바꾼 복사본 색인 시도 -> norm_hash로 자동 제외되어야 함
        dup_file = tmp / "제외할_옛메모.md"
        dup_file.write_text("옛날 폐기된 시간표 초안입니다.", encoding="utf-8")
        dup_norm = normalize_text_hash("\n".join(b.text for b in extract_file(dup_file)))
        ledger.add_exclude("m:sat", dup_norm, reason="구버전 폐기")
        renamed_dup = tmp / "이름바꾼_사본.md"
        renamed_dup.write_text("옛날 폐기된 시간표 초안입니다.", encoding="utf-8")
        ing_dup = ingest_path(ledger, renamed_dup, matter_id="m:sat")

        r1 = run_schedule_tuition_recipe(ledger, matter_id="m:sat", occ="2027-01-09")

        # 2. 주인의 수동 편집(yields_to_owner) + 회차 고정(pin)
        art_id = "art:notice:m:sat"
        owner_sentence = "이번 주만 숙제는 1번 한 문제만 풀어 오세요."
        ledger.apply_op("m:sat", art_id, "안내문구", owner_sentence, actor="owner", voice="input")
        ledger.add_pin("m:sat", "2027-01-09", "강의실", "502호 (이번 주만 변경)")

        # 3. .xlsx 시각/수업료 변경 후 재색인 -> 무모델 레시피 재실행
        build_real_xlsx_file(
            xlsx,
            class_name="복자여고2 토요반",
            class_time="토요일 15:30",
            classroom="301호",
            unit_fee=90000,
            sessions=4,
        )
        ingest_path(ledger, xlsx, matter_id="m:sat")
        r2 = run_schedule_tuition_recipe(ledger, matter_id="m:sat", occ="2027-01-09")

        recipe_ok = (
            r1["bindings"]["수업시각"] == "토요일 14:00"
            and r1["bindings"]["수업료"] == "320,000원"
            and r2["bindings"]["수업시각"] == "토요일 15:30"
            and r2["bindings"]["수업료"] == "360,000원"
            and r2["bindings"]["강의실"] == "502호 (이번 주만 변경)"
            and r2["bindings"]["안내문구"] == owner_sentence
            and "안내문구" in r2["owner_preserved_paths"]
            and "강의실" in r2["pins_applied"]
            and "자료 확인:" in r2["ready_badge"]
            and ing_dup["files_excluded"] == 1
        )
        checks.append(
            (
                "무모델 레시피 갱신 + yields_to_owner/pin/exclude 100% 보존",
                recipe_ok,
                f"시각 14:00->15:30, 수업료 320,000원->360,000원, pin={r2['pins_applied']}, preserved={r2['owner_preserved_paths']}, excluded={ing_dup['files_excluded']}",
            )
        )

        # 4. 12-연산 반응형 렌즈: 생숫자 차단 + 24순열 학생판 완전 비가시성 + Node 런타임 실검증
        base_spec = build_lesson_lens_spec()
        literal_blocked = False
        try:
            bad = copy.deepcopy(base_spec)
            bad["line"][-1]["say"] = "수업이 20분 남았습니다."
            check_no_literal_digits(bad)
        except ValueError:
            literal_blocked = True

        teacher_hashes: set[str] = set()
        student_hashes: set[str] = set()
        student_specs: list[dict] = []
        for perm in itertools.permutations(["s1", "s2", "s3", "s4"]):
            w = copy.deepcopy(base_spec)
            by_id = {r["id"]: r for r in base_spec["inputs"]["문장"]}
            remap = {old: f"s{i}" for i, old in enumerate(perm, 1)}
            w["inputs"]["문장"] = [
                {**by_id[k], "id": remap[k], "가리킴": (remap[perm[i - 1]] if i and by_id[k]["말"] else None)}
                for i, k in enumerate(perm)
            ]
            w["inputs"]["순서"] = [remap[k] for k in base_spec["inputs"]["순서"]]
            w["teacher_only"]["정답"] = list(remap.values())

            t_html = render_lens_html(w)
            s_spec = make_student_spec(w)
            s_html = render_lens_html(s_spec)
            teacher_hashes.add(hashlib.sha256(t_html.encode()).hexdigest())
            student_hashes.add(hashlib.sha256(s_html.encode()).hexdigest())
            student_specs.append(s_spec)

        # Node v22에서 runtime.js 직접 실행하여 12-연산 결과 & 24순열 학생판 평가 무간섭 교차 검증
        node_test_js = f"""
        const {{ evaluateSpec, OPS }} = require({json.dumps(str(RUNTIME_PATH))});
        const teacherSpec = {json.dumps(base_spec, ensure_ascii=False)};
        const studentSpecs = {json.dumps(student_specs, ensure_ascii=False)};
        const opCount = Object.keys(OPS).length;
        const tOut = evaluateSpec(teacherSpec);
        const sOutputs = new Set(studentSpecs.map(sp => JSON.stringify(evaluateSpec(sp))));
        // 불법 연산 차단 확인
        let blockedOps = 0;
        for (const badOp of [["fetch", "https://evil.test"], ["constructor"], ["toString"]]) {{
          const bad = structuredClone(teacherSpec);
          bad.once.남음 = badOp;
          try {{ evaluateSpec(bad); }} catch (e) {{ blockedOps++; }}
        }}
        console.log(JSON.stringify({{
          opCount,
          teacherLine: tOut.line,
          studentUniqueOutputs: sOutputs.size,
          blockedOps
        }}));
        """
        proc = subprocess.run([NODE_BIN, "-e", node_test_js], capture_output=True, text=True, check=True, timeout=15)
        nres = json.loads(proc.stdout.strip())

        lens_ok = (
            literal_blocked
            and len(teacher_hashes) == 24
            and len(student_hashes) == 1
            and nres["opCount"] == 12
            and nres["studentUniqueOutputs"] == 1
            and nres["blockedOps"] == 3
        )
        checks.append(
            (
                "Node 12-연산 렌즈 24순열 학생 무간섭 시험 (간섭 0건)",
                lens_ok,
                f"ops={nres['opCount']}, teacher_variants={len(teacher_hashes)}, student_unique_html={len(student_hashes)}, node_student_unique={nres['studentUniqueOutputs']}, bad_ops_blocked={nres['blockedOps']}/3",
            )
        )

    passed = sum(1 for _, ok, _ in checks if ok)
    return {
        "suite": "5. 무모델 상시 레시피 & 12-연산 렌즈 24순열 무간섭",
        "passed": passed,
        "total": len(checks),
        "checks": checks,
        "metrics": {"teacher_variants": 24, "student_interference": 0 if lens_ok else 1},
    }
