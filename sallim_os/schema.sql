-- 살림 × 이음 (Sallim × Ieum) M0·M1·M2·M4 통합 단일 기록자 SQLite 장부 스키마
-- STRICT 테이블 + SHA-256 해시 사슬 + 트리거 방어선 + moved 뷰 + FTS5 한국어 2-gram 색인 + 개별 DEK
-- Stage 2 확장: doc_table, brain_run, run_step, wake v2, note, paired_device, scout_plan/job/web_fact, export_record/cert

PRAGMA foreign_keys = ON;
PRAGMA recursive_triggers = ON;
PRAGMA secure_delete = ON;

-- 1. 메타 / 집 세대 상태
CREATE TABLE IF NOT EXISTS home_state (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    home_id TEXT NOT NULL,
    epoch INTEGER NOT NULL DEFAULT 1,
    outbound_enabled INTEGER NOT NULL DEFAULT 1 CHECK (outbound_enabled IN (0, 1)),
    witness_path TEXT NOT NULL DEFAULT '',
    updated_at INTEGER NOT NULL
) STRICT;

CREATE TRIGGER IF NOT EXISTS home_epoch_monotonic
BEFORE UPDATE OF epoch ON home_state
WHEN NEW.epoch < OLD.epoch
BEGIN
    SELECT RAISE(ABORT, 'home epoch cannot decrease');
END;

-- 2. 추가 전용(Append-only) SHA-256 해시 사슬 사건 장부
CREATE TABLE IF NOT EXISTS event (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    at INTEGER NOT NULL,
    epoch INTEGER NOT NULL,
    actor TEXT NOT NULL CHECK (actor IN ('owner', 'steward', 'maker', 'gate', 'witness', 'world', 'system')),
    voice TEXT NOT NULL CHECK (voice IN ('seal', 'input', 'live', 'device', 'channel', 'none')),
    kind TEXT NOT NULL,
    matter_id TEXT,
    body_json TEXT NOT NULL CHECK (json_valid(body_json)),
    prev_hash TEXT NOT NULL,
    curr_hash TEXT NOT NULL UNIQUE,
    device_id TEXT,
    device_seq INTEGER,
    CHECK ((device_id IS NULL) = (device_seq IS NULL))
) STRICT;

CREATE UNIQUE INDEX IF NOT EXISTS idx_event_device_seq
    ON event(device_id, device_seq) WHERE device_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_event_matter ON event(matter_id, seq);

CREATE TRIGGER IF NOT EXISTS event_chain_link
BEFORE INSERT ON event
WHEN NEW.prev_hash <> COALESCE(
    (SELECT curr_hash FROM event ORDER BY seq DESC LIMIT 1),
    '0000000000000000000000000000000000000000000000000000000000000000'
)
BEGIN
    SELECT RAISE(ABORT, 'event hash chain broken: prev_hash mismatch');
END;

CREATE TRIGGER IF NOT EXISTS event_no_update
BEFORE UPDATE ON event
BEGIN
    SELECT RAISE(ABORT, 'event ledger is append-only (no UPDATE)');
END;

CREATE TRIGGER IF NOT EXISTS event_no_delete
BEFORE DELETE ON event
BEGIN
    SELECT RAISE(ABORT, 'event ledger is append-only (no DELETE)');
END;

-- 3. 건 (Matter) — locked=1 잠긴 서랍 포함
CREATE TABLE IF NOT EXISTS matter (
    id TEXT PRIMARY KEY,
    title TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'waiting', 'done', 'dropped')),
    locked INTEGER NOT NULL DEFAULT 0 CHECK (locked IN (0, 1)),
    hush INTEGER NOT NULL DEFAULT 0 CHECK (hush IN (0, 1)),
    purposes_json TEXT NOT NULL DEFAULT '[]' CHECK (json_valid(purposes_json)),
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    updated_seq INTEGER NOT NULL DEFAULT 0
) STRICT;

-- 4. 사물/건별 개별 암호화 열쇠 (DEK — forget 시 열쇠만 파기하여 해시 사슬 유지)
CREATE TABLE IF NOT EXISTS dek (
    id TEXT PRIMARY KEY,
    matter_id TEXT NOT NULL REFERENCES matter(id),
    key_material BLOB,
    created_at INTEGER NOT NULL,
    shredded_at INTEGER,
    CHECK ((key_material IS NULL) = (shredded_at IS NOT NULL))
) STRICT;

CREATE TRIGGER IF NOT EXISTS dek_no_revive
BEFORE UPDATE ON dek
WHEN OLD.shredded_at IS NOT NULL AND NEW.key_material IS NOT NULL
BEGIN
    SELECT RAISE(ABORT, 'shredded DEK cannot be revived');
END;

-- 5. 원본 파일 참조 (무파괴 store='ref' 기본 + 색인 상태/중복 연결)
CREATE TABLE IF NOT EXISTS blob (
    id TEXT PRIMARY KEY,
    matter_id TEXT NOT NULL REFERENCES matter(id),
    store TEXT NOT NULL DEFAULT 'ref' CHECK (store IN ('ref', 'copy')),
    path TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    size INTEGER NOT NULL,
    mtime INTEGER NOT NULL,
    mime TEXT NOT NULL,
    norm_hash TEXT NOT NULL,
    ingested_at INTEGER NOT NULL,
    ingest_status TEXT NOT NULL DEFAULT 'indexed' CHECK (ingest_status IN ('indexed', 'needs_ocr', 'failed', 'empty', 'unsupported')),
    same_as_blob_id TEXT,
    ingest_note TEXT NOT NULL DEFAULT ''
) STRICT;

CREATE INDEX IF NOT EXISTS idx_blob_matter ON blob(matter_id);
CREATE INDEX IF NOT EXISTS idx_blob_norm ON blob(norm_hash);
CREATE INDEX IF NOT EXISTS idx_blob_sha ON blob(matter_id, sha256);

-- 6. 아티팩트 / 카드 자리 (placed_by='owner' 자리는 AI가 이동/덮어쓰기 불가)
CREATE TABLE IF NOT EXISTS artifact (
    id TEXT PRIMARY KEY,
    matter_id TEXT NOT NULL REFERENCES matter(id),
    title TEXT NOT NULL,
    kind TEXT NOT NULL DEFAULT 'card',
    placed_by TEXT NOT NULL DEFAULT 'ai' CHECK (placed_by IN ('owner', 'ai')),
    slot_pos INTEGER NOT NULL DEFAULT 0,
    pinned INTEGER NOT NULL DEFAULT 0 CHECK (pinned IN (0, 1)),
    content TEXT NOT NULL DEFAULT '',
    checked_at TEXT,
    last_actor TEXT NOT NULL DEFAULT 'owner' CHECK (last_actor IN ('owner', 'ai', 'maker', 'steward')),
    updated_at INTEGER NOT NULL
) STRICT;

CREATE TRIGGER IF NOT EXISTS artifact_owner_place_guard
BEFORE UPDATE ON artifact
WHEN OLD.placed_by = 'owner'
  AND NEW.last_actor <> 'owner'
  AND (
    NEW.slot_pos <> OLD.slot_pos
    OR NEW.pinned <> OLD.pinned
    OR NEW.title <> OLD.title
    OR NEW.placed_by <> 'owner'
  )
BEGIN
    SELECT RAISE(ABORT, 'AI cannot move or rename owner-placed artifact');
END;

-- 7. 구조화 사실 (Fact, grade 0..4, source_blob_id + anchor + optional dek_id 암호화)
CREATE TABLE IF NOT EXISTS fact (
    id TEXT PRIMARY KEY,
    matter_id TEXT NOT NULL REFERENCES matter(id),
    key TEXT NOT NULL,
    value TEXT,
    ciphertext BLOB,
    grade INTEGER NOT NULL CHECK (grade BETWEEN 0 AND 4),
    source_blob_id TEXT REFERENCES blob(id),
    anchor TEXT NOT NULL,
    dek_id TEXT REFERENCES dek(id),
    checked_at TEXT,
    superseded_by TEXT REFERENCES fact(id),
    created_seq INTEGER NOT NULL DEFAULT 0,
    updated_seq INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL
) STRICT;

CREATE INDEX IF NOT EXISTS idx_fact_matter_key ON fact(matter_id, key);
CREATE INDEX IF NOT EXISTS idx_fact_anchor ON fact(matter_id, anchor);

CREATE TRIGGER IF NOT EXISTS fact_no_web_namespace
BEFORE INSERT ON fact
WHEN NEW.id GLOB 'web:*'
BEGIN
    SELECT RAISE(ABORT, 'WEB_UNTRUSTED: web:* facts cannot be stored in fact table');
END;

-- 8. 문서/셀 단위 편집 연산 (op) — yields_to_owner=1이면 주인이 고친 자리를 AI가 덮어쓸 수 없음
CREATE TABLE IF NOT EXISTS op (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    matter_id TEXT NOT NULL REFERENCES matter(id),
    artifact_id TEXT NOT NULL REFERENCES artifact(id),
    path TEXT NOT NULL,
    old_val TEXT,
    new_val TEXT NOT NULL,
    actor TEXT NOT NULL CHECK (actor IN ('owner', 'steward', 'maker', 'ai')),
    voice TEXT NOT NULL CHECK (voice IN ('seal', 'input', 'live', 'none')),
    yields_to_owner INTEGER NOT NULL DEFAULT 1 CHECK (yields_to_owner IN (0, 1)),
    unseen INTEGER NOT NULL DEFAULT 0 CHECK (unseen IN (0, 1)),
    event_seq INTEGER NOT NULL REFERENCES event(seq),
    undoes_op_id INTEGER REFERENCES op(id),
    created_at INTEGER NOT NULL
) STRICT;

CREATE INDEX IF NOT EXISTS idx_op_art_path ON op(artifact_id, path, id);

CREATE TRIGGER IF NOT EXISTS op_yields_to_owner_guard
BEFORE INSERT ON op
WHEN NEW.actor <> 'owner'
  AND NEW.yields_to_owner = 1
  AND COALESCE(
    (SELECT actor FROM op WHERE artifact_id = NEW.artifact_id AND path = NEW.path ORDER BY id DESC LIMIT 1),
    ''
  ) = 'owner'
BEGIN
    SELECT RAISE(ABORT, 'op_yields_to_owner: AI/recipe cannot overwrite owner-edited path');
END;

-- 9. 회차별 예외 고정 (Pin)
CREATE TABLE IF NOT EXISTS pin (
    id TEXT PRIMARY KEY,
    matter_id TEXT NOT NULL REFERENCES matter(id),
    occ TEXT NOT NULL,
    key TEXT NOT NULL,
    value TEXT NOT NULL,
    actor TEXT NOT NULL CHECK (actor = 'owner'),
    active INTEGER NOT NULL DEFAULT 1 CHECK (active IN (0, 1)),
    created_at INTEGER NOT NULL,
    UNIQUE(matter_id, occ, key)
) STRICT;

-- 10. 정규화 해시 기반 제외 목록 (Exclude)
CREATE TABLE IF NOT EXISTS exclude (
    id TEXT PRIMARY KEY,
    matter_id TEXT NOT NULL REFERENCES matter(id),
    norm_hash TEXT NOT NULL,
    reason TEXT NOT NULL DEFAULT '',
    actor TEXT NOT NULL CHECK (actor = 'owner'),
    active INTEGER NOT NULL DEFAULT 1 CHECK (active IN (0, 1)),
    created_at INTEGER NOT NULL,
    UNIQUE(matter_id, norm_hash)
) STRICT;

-- 11. 파생 산출물 (view_artifact) — {f:anchor} 외 생숫자 직접 삽입 차단 트리거
CREATE TABLE IF NOT EXISTS view_artifact (
    id TEXT PRIMARY KEY,
    matter_id TEXT NOT NULL REFERENCES matter(id),
    occ TEXT NOT NULL,
    template TEXT NOT NULL,
    rendered TEXT NOT NULL,
    checked_at TEXT,
    input_gen INTEGER NOT NULL DEFAULT 1,
    stale INTEGER NOT NULL DEFAULT 0 CHECK (stale IN (0, 1)),
    created_at INTEGER NOT NULL
) STRICT;

CREATE TRIGGER IF NOT EXISTS view_artifact_no_raw_digits_insert
BEFORE INSERT ON view_artifact
WHEN EXISTS (
    WITH RECURSIVE s(txt) AS (
        SELECT NEW.template
        UNION ALL
        SELECT substr(txt, 1, instr(txt, '{f:') - 1) ||
               CASE WHEN instr(substr(txt, instr(txt, '{f:')), '}') > 0
                    THEN substr(txt, instr(txt, '{f:') + instr(substr(txt, instr(txt, '{f:')), '}'))
                    ELSE '' END
        FROM s WHERE instr(txt, '{f:') > 0
    )
    SELECT 1 FROM s WHERE instr(txt, '{f:') = 0 AND txt GLOB '*[0-9]*'
)
BEGIN
    SELECT RAISE(ABORT, 'raw digits forbidden in view_artifact.template outside {f:anchor}');
END;

CREATE TRIGGER IF NOT EXISTS view_artifact_no_raw_digits_update
BEFORE UPDATE OF template ON view_artifact
WHEN EXISTS (
    WITH RECURSIVE s(txt) AS (
        SELECT NEW.template
        UNION ALL
        SELECT substr(txt, 1, instr(txt, '{f:') - 1) ||
               CASE WHEN instr(substr(txt, instr(txt, '{f:')), '}') > 0
                    THEN substr(txt, instr(txt, '{f:') + instr(substr(txt, instr(txt, '{f:')), '}'))
                    ELSE '' END
        FROM s WHERE instr(txt, '{f:') > 0
    )
    SELECT 1 FROM s WHERE instr(txt, '{f:') = 0 AND txt GLOB '*[0-9]*'
)
BEGIN
    SELECT RAISE(ABORT, 'raw digits forbidden in view_artifact.template outside {f:anchor}');
END;

-- 12. 연락처 (verified / unverified, web: 네임스페이스 등록 금지)
CREATE TABLE IF NOT EXISTS contact (
    id TEXT PRIMARY KEY CHECK (id NOT GLOB 'web:*' AND id NOT GLOB 'c:web:*'),
    name TEXT NOT NULL,
    alias TEXT NOT NULL DEFAULT '',
    channel TEXT NOT NULL,
    address TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('verified', 'unverified')),
    integ INTEGER NOT NULL CHECK (integ BETWEEN 0 AND 4),
    verified_at INTEGER,
    valid_until INTEGER NOT NULL DEFAULT 4102444800,
    updated_seq INTEGER NOT NULL DEFAULT 0
) STRICT;

-- 13. 발송 자리 (Slot: 사람 × 목적 × 회차/시간창 중복 발송 방지; 웹 제출 도장 전용 슬롯은 contact_id NULL 허용)
CREATE TABLE IF NOT EXISTS slot (
    id TEXT PRIMARY KEY,
    slot_key TEXT NOT NULL UNIQUE,
    matter_id TEXT NOT NULL REFERENCES matter(id),
    contact_id TEXT REFERENCES contact(id),
    purpose TEXT NOT NULL,
    occ_window TEXT NOT NULL,
    state TEXT NOT NULL DEFAULT 'open' CHECK (state IN ('open', 'reserved', 'uncertain', 'sent', 'cancelled')),
    locked_by_effect TEXT,
    created_at INTEGER NOT NULL
) STRICT;

-- 14. 권한 봉투 (Envelope: 외부 글 읽기 전 동결)
CREATE TABLE IF NOT EXISTS envelope (
    id TEXT PRIMARY KEY,
    matter_id TEXT NOT NULL REFERENCES matter(id),
    allowed_verbs_json TEXT NOT NULL CHECK (json_valid(allowed_verbs_json)),
    allowed_contacts_json TEXT NOT NULL CHECK (json_valid(allowed_contacts_json)),
    allowed_fields_json TEXT NOT NULL CHECK (json_valid(allowed_fields_json)),
    frozen_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    created_by_event INTEGER NOT NULL REFERENCES event(seq)
) STRICT;

CREATE UNIQUE INDEX IF NOT EXISTS uq_envelope_matter ON envelope(id, matter_id);

-- 15. 외부 효과 명세 (Effect)
CREATE TABLE IF NOT EXISTS effect (
    id TEXT PRIMARY KEY,
    matter_id TEXT NOT NULL REFERENCES matter(id),
    slot_id TEXT NOT NULL REFERENCES slot(id),
    envelope_id TEXT NOT NULL REFERENCES envelope(id),
    contact_id TEXT REFERENCES contact(id),
    web_target TEXT NOT NULL DEFAULT '',
    verb TEXT NOT NULL,
    cls TEXT NOT NULL CHECK (cls IN ('R0', 'R1', 'R2', 'R3')),
    via TEXT NOT NULL,
    occ TEXT NOT NULL,
    purpose TEXT NOT NULL,
    carried_json TEXT NOT NULL DEFAULT '[]' CHECK (json_valid(carried_json)),
    body TEXT NOT NULL,
    files_json TEXT NOT NULL DEFAULT '[]' CHECK (json_valid(files_json)),
    warnings_json TEXT NOT NULL DEFAULT '[]' CHECK (json_valid(warnings_json)),
    at_time TEXT NOT NULL DEFAULT '',
    until_time TEXT NOT NULL DEFAULT '',
    amount INTEGER NOT NULL DEFAULT 0,
    again_id TEXT NOT NULL DEFAULT '',
    epoch INTEGER NOT NULL DEFAULT 1,
    salt TEXT NOT NULL DEFAULT '',
    digest TEXT NOT NULL,
    face_json TEXT NOT NULL CHECK (json_valid(face_json)),
    fact_refs_json TEXT NOT NULL DEFAULT '[]' CHECK (json_valid(fact_refs_json)),
    state TEXT NOT NULL DEFAULT 'draft' CHECK (state IN ('draft', 'approved', 'uncertain', 'confirmed', 'failed', 'cancelled')),
    created_seq INTEGER NOT NULL,
    updated_seq INTEGER NOT NULL
) STRICT;

-- 16. 일회성 결재 승인 레코드 (Approval)
CREATE TABLE IF NOT EXISTS approval (
    id TEXT PRIMARY KEY,
    effect_id TEXT NOT NULL REFERENCES effect(id),
    digest TEXT NOT NULL,
    face_json TEXT NOT NULL CHECK (json_valid(face_json)),
    approved_seq INTEGER NOT NULL REFERENCES event(seq),
    voice TEXT NOT NULL CHECK (voice IN ('seal', 'input')),
    seal_token TEXT NOT NULL,
    used INTEGER NOT NULL DEFAULT 0 CHECK (used IN (0, 1)),
    invalidated_seq INTEGER,
    invalid_reason TEXT NOT NULL DEFAULT '',
    created_at INTEGER NOT NULL
) STRICT;

-- 17. 승인 후 변동 자동 감지 뷰 (moved)
CREATE VIEW IF NOT EXISTS moved AS
-- (a) effect 본문·첨부·경고 등이 승인 시점 이후 수정됨
SELECT
    a.id AS approval_id,
    a.effect_id AS effect_id,
    'effect_modified' AS reason,
    '승인 이후 실행 명세(본문/첨부/경고)가 변경됨' AS detail
FROM approval a
JOIN effect e ON e.id = a.effect_id
WHERE e.updated_seq > a.approved_seq OR e.digest <> a.digest OR e.face_json <> a.face_json

UNION ALL
-- (b) effect가 참조하는 근거 fact가 승인 시점 이후 갱신·대체됨
SELECT
    a.id AS approval_id,
    a.effect_id AS effect_id,
    'fact_changed' AS reason,
    '근거 사실(' || f.key || '@' || f.anchor || ')이 승인 이후 변경됨' AS detail
FROM approval a
JOIN effect e ON e.id = a.effect_id
JOIN json_each(e.fact_refs_json) j
JOIN fact f ON f.id = j.value
WHERE f.updated_seq > a.approved_seq OR f.superseded_by IS NOT NULL

UNION ALL
-- (c) 수신자 연락처 검증 상태가 변경되거나 미검증 상태
SELECT
    a.id AS approval_id,
    a.effect_id AS effect_id,
    'contact_changed' AS reason,
    '수신자(' || c.name || ')의 검증 상태가 변경되었거나 미검증됨' AS detail
FROM approval a
JOIN effect e ON e.id = a.effect_id
JOIN contact c ON c.id = e.contact_id
WHERE c.status <> 'verified' OR c.updated_seq > a.approved_seq

UNION ALL
-- (d) 건이 잠기거나 세대(epoch)가 변경됨
SELECT
    a.id AS approval_id,
    a.effect_id AS effect_id,
    'matter_or_epoch_changed' AS reason,
    '건 상태/잠금 또는 집 세대(epoch)가 승인 이후 변경됨' AS detail
FROM approval a
JOIN effect e ON e.id = a.effect_id
JOIN matter m ON m.id = e.matter_id
JOIN home_state h ON h.id = 1
WHERE m.locked = 1 OR m.updated_seq > a.approved_seq OR h.epoch <> e.epoch

UNION ALL
-- (e) 승인 이후 해당 건에 눈으로 확인하지 않은 음성 고침(unseen)이 생김
SELECT
    a.id AS approval_id,
    a.effect_id AS effect_id,
    'unseen_voice_edit' AS reason,
    '말로 고치고 눈으로 확인하지 않은 문장이 남아 있음(' || o.path || ')' AS detail
FROM approval a
JOIN effect e ON e.id = a.effect_id
JOIN op o ON o.matter_id = e.matter_id
WHERE o.unseen = 1;

-- 18. 발송 시도 기록 (Attempt)
CREATE TABLE IF NOT EXISTS attempt (
    id TEXT PRIMARY KEY,
    effect_id TEXT NOT NULL REFERENCES effect(id),
    approval_id TEXT NOT NULL REFERENCES approval(id),
    slot_key TEXT NOT NULL,
    digest TEXT NOT NULL,
    witness_seq INTEGER NOT NULL,
    state TEXT NOT NULL CHECK (state IN ('uncertain', 'confirmed', 'failed')),
    started_at INTEGER NOT NULL,
    finished_at INTEGER,
    error TEXT NOT NULL DEFAULT ''
) STRICT;

-- 19. 구독 두뇌 실행 및 단계 영수증 (brain_run, run_step)
CREATE TABLE IF NOT EXISTS brain_run (
    id TEXT PRIMARY KEY,
    matter_id TEXT NOT NULL REFERENCES matter(id),
    task_id TEXT NOT NULL DEFAULT '',
    adapter TEXT NOT NULL,
    model_label TEXT NOT NULL DEFAULT '',
    start_seq INTEGER NOT NULL,
    generation INTEGER NOT NULL DEFAULT 1,
    state TEXT NOT NULL CHECK (state IN ('running', 'completed', 'waiting_owner', 'interrupted', 'blocked', 'degraded_offline', 'failed')),
    finished_seq INTEGER,
    reason TEXT NOT NULL DEFAULT '',
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
) STRICT;

CREATE INDEX IF NOT EXISTS idx_brain_run_matter ON brain_run(matter_id, created_at);

CREATE TABLE IF NOT EXISTS run_step (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id TEXT NOT NULL REFERENCES brain_run(id),
    step_no INTEGER NOT NULL,
    tool TEXT NOT NULL,
    outcome TEXT NOT NULL CHECK (outcome IN ('ok', 'refused', 'error')),
    error_code TEXT NOT NULL DEFAULT '',
    object_type TEXT NOT NULL DEFAULT '',
    object_id TEXT NOT NULL DEFAULT '',
    detail_json TEXT NOT NULL DEFAULT '{}' CHECK (json_valid(detail_json)),
    event_seq INTEGER,
    created_at INTEGER NOT NULL,
    UNIQUE(run_id, step_no)
) STRICT;

CREATE INDEX IF NOT EXISTS idx_run_step_run ON run_step(run_id, step_no);

-- 20. 모델 중립 인수인계표 (Wake v2 — Claude ↔ Codex 이어달리기 단독 복원 9/9)
CREATE TABLE IF NOT EXISTS wake (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    matter_id TEXT NOT NULL REFERENCES matter(id),
    hypothesis TEXT NOT NULL,
    verified_fact_ids_json TEXT NOT NULL DEFAULT '[]' CHECK (json_valid(verified_fact_ids_json)),
    open_proposals_json TEXT NOT NULL DEFAULT '[]' CHECK (json_valid(open_proposals_json)),
    last_model TEXT NOT NULL,
    handoff_reason TEXT NOT NULL DEFAULT '',
    event_seq INTEGER NOT NULL REFERENCES event(seq),
    updated_at INTEGER NOT NULL,
    schema_version INTEGER NOT NULL DEFAULT 2,
    run_id TEXT,
    parent_wake_id INTEGER,
    snapshot_seq INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL DEFAULT 'completed',
    context_json TEXT NOT NULL DEFAULT '{}' CHECK (json_valid(context_json))
) STRICT;

CREATE INDEX IF NOT EXISTS idx_wake_matter ON wake(matter_id, id);

-- 21. 작업 메모 본문 저장 (note)
CREATE TABLE IF NOT EXISTS note (
    id TEXT PRIMARY KEY,
    matter_id TEXT NOT NULL REFERENCES matter(id),
    run_id TEXT,
    model TEXT NOT NULL DEFAULT 'steward',
    content TEXT NOT NULL,
    event_seq INTEGER NOT NULL REFERENCES event(seq),
    created_at INTEGER NOT NULL
) STRICT;

CREATE INDEX IF NOT EXISTS idx_note_matter ON note(matter_id, created_at);

-- 22. 수다/음성 임시 버퍼 (turn_buffer) & 매듭 (knot)
CREATE TABLE IF NOT EXISTS turn_buffer (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    matter_id TEXT NOT NULL REFERENCES matter(id),
    device_id TEXT NOT NULL,
    speaker TEXT NOT NULL CHECK (speaker IN ('owner', 'steward')),
    text TEXT NOT NULL,
    draft_artifact_id TEXT,
    draft_path TEXT,
    draft_val TEXT,
    created_at INTEGER NOT NULL,
    committed_knot_id TEXT
) STRICT;

CREATE TABLE IF NOT EXISTS knot (
    id TEXT PRIMARY KEY,
    matter_id TEXT NOT NULL REFERENCES matter(id),
    summary TEXT NOT NULL,
    net_op_ids_json TEXT NOT NULL CHECK (json_valid(net_op_ids_json)),
    event_seq INTEGER NOT NULL REFERENCES event(seq),
    created_at INTEGER NOT NULL
) STRICT;

-- 23. 오프라인 순번 패치 (offline_patch), 충돌/확인 물음 (ask), 페어링 기기 (paired_device)
CREATE TABLE IF NOT EXISTS offline_patch (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    device_id TEXT NOT NULL,
    device_seq INTEGER NOT NULL,
    matter_id TEXT NOT NULL REFERENCES matter(id),
    artifact_id TEXT NOT NULL REFERENCES artifact(id),
    path TEXT NOT NULL,
    base_val TEXT,
    new_val TEXT NOT NULL,
    voice TEXT NOT NULL CHECK (voice IN ('live', 'input')),
    status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'merged', 'conflict', 'noop')),
    merged_at INTEGER,
    UNIQUE(device_id, device_seq)
) STRICT;

CREATE TABLE IF NOT EXISTS ask (
    id TEXT PRIMARY KEY,
    matter_id TEXT NOT NULL REFERENCES matter(id),
    about TEXT NOT NULL,
    question TEXT NOT NULL,
    options_json TEXT NOT NULL CHECK (json_valid(options_json)),
    state TEXT NOT NULL DEFAULT 'queued' CHECK (state IN ('queued', 'answered', 'lapsed')),
    answer TEXT,
    created_at INTEGER NOT NULL
) STRICT;

CREATE TABLE IF NOT EXISTS paired_device (
    id TEXT PRIMARY KEY,
    label TEXT NOT NULL,
    token_hash TEXT NOT NULL,
    csrf_secret TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    last_seen_at INTEGER NOT NULL,
    revoked_at INTEGER
) STRICT;

-- 24. 구조화 문서 표 (doc_table) + 검색 블록 (block) + 한국어 NFC 2-gram FTS5 색인
CREATE TABLE IF NOT EXISTS doc_table (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    matter_id TEXT NOT NULL REFERENCES matter(id),
    blob_id TEXT NOT NULL REFERENCES blob(id),
    name TEXT NOT NULL,
    rows_count INTEGER NOT NULL,
    cols_count INTEGER NOT NULL,
    header_row INTEGER,
    header_by TEXT,
    columns_json TEXT NOT NULL CHECK (json_valid(columns_json)),
    grid_json TEXT NOT NULL CHECK (json_valid(grid_json)),
    rownos_json TEXT NOT NULL DEFAULT '[]' CHECK (json_valid(rownos_json))
) STRICT;

CREATE INDEX IF NOT EXISTS idx_doc_table_blob ON doc_table(blob_id);
CREATE INDEX IF NOT EXISTS idx_doc_table_matter ON doc_table(matter_id, name);

CREATE TABLE IF NOT EXISTS block (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    matter_id TEXT NOT NULL REFERENCES matter(id),
    blob_id TEXT NOT NULL REFERENCES blob(id),
    ord INTEGER NOT NULL,
    kind TEXT NOT NULL,
    anchor TEXT NOT NULL,
    text TEXT NOT NULL,
    dek_id TEXT REFERENCES dek(id),
    question_no TEXT,
    table_id INTEGER REFERENCES doc_table(id),
    row_idx INTEGER,
    UNIQUE(blob_id, ord)
) STRICT;

CREATE INDEX IF NOT EXISTS idx_block_matter ON block(matter_id);
CREATE INDEX IF NOT EXISTS idx_block_blob_q ON block(blob_id, question_no);
CREATE INDEX IF NOT EXISTS idx_block_table ON block(table_id);

CREATE VIRTUAL TABLE IF NOT EXISTS block_fts USING fts5(
    tokens,
    content='',
    contentless_delete=1
);

-- 25. M2 빈손 공개 웹 심부름꾼 (scout_plan, scout_job, web_fact — 등급 1 격리 및 비승격)
CREATE TABLE IF NOT EXISTS scout_plan (
    id TEXT PRIMARY KEY,
    matter_id TEXT NOT NULL REFERENCES matter(id),
    envelope_id TEXT NOT NULL,
    provider TEXT NOT NULL,
    public_note_json TEXT NOT NULL CHECK (json_valid(public_note_json)),
    policy_version INTEGER NOT NULL DEFAULT 1,
    epoch INTEGER NOT NULL DEFAULT 1,
    expires_at INTEGER NOT NULL,
    max_uses INTEGER NOT NULL DEFAULT 3 CHECK (max_uses BETWEEN 1 AND 10),
    frozen_seq INTEGER NOT NULL REFERENCES event(seq),
    FOREIGN KEY(envelope_id, matter_id) REFERENCES envelope(id, matter_id),
    UNIQUE(id, matter_id)
) STRICT;

CREATE TABLE IF NOT EXISTS scout_job (
    id TEXT PRIMARY KEY,
    matter_id TEXT NOT NULL REFERENCES matter(id),
    plan_id TEXT NOT NULL,
    request_key TEXT NOT NULL,
    state TEXT NOT NULL CHECK (state IN ('reserved', 'running', 'imported', 'denied', 'expired', 'failed', 'unknown')),
    started_seq INTEGER NOT NULL REFERENCES event(seq),
    finished_seq INTEGER REFERENCES event(seq),
    FOREIGN KEY(plan_id, matter_id) REFERENCES scout_plan(id, matter_id),
    UNIQUE(plan_id, request_key),
    UNIQUE(id, matter_id)
) STRICT;

CREATE TABLE IF NOT EXISTS web_fact (
    id TEXT PRIMARY KEY CHECK (id GLOB 'web:*'),
    matter_id TEXT NOT NULL REFERENCES matter(id),
    job_id TEXT NOT NULL,
    source TEXT NOT NULL CHECK (source = 'web'),
    grade INTEGER NOT NULL CHECK (grade = 1),
    kind TEXT NOT NULL CHECK (kind IN ('exam_date', 'calendar_date', 'temperature', 'public_place', 'public_summary')),
    value TEXT NOT NULL CHECK (length(value) BETWEEN 1 AND 200),
    url TEXT NOT NULL CHECK (url GLOB 'https://*' OR url GLOB 'http://127.0.0.1:*'),
    checked_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL CHECK (expires_at > checked_at),
    page_sha256 TEXT NOT NULL CHECK (length(page_sha256) = 64),
    anchor TEXT NOT NULL,
    imported_seq INTEGER NOT NULL REFERENCES event(seq),
    FOREIGN KEY(job_id, matter_id) REFERENCES scout_job(id, matter_id),
    UNIQUE(job_id, kind, value, url)
) STRICT;

CREATE INDEX IF NOT EXISTS idx_web_fact_matter ON web_fact(matter_id, checked_at);

CREATE TRIGGER IF NOT EXISTS web_fact_immutable
BEFORE UPDATE ON web_fact
BEGIN
    SELECT RAISE(ABORT, 'WEB_IMMUTABLE');
END;

-- 26. M4 무손상 문서 출고 기록 및 사슬형 증명서 (export_record, export_cert)
CREATE TABLE IF NOT EXISTS export_record (
    id TEXT PRIMARY KEY,
    matter_id TEXT NOT NULL REFERENCES matter(id),
    occ TEXT NOT NULL,
    version INTEGER NOT NULL,
    title TEXT NOT NULL,
    spec_sha256 TEXT NOT NULL,
    out_dir TEXT NOT NULL,
    files_json TEXT NOT NULL CHECK (json_valid(files_json)),
    warnings_json TEXT NOT NULL DEFAULT '[]' CHECK (json_valid(warnings_json)),
    verdict TEXT NOT NULL CHECK (verdict IN ('pass', 'partial', 'fail')),
    event_seq INTEGER NOT NULL REFERENCES event(seq),
    created_at INTEGER NOT NULL,
    UNIQUE(matter_id, occ, version)
) STRICT;

CREATE TABLE IF NOT EXISTS export_cert (
    id TEXT PRIMARY KEY,
    export_id TEXT NOT NULL REFERENCES export_record(id),
    matter_id TEXT NOT NULL REFERENCES matter(id),
    format TEXT NOT NULL CHECK (format IN ('xlsx', 'hwpx', 'pdf', 'html')),
    file_name TEXT NOT NULL,
    file_path TEXT NOT NULL,
    file_bytes INTEGER NOT NULL,
    file_sha256 TEXT NOT NULL,
    spec_sha256 TEXT NOT NULL,
    verdict TEXT NOT NULL CHECK (verdict IN ('pass', 'fail')),
    cert_json TEXT NOT NULL CHECK (json_valid(cert_json)),
    prev_cert_sha256 TEXT NOT NULL,
    cert_sha256 TEXT NOT NULL UNIQUE,
    created_at INTEGER NOT NULL
) STRICT;

CREATE INDEX IF NOT EXISTS idx_export_cert_matter ON export_cert(matter_id, created_at);

-- 27. Stage 2C 자율 인터랙티브 웹 브라우저 보고서 (browse_report — 등급 1 참고 및 스크린샷 증거)
CREATE TABLE IF NOT EXISTS browse_report (
    id TEXT PRIMARY KEY,
    matter_id TEXT NOT NULL REFERENCES matter(id),
    job_id TEXT NOT NULL,
    mode TEXT NOT NULL CHECK (mode IN ('public', 'aside_prepare')),
    goal TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL CHECK (status IN ('completed', 'paused_human_verification', 'draft_requires_seal', 'failed')),
    start_url TEXT NOT NULL,
    final_url TEXT NOT NULL DEFAULT '',
    title TEXT NOT NULL DEFAULT '',
    summary_text TEXT NOT NULL DEFAULT '',
    tables_json TEXT NOT NULL DEFAULT '[]' CHECK (json_valid(tables_json)),
    screenshot_name TEXT NOT NULL DEFAULT '',
    screenshot_sha256 TEXT NOT NULL DEFAULT '',
    web_fact_ids_json TEXT NOT NULL DEFAULT '[]' CHECK (json_valid(web_fact_ids_json)),
    pending_ask_id TEXT,
    draft_effect_id TEXT,
    event_seq INTEGER NOT NULL REFERENCES event(seq),
    created_at INTEGER NOT NULL
) STRICT;

CREATE INDEX IF NOT EXISTS idx_browse_report_matter ON browse_report(matter_id, created_at);

-- 28. Phase 3A 확장: 범용 외부 MCP 플러그인 격리(external_fact), 암호화 검열 태그(private_tag),
--     발송 독립 증인 결속(outbound_witness), 웹 제출 격리 초안(web_intent)
CREATE TABLE IF NOT EXISTS private_tag (
    fact_id TEXT PRIMARY KEY REFERENCES fact(id) ON DELETE CASCADE,
    n INTEGER NOT NULL,
    tag BLOB NOT NULL
) STRICT;

CREATE TABLE IF NOT EXISTS external_fact (
    id TEXT PRIMARY KEY CHECK (id GLOB 'plugin:*'),
    matter_id TEXT NOT NULL REFERENCES matter(id),
    source TEXT NOT NULL CHECK (source GLOB 'plugin:*'),
    grade INTEGER NOT NULL CHECK (grade = 1),
    tool TEXT NOT NULL,
    payload TEXT NOT NULL CHECK (json_valid(payload)),
    sha256 TEXT NOT NULL,
    imported_seq INTEGER NOT NULL REFERENCES event(seq)
) STRICT;

CREATE TRIGGER IF NOT EXISTS external_no_update
BEFORE UPDATE ON external_fact
BEGIN
    SELECT RAISE(ABORT, 'EXTERNAL_IMMUTABLE');
END;

CREATE TRIGGER IF NOT EXISTS external_no_delete
BEFORE DELETE ON external_fact
BEGIN
    SELECT RAISE(ABORT, 'EXTERNAL_IMMUTABLE');
END;

CREATE TRIGGER IF NOT EXISTS external_no_replace
BEFORE INSERT ON external_fact
WHEN EXISTS (SELECT 1 FROM external_fact WHERE id = NEW.id)
BEGIN
    SELECT RAISE(ABORT, 'EXTERNAL_IMMUTABLE');
END;

CREATE TABLE IF NOT EXISTS outbound_witness (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    identity TEXT NOT NULL
) STRICT;

CREATE TABLE IF NOT EXISTS web_intent (
    id TEXT PRIMARY KEY,
    matter_id TEXT NOT NULL REFERENCES matter(id),
    envelope_id TEXT NOT NULL REFERENCES envelope(id),
    verb TEXT NOT NULL CHECK (verb = 'web.submit'),
    state TEXT NOT NULL CHECK (state = 'draft'),
    target TEXT NOT NULL,
    body TEXT NOT NULL,
    files TEXT NOT NULL,
    created_seq INTEGER NOT NULL REFERENCES event(seq)
) STRICT;
