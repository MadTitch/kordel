"""Kordel boundary checks. Install alongside ledger.py using core.patch."""
from __future__ import annotations

import hashlib
import hmac
import http.client
import ipaddress
import json
import re
import socket
import ssl
import time
import unicodedata
from pathlib import Path
from urllib.parse import unquote, urlsplit

from .errors import DomainRefusal


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)


def digest(value):
    return hashlib.sha256(canonical(value).encode()).hexdigest()


def reject(code="SCOUT_NOTE_DENIED"):
    raise DomainRefusal(code, "권한, 공개 범위 또는 원본을 확인할 수 없습니다.")


def unlocked(db, mid):
    row = db.execute("SELECT * FROM matter WHERE id=? AND locked=0", (mid,)).fetchone()
    if not row:
        reject("NOT_VISIBLE")
    return row


def require_public_plan(fields, plan):
    # Authorize the WHOLE outbound request. Never accept a hash supplied by the model.
    if "public_sha256:" + digest(plan) not in fields:
        reject()


def get_snapshot(url, loop_origin, timeout):
    """Only the broker gets a socket. Pin validated numeric destination. Never follow 30x."""
    u = urlsplit(url)
    host = u.hostname
    if not host or u.username is not None or u.password is not None or "\\" in url:
        reject()
    if loop_origin:
        if u.scheme != "http" or host != "127.0.0.1" or f"http://127.0.0.1:{u.port}" != loop_origin:
            reject()
        conn = http.client.HTTPConnection(host, u.port, timeout=timeout)
    else:
        if u.scheme != "https" or u.port not in (443, None):
            reject()
        host = host.encode("idna").decode("ascii")
        ips = [ipaddress.ip_address(x[4][0]) for x in socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)]
        if not ips or any(not ip.is_global or ip.is_multicast or ip.is_reserved for ip in ips):
            reject()
        conn = http.client.HTTPSConnection(host, 443, context=ssl.create_default_context(), timeout=timeout)
        conn._create_connection = lambda addr, t, source: socket.create_connection((str(ips[0]), 443), t, source)
    try:
        path = u.path or "/"
        conn.request("GET", path + ("?" + u.query if u.query else ""), headers={"Accept": "text/html"})
        r = conn.getresponse()
        if r.status != 200 or r.headers.get_content_type() != "text/html" or r.getheader("Content-Encoding"):
            reject("SCOUT_FETCH_FAILED")
        data = r.read(2_000_001)
        if len(data) > 2_000_000:
            reject("SCOUT_FETCH_FAILED")
        return data.decode("utf-8-sig", errors="strict")
    finally:
        conn.close()


def web_draft(ledger, mid, env, job, target, details, files):
    """A captured URL is a suggestion, never identity proof."""
    with ledger.immediate() as db:
        unlocked(db, mid)
        env = db.execute("SELECT * FROM envelope WHERE id=? AND matter_id=? AND expires_at>?",
                         (env["id"], mid, int(time.time()))).fetchone()
        if not env:
            reject("ENVELOPE_INVALID")
        allowed = json.loads(env["allowed_contacts_json"])
        contacts = [r[0] for r in db.execute(
            """SELECT id FROM contact WHERE channel='web' AND address=? AND status='verified'
               AND integ>=2 AND valid_until>?""", (target, int(time.time())))
            if r[0] in allowed and not reserved(r[0])]
        if len(contacts) != 1 or "web.submit" not in json.loads(env["allowed_verbs_json"]):
            # Strict FK effect.contact_id cannot represent an unknown target.
            # This quarantine card cannot be approved or sent, even with an unrelated seal.
            iid = "intent:" + digest([mid, job])
            seq = ledger._append_event(db, "gate", "none", "web_intent", mid, {"id": iid})
            db.execute("INSERT INTO web_intent VALUES(?,?,?,'web.submit','draft',?,?,?,?)",
                       (iid, mid, env["id"], target, details, canonical(files), seq))
            return {"id": iid, "state": "draft", "requires_verification": True}
    return ledger.propose_effect(matter_id=mid, contact_id=contacts[0], envelope_id=env["id"],
                                 verb="web.submit", cls="R2", occ=job, purpose="웹 제출 검토",
                                 body=details, files=files)


def folded(value):
    return unicodedata.normalize("NFKC", str(value)).casefold()


def compact(value):
    return "".join(c for c in folded(value) if c.isalnum())


def private_tag(key, text):
    return hmac.digest(key, b"Kordel/private/v1\0" + compact(text).encode(), "sha256")


def screen(db, values):
    """Non-disclosing equality/substring oracle inside the trusted writer, before DNS."""
    candidates = []
    for raw in values:
        s = str(raw)
        if len(s) > 4096 or any(unicodedata.category(c) in {"Cc", "Cf", "Cs"} for c in s):
            reject()
        for _ in range(4):
            decoded = unquote(s, errors="strict")
            if decoded == s:
                break
            s = decoded
        if re.search(r"%[a-fA-F0-9]{2}", s):
            reject()
        candidates.append(folded(s))
    if sum(map(len, candidates)) > 16384:
        reject()
    joined = "".join(candidates)
    stream = compact(joined)
    # Only the presence bit crosses the SQLite boundary. No tokens in DTOs, exceptions or logs.
    def hit(value):
        if not value:
            return 0
        v = compact(value)
        return int(v in stream if v else folded(value) in joined)

    db.create_function("private_hit", 1, hit)
    db.create_function("stem_hit", 1, lambda p: hit(Path(p).stem))
    db.create_function("suffix_hit", 1, lambda p: int(bool(re.fullmatch(r"[+0-9().\s-]+", folded(p))) and len(d := re.sub(r"\D", "", folded(p))) >= 8 and d[-4:] in stream))
    for table, condition in [
        ("contact", "private_hit(name) OR private_hit(alias) OR private_hit(address) OR suffix_hit(address)"),
        ("fact", "private_hit(value)"),
        ("pin", "private_hit(value)"),
        ("blob", "stem_hit(path)"),
    ]:
        if db.execute(f"SELECT 1 FROM {table} WHERE {condition} LIMIT 1").fetchone():
            reject()
    # Locked encrypted facts are never decrypted. Missing legacy tags fail closed.
    for n, tag, key in db.execute("""SELECT p.n,p.tag,d.key_material FROM fact f
          LEFT JOIN private_tag p ON p.fact_id=f.id LEFT JOIN dek d ON d.id=f.dek_id
          WHERE f.ciphertext IS NOT NULL AND d.shredded_at IS NULL"""):
        if not key or not n or not tag:
            reject()
        if any(hmac.compare_digest(tag, private_tag(key, stream[i:i+n])) for i in range(len(stream)-n+1)):
            reject()


def scout_policy(ledger, mid, values):
    with ledger.connect() as db:
        db.execute("BEGIN")
        unlocked(db, mid)
        screen(db, values)


def reserved(s):
    s = "".join(c for c in folded(s) if not c.isspace() and not unicodedata.category(c).startswith("C"))
    return bool(re.match(r"^(?:c:)?(?:web|plugin|external)(?::|$)", s))


def evidence(db, mid, blob, anchor, value):
    if not blob or not value.strip() or not anchor.strip() or reserved(anchor) or reserved(blob):
        reject("EVIDENCE_REQUIRED")
    row = db.execute("""SELECT b.path,b.sha256 FROM block k JOIN blob b ON b.id=k.blob_id
        WHERE k.matter_id=? AND b.matter_id=? AND b.id=? AND k.anchor=?
        AND k.dek_id IS NULL AND b.ingest_status='indexed' AND instr(k.text,?)>0 LIMIT 1""",
        (mid, mid, blob, anchor, value)).fetchone()
    if row:
        try:
            with open(row["path"], "rb") as f:
                if hashlib.file_digest(f, "sha256").hexdigest() == row["sha256"]:
                    return
        except OSError:
            pass
    reject("EVIDENCE_REQUIRED")


def verified(db, mid, fid):
    if not isinstance(fid, str) or reserved(fid):
        reject("WEB_UNTRUSTED")
    r = db.execute("""SELECT * FROM fact WHERE matter_id=? AND id=? AND grade>=2
          AND superseded_by IS NULL""", (mid, fid)).fetchone()
    if not r or reserved(r["anchor"]):
        reject("EVIDENCE_INVALID")
    if r["grade"] == 2:
        evidence(db, mid, r["source_blob_id"], r["anchor"], r["value"] or "")
    return r


def view_id(mid, occ):
    return "view:v3:" + digest([mid, occ])


def active(db, mid, rid, *, allow_finished=False):
    unlocked(db, mid)
    run = db.execute("""SELECT * FROM brain_run WHERE id=? AND matter_id=? AND state='running'
            AND generation=(SELECT MAX(generation) FROM brain_run WHERE matter_id=?)""", (rid, mid, mid)).fetchone()
    if not run or (not allow_finished and db.execute("SELECT 1 FROM wake WHERE run_id=?", (rid,)).fetchone()):
        reject("INVALID_REFERENCE")
    return run


def pending(db, mid, rid):
    return bool(db.execute("""SELECT 1 FROM ask a JOIN run_ask r ON a.id=r.ask_id
           WHERE a.matter_id=? AND r.run_id=? AND a.state='queued'""", (mid, rid)).fetchone())


def bind_finish(db, mid, rid, model, status):
    run = active(db, mid, rid)
    if run["model_label"] != model or status not in ("completed", "interrupted", "waiting_owner", "handoff"):
        reject("INVALID_ARGUMENT")
    if status in ("waiting_owner", "completed") and (status == "waiting_owner") != pending(db, mid, rid):
        reject("INVALID_REFERENCE")


def receipt(db, rid, mid, start):
    rows = db.execute("""SELECT w.* FROM wake w JOIN event e ON e.seq=w.event_seq
       JOIN brain_run b ON b.id=w.run_id AND b.matter_id=w.matter_id
       JOIN run_step s ON s.run_id=b.id AND s.tool='sallim_finish' AND s.outcome='ok'
         AND s.event_seq=w.event_seq AND s.object_id=CAST(w.id AS TEXT) AND s.object_type='wake'
       WHERE w.matter_id=? AND w.run_id=? AND w.event_seq>? AND b.start_seq=?
         AND w.last_model=b.model_label AND e.kind='wake_save' AND e.actor='steward' AND e.matter_id=w.matter_id
         AND json_extract(e.body_json,'$.run_id')=b.id AND json_extract(e.body_json,'$.status')=w.status
         AND b.generation=(SELECT MAX(generation) FROM brain_run WHERE matter_id=?)""",
       (mid, rid, start, start, mid)).fetchall()
    return dict(rows[0]) if len(rows) == 1 else None


def settle(ledger, run, result):
    """One transaction rechecks current generation, question ownership, exit and receipt."""
    rid, mid = run["id"], run["matter_id"]
    with ledger.immediate() as db:
        r = receipt(db, rid, mid, run["start_seq"])
        current = db.execute("""SELECT 1 FROM brain_run b JOIN matter m ON m.id=b.matter_id
            WHERE b.id=? AND b.state='running' AND m.locked=0 AND b.generation=(
                SELECT MAX(generation) FROM brain_run WHERE matter_id=?)""", (rid, mid)).fetchone()
        outstanding = pending(db, mid, rid)
        state = "interrupted"
        if not result.ok:
            state = result.outcome if result.outcome in ("failed", "blocked", "interrupted") else state
        elif current:
            if r and r["status"] == "completed" and not outstanding:
                state = "completed"
            elif outstanding and ((r and r["status"] == "waiting_owner") or
                                  (not r and not db.execute("SELECT 1 FROM wake WHERE run_id=?", (rid,)).fetchone())):
                state = "waiting_owner"
        result.ok = state in ("completed", "waiting_owner")
        result.outcome = state
        result.finish_receipt = bool(result.ok and r)
        if not result.ok:
            result.error = result.error or ("NO_FINISH_RECEIPT" if not r else "NON_COMPLETING_RECEIPT")
        reason = ("finish_receipt_verified" if r else "ask_registered") if result.ok else result.error[:200]
        if db.execute("""UPDATE brain_run SET state=?, reason=?, finished_seq=?, updated_at=?
                         WHERE id=? AND state='running'""",
                      (state, reason, r["event_seq"] if r else None, int(time.time()), rid)).rowcount != 1:
            reject("INVALID_REFERENCE")
    return result


def project(ledger, db, d):
    mid, snap = d["matter_id"], d["event_seq"]
    ctx = d["context"]
    changes = d["changed_since"]
    live = ledger.build_wake_context(db, mid)
    questions = [dict(q) for q in db.execute("""SELECT id,about,question,state,answer FROM ask
                WHERE matter_id=? ORDER BY created_at DESC,rowid DESC""", (mid,))]
    old_ids = {q["id"] for q in ctx.get("pending_asks", []) if q["state"] == "queued"}
    ctx["pending_asks"] = [q for q in questions if q["state"] == "queued"]
    ctx["answered_asks"] = [q for q in questions if q["state"] == "answered"]
    for q in questions:
        if q["id"] in old_ids and q["state"] != "queued":
            changes.append({"type": "ask_" + q["state"], "id": q["id"]})
    for row in db.execute("""SELECT kind,body_json FROM event WHERE matter_id=? AND seq>?
              AND kind IN ('view_publish','ask_create','ask_answer','artifact_upsert','fact_claim',
                           'fact_update','fact_claim_encrypted','forget','op_apply') ORDER BY seq""", (mid, snap)):
        body = json.loads(row["body_json"])
        item = {"type": row["kind"], "id": next((body[k] for k in ("view_id","fact_id","ask_id","artifact_id") if k in body), "")}
        if item not in changes:
            changes.append(item)
    dirty = any(c["type"].startswith("fact") or c["type"] == "forget" for c in changes)
    ctx["drafts"] = live["drafts"]
    for view in ctx["drafts"]:
        if view["type"] == "view_artifact":
            row = db.execute("SELECT stale,template,rendered FROM view_artifact WHERE id=? AND matter_id=?",
                             (view["id"], mid)).fetchone()
            try:
                actual = ledger._render_template_from_facts(db, mid, row["template"])[0]
                stale = bool(row["stale"] or actual != row["rendered"])
            except DomainRefusal:
                stale = True
            view["stale"] = stale
            if stale:
                view.pop("rendered", None)
                changes.append({"type": "view_stale", "id": view["id"]})
    ctx["notes"] = live["notes"]
    d["verified_fact_ids"] = [f["id"] for f in d["facts"] if not f["needs_recheck"] and f["grade"] >= 2]
    # Historical prose can contain stale instructions. Keep it out of current tasks after changes.
    resolved = {q["id"] for q in questions if q["state"] != "queued"}
    def relevant(items):
        return [v for v in items if not any(i in v for i in resolved)]
    if dirty or resolved & old_ids:
        d["review_snapshot"] = True
        ctx["todos"] = []
        d["open_proposals"] = []
    else:
        ctx["todos"] = relevant(ctx.get("todos", []))
        d["open_proposals"] = relevant(d["open_proposals"])
    if d.get("run_id"):
        run = db.execute("SELECT state FROM brain_run WHERE id=? AND matter_id=?", (d["run_id"],mid)).fetchone()
        if run and run[0] in ("failed","interrupted","blocked"):
            d["status"] = run[0]
        elif d["status"] == "waiting_owner" and not pending(db, mid, d["run_id"]):
            d["status"] = "resume_required"
    d.update(ctx)
    for k in ("context_json", "verified_fact_ids_json", "open_proposals_json"):
        d.pop(k, None)
    return d


def bind_server(ledger, rid, secret):
    if not rid:
        return None
    with ledger.connect() as db:
        row = db.execute("SELECT key_digest FROM run_auth WHERE run_id=?", (rid,)).fetchone()
        if not row or not secret or not hmac.compare_digest(row[0], digest(secret)):
            reject("INVALID_REFERENCE")
    return rid
