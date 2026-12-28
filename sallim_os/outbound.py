"""Server-private effect service. Only propose() belongs on the resident interface."""
from __future__ import annotations

import hashlib
import hmac
import json
import secrets
import time
from pathlib import Path
from types import MappingProxyType

from . import native
from .gate import DecisionSpec, EffectSpec, PermitSpec, TextSpec, evaluate_gate, job_digest
from .security_fixes import canonical, digest, reserved, unlocked, verified


def require(condition, reason="outbound boundary denied"):
    if not condition:
        raise PermissionError(reason)


def check_scope(db, mid, eid, cid, verb, via):
    matter = unlocked(db, mid)
    env = db.execute("SELECT * FROM envelope WHERE id=? AND matter_id=? AND expires_at>?",
                     (eid, mid, int(time.time()))).fetchone()
    contact = db.execute("""SELECT * FROM contact WHERE id=? AND status='verified'
                            AND integ>=2 AND valid_until>?""", (cid, int(time.time()))).fetchone()
    require(env and contact and not reserved(cid) and via == contact["channel"] + ":" + contact["address"])
    require(verb in json.loads(env["allowed_verbs_json"]) and cid in json.loads(env["allowed_contacts_json"]))
    require(db.execute("SELECT outbound_enabled FROM home_state WHERE id=1").fetchone()[0])
    return matter, env, contact


class Outbound:
    """Routes & key come from the owner's protected configuration, never from a tool call."""
    def __init__(self, ledger, routes, key: bytes):
        require(type(key) is bytes and len(key) >= 32)
        self.ledger = ledger
        self._key = key
        self.routes = MappingProxyType(dict(routes))
        require(all(v.startswith(("plugin.", "channel.")) for v in self.routes))

    def propose(self, mid, eid, cid, verb, occ, arguments, *, certificates=(), refs=()):
        route = self.routes[verb]
        require(all(type(v) is str and v and "|" not in v for v in (mid, cid, verb, occ)))
        # No model-supplied sender, channel endpoint, file path, or business purpose.
        with self.ledger.immediate() as db:
            check_scope(db, mid, eid, cid, verb, route.via)
            db.execute("INSERT OR IGNORE INTO outbound_witness VALUES(1,?)", (self.ledger.witness.identity,))
            require(db.execute("SELECT identity FROM outbound_witness").fetchone()[0] == self.ledger.witness.identity)
            for fid in refs:
                verified(db, mid, fid)
            files = route.check(db, mid, arguments, certificates)
        body = canonical(dict(route=route.identity, via=route.via, args=arguments,
                              certificates=list(certificates), files=files, refs=list(refs)))
        require(len(body.encode()) <= 8192)
        return self.ledger.propose_effect(matter_id=mid, envelope_id=eid, contact_id=cid, verb=verb,
                 cls="R2", occ=occ, purpose=verb, body=body, files=files, fact_refs=list(refs))

    def _proof(self, eff, nonce):
        msg = canonical(["Kordel/Seal/v1", eff["id"], eff["digest"], eff["face_json"], nonce])
        return nonce + "." + hmac.digest(self._key, msg.encode(), "sha256").hex()

    def _gate(self, db, effect_id, approval=None):
        eff = db.execute("SELECT * FROM effect WHERE id=?", (effect_id,)).fetchone()
        require(eff and eff["state"] == ("approved" if approval else "draft"))
        e = dict(eff)
        verb, mid, cid = e["verb"], e["matter_id"], e["contact_id"]
        route = self.routes[verb]
        m, env, c = check_scope(db, mid, e["envelope_id"], cid, verb, route.via)
        require(e["cls"] == "R2" and e["via"] == route.via and e["purpose"] == verb)
        require(e["epoch"] == self.ledger.get_epoch(db) and c["updated_seq"] <= e["created_seq"])
        require(not any((e["amount"],e["at_time"],e["until_time"],e["again_id"],json.loads(e["carried_json"]))))
        require(not db.execute("SELECT 1 FROM op WHERE matter_id=? AND unseen=1", (mid,)).fetchone())
        slot = db.execute("SELECT * FROM slot WHERE id=? AND state='open'", (e["slot_id"],)).fetchone()
        require(slot and all("|" not in v for v in (mid,cid,verb,e["occ"])))
        require(slot["slot_key"] == "|".join((mid,cid,verb,e["occ"])))
        require((slot["matter_id"],slot["contact_id"],slot["purpose"],slot["occ_window"]) == (mid,cid,verb,e["occ"]))
        body = json.loads(e["body"])
        require(canonical(body) == e["body"] and body["route"] == route.identity and body["via"] == route.via)
        require(body["refs"] == json.loads(e["fact_refs_json"]))
        for fid in body["refs"]:
            require(verified(db, mid, fid)["updated_seq"] <= e["created_seq"])
        files = route.check(db, mid, body["args"], body["certificates"])
        require(files == body["files"] == json.loads(e["files_json"]))
        spec = EffectSpec(e["id"], verb, "R2", mid, frozenset([cid]), via=e["via"], occ=e["occ"],
                          purpose=verb, text=TextSpec(body=e["body"]), files=tuple(map(tuple,files)),
                          epoch=e["epoch"], salt=e["salt"], slot_key=slot["slot_key"], envelope_id=env["id"],
                          to_integ=c["integ"], to_verified=True, to_until=c["valid_until"])
        require(job_digest(spec) == e["digest"], "JOB changed")
        permits = [PermitSpec(verb, mid, frozenset([cid]), until=env["expires_at"])]
        options = dict(now=time.time(), hush=bool(m["hush"]), book=self.ledger.build_address_book(db))
        verdict, card = evaluate_gate(spec, permits, **options)
        require(verdict == "물음" and card == json.loads(e["face_json"]))
        if approval:
            a = approval
            require(a["effect_id"] == effect_id and a["voice"] == "seal" and not a["used"]
                    and not a["invalidated_seq"] and a["face_json"] == e["face_json"] and a["digest"] == e["digest"])
            require(0 <= time.time() - a["created_at"] <= 600)
            require(hmac.compare_digest(a["seal_token"], self._proof(e, a["seal_token"].split(".")[0])))
            moved = tuple(x[0] for x in db.execute("SELECT reason FROM moved WHERE approval_id=?", (a["id"],)))
            decision = DecisionSpec(a["digest"], frozenset(card), a["voice"], a["seal_token"], moved)
            require(evaluate_gate(spec, permits, decision=decision, **options)[0] == "유예")
        return e, card, slot["slot_key"], body, route

    def seal(self, effect_id):
        with self.ledger.immediate() as db:
            e, face, *_ = self._gate(db, effect_id)
        # The trusted process initiates a synchronous native prompt; there is no token input API.
        response = native.native_seal({"title":"Kordel", "effect_id":effect_id, "digest":e["digest"], "face":face})
        require(response.get("ok") is True and response.get("approved") is True
                and response.get("mode") == "native_nsalert" and response.get("returncode") == 0
                and response.get("digest") == e["digest"] and response.get("effect_id") == effect_id)
        nonce = response["nonce"]
        require(bool(nonce) and abs(time.time()-response["timestamp"]) < 120)
        expected = hashlib.sha256(f"SALLIM-NATIVE-SEAL-V1|{effect_id}|{e['digest']}|{nonce}".encode()).hexdigest()
        require(hmac.compare_digest(response["seal_token"], expected))
        aid = "app:" + secrets.token_hex(16)
        with self.ledger.immediate() as db:
            fresh, new_face, *_ = self._gate(db, effect_id)
            require(e == fresh and face == new_face)
            seq = self.ledger._append_event(db, "owner", "seal", "effect_approve", e["matter_id"],
                                            {"approval_id":aid,"effect_id":effect_id,"digest":e["digest"]})
            db.execute("""INSERT INTO approval(id,effect_id,digest,face_json,approved_seq,voice,seal_token,created_at)
                          VALUES(?,?,?,?,?,'seal',?,?)""",
                       (aid,effect_id,e["digest"],e["face_json"],seq,self._proof(e,nonce),int(time.time())))
            db.execute("UPDATE effect SET state='approved' WHERE id=?", (effect_id,))
        return aid

    def execute(self, effect_id, approval_id):
        return self.ledger.execute_approved_effect(effect_id, approval_id, self)

    def _execute(self, effect_id, approval_id):
        ledger = self.ledger
        att = "att:" + secrets.token_hex(16)
        with ledger.immediate() as db:
            a = db.execute("SELECT * FROM approval WHERE id=?", (approval_id,)).fetchone()
            require(a)
            e, _, slot, body, route = self._gate(db, effect_id, a)
            home = db.execute("SELECT witness_path FROM home_state WHERE id=1").fetchone()
            require(Path(home[0]).samefile(ledger.witness.path) and not ledger.db_path.samefile(ledger.witness.path))
            # Reserve under the same main writer lock as final authorization. Never release a claim.
            trusted = db.execute("SELECT identity FROM outbound_witness WHERE id=1").fetchone()
            require(trusted and trusted[0] == ledger.witness.identity, "witness replaced")
            claim = ledger.witness.reserve_before_send(slot, effect_id, e["digest"], identity=trusted[0])
            db.execute("UPDATE approval SET used=1 WHERE id=?", (approval_id,))
            db.execute("UPDATE slot SET state='uncertain',locked_by_effect=? WHERE id=?", (effect_id,e["slot_id"]))
            db.execute("UPDATE effect SET state='uncertain' WHERE id=?", (effect_id,))
            db.execute("""INSERT INTO attempt(id,effect_id,approval_id,slot_key,digest,witness_seq,state,started_at)
                          VALUES(?,?,?,?,?,?,'uncertain',?)""",
                       (att,effect_id,approval_id,slot,e["digest"],claim.seq,int(time.time())))
            ledger._append_event(db, "gate", "none", "attempt_depart" if claim.granted else "witness_denied",
                                 e["matter_id"], {"attempt":att,"witness":claim.seq})
        if not claim.granted:
            return {"ok":False,"state":"uncertain","reason":"previous_claim","attempt_id":att}
        try:
            result = route.send(ledger, e["matter_id"], body, digest(["slot",slot]))
            require(result in ("accepted", "handoff", "draft_opened", "remote_input_submitted"))
        except Exception as error:
            # A lost response may mean successful delivery. Never log exception text or retry.
            with ledger.immediate() as db:
                db.execute("UPDATE attempt SET finished_at=?, error=? WHERE id=?",
                           (int(time.time()),type(error).__name__,att))
                ledger._append_event(db,"world","channel","attempt_uncertain",e["matter_id"],{"attempt":att})
            return {"ok":False, "attempt_id":att, "state":"uncertain"}
        with ledger.immediate() as db:
            db.execute("UPDATE attempt SET state='confirmed',finished_at=? WHERE id=?", (int(time.time()),att))
            db.execute("UPDATE effect SET state='confirmed' WHERE id=?", (effect_id,))
            db.execute("UPDATE slot SET state='sent' WHERE id=?", (e["slot_id"],))
            ledger._append_event(db,"world","channel","attempt_confirmed",e["matter_id"],{"attempt":att,"ack":result})
        ledger.witness.mark_outcome(slot,effect_id,"confirmed")
        return {"ok":True,"attempt_id":att,"state":"confirmed","ack":result,"witness_seq":claim.seq}
