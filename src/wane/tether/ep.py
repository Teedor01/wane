import json
import sqlite3
import threading
import time

from wane.kernel.crypto import hash_obj
from wane.kernel.evaluator import decide, level_due
from wane.tether.grants import GrantError, verify_grant
from wane.tether.proof import ProofError, idempotency_ref, verify_proof
from wane.tether.provider import ProviderError
from wane.tether.provider_service import ProviderUnavailable
from wane.witness.errors import WitnessRefused, WitnessUnavailable
from wane.witness.writer import ForkSuspected, WriterBlocked
from wane.kernel.records import verify_chain


class _Unavailable(Exception):
    def __init__(self, code, detail):
        super().__init__("%s: %s" % (code, detail))
        self.code, self.detail = code, detail


def _rejected(code, detail=""):
    return {"status": "rejected", "code": code, "detail": detail}


class TetherEP:
    def __init__(self, *, trust, policy, audience, grant_issuer_public, adapter_writer, witness, provider, state_path, clock=None, max_skew=60,
                 submitter="adapter"):
        self._trust, self._policy, self._aud, self._issuer = trust, policy, audience, grant_issuer_public
        self._w, self._witness, self._provider, self._submitter = adapter_writer, witness, provider, submitter
        self._clock, self._skew = clock or (lambda: int(time.time())), max_skew
        self._lock = threading.RLock()
        self._cx = sqlite3.connect(str(state_path), isolation_level=None, check_same_thread=False, timeout=30)
        self._cx.execute("PRAGMA journal_mode=WAL")
        self._cx.execute("PRAGMA synchronous=FULL")
        self._cx.executescript("""
            CREATE TABLE IF NOT EXISTS ops(
              agent_key_id TEXT NOT NULL, nonce TEXT NOT NULL, request_id TEXT NOT NULL, proof_hash TEXT, capability_id TEXT NOT NULL,
              idem_ref TEXT NOT NULL, amount INTEGER NOT NULL, action_class TEXT NOT NULL, decision TEXT, reasons_json TEXT NOT NULL,
              level TEXT, effective INTEGER NOT NULL, state TEXT NOT NULL, decision_seq INTEGER, result_seq INTEGER, outcome_json TEXT,
              PRIMARY KEY (agent_key_id, nonce), UNIQUE (agent_key_id, request_id));
            CREATE TABLE IF NOT EXISTS meta(k TEXT PRIMARY KEY, v INTEGER NOT NULL);
        """)

    # test seam: crash injection points. Inert in production.
    def _failpoint(self, name):
        pass

    def close(self):
        self._cx.close()

    # ------------------------------------------------------------------------------------------ small state helpers
    def _hwm(self):
        r = self._cx.execute("SELECT v FROM meta WHERE k='hwm'").fetchone()
        return r[0] if r else 0

    def _bump_hwm(self, t):
        self._cx.execute("INSERT INTO meta VALUES ('hwm', ?) ON CONFLICT(k) DO UPDATE SET v=MAX(v, excluded.v)", (t,))

    _COLS = ("agent_key_id", "nonce", "request_id", "proof_hash", "capability_id", "idem_ref", "amount", "action_class", "decision", "reasons_json",
             "level", "effective", "state", "decision_seq", "result_seq", "outcome_json")

    def _row(self, where, args):
        r = self._cx.execute("SELECT %s FROM ops WHERE %s" % (",".join(self._COLS), where), args).fetchone()
        return dict(zip(self._COLS, r)) if r else None

    def _rows_open(self):
        return [dict(zip(self._COLS, r)) for r in self._cx.execute(
            "SELECT %s FROM ops WHERE state != 'complete' ORDER BY effective, rowid" % ",".join(self._COLS)).fetchall()]

    # ------------------------------------------------------------------------------------------ witness reads
    def _read_chain(self, chain_id):
        try:
            head = self._witness.head(chain_id)
            out, nxt = [], 1
            while nxt <= head["seq"]:
                got = self._witness.items(chain_id, nxt, 100)
                if not got:
                    break
                out.extend(it["record"] for it in got)
                nxt = got[-1]["record"]["seq"] + 1
        except (WitnessUnavailable, WitnessRefused) as ex:
            raise _Unavailable("witness_unavailable", str(ex)) from None
        if len(out) != head["seq"]:
            raise _Unavailable("witness_unavailable", "the witness did not return the whole %s chain" % chain_id)
        errs = verify_chain(out, self._trust.resolve_key, self._trust.role_of_key_id)
        if errs:
            raise _Unavailable("chain_invalid", "the witnessed %s chain does not verify: %s" % (chain_id, errs[0]))
        return out

    def _level_at(self, cap, t, transitions):
        """Same timeline rule as the verifier, registration only (see the module note)."""
        reg = next((r for r in transitions if r["kind"] == "register" and r["body"]["capability_id"] == cap
                    and r["body"]["policy_hash"] == self._policy.policy_hash), None)
        if reg is None or reg["body"]["anchor"] > t:
            return None
        return level_due(self._policy, reg["body"]["anchor"], t)

    # ------------------------------------------------------------------------------------------ settling and recovery
    def _sync_from_chain(self, chain):
        """Make local state agree with the witnessed adapter chain (the source of truth for nonces, high-water mark and progress)."""
        decisions = {(r["body"]["agent_key_id"], r["body"]["request_nonce"]): r for r in chain if r["kind"] == "request_decision"}
        results = {(r["body"]["action_id"], r["body"]["idempotency_ref"]): r for r in chain if r["kind"] == "provider_result"}
        for key, d in decisions.items():
            b = d["body"]
            self._cx.execute("BEGIN IMMEDIATE")
            try:
                self._bump_hwm(b["effective_time"])
                if not self._row("agent_key_id=? AND nonce=?", key):
                    self._cx.execute("INSERT INTO ops(agent_key_id, nonce, request_id, proof_hash, capability_id, idem_ref, amount, action_class, decision,"
                                     " reasons_json, level, effective, state, decision_seq) VALUES (?,?,?,NULL,?,?,?,?,?,?,?,?,'reserved',?)",
                                     (key[0], key[1], b["action_id"], b["capability_id"], b["idempotency_ref"], b["amount"], b["action_class"],
                                      b["decision"], json.dumps(b["reasons"]), b["policy_level"], b["effective_time"], d["seq"]))
                self._cx.execute("COMMIT")
            except BaseException:
                if self._cx.in_transaction:
                    self._cx.execute("ROLLBACK")
                raise
        for row in self._rows_open():
            d = decisions.get((row["agent_key_id"], row["nonce"]))
            if d is None:
                if row["state"] == "reserved":                 # reserved locally, never witnessed: nothing could have been done; discard
                    self._cx.execute("DELETE FROM ops WHERE agent_key_id=? AND nonce=?", (row["agent_key_id"], row["nonce"]))
                continue
            res = results.get((row["request_id"], row["idem_ref"]))
            if res is not None:
                self._finish(row, d["seq"], res)
            elif d["body"]["decision"] == "refuse":
                self._finish_refused(row, d["seq"])
            elif row["state"] == "reserved":
                self._cx.execute("UPDATE ops SET state='authorized', decision_seq=?, decision='accept' WHERE agent_key_id=? AND nonce=?",
                                 (d["seq"], row["agent_key_id"], row["nonce"]))

    def _outcome_accepted(self, row, dseq, res):
        b = res["body"]
        return {"status": "accepted", "retry": False, "decision_seq": dseq, "result_seq": res["seq"], "operation_id": b["provider_operation_id"],
                "amount": b["amount"], "provider_status": b["result_state"], "idempotency_ref": row["idem_ref"]}

    def _finish(self, row, dseq, res):
        out = self._outcome_accepted(row, dseq, res)
        self._cx.execute("UPDATE ops SET state='complete', decision='accept', decision_seq=?, result_seq=?, outcome_json=? WHERE agent_key_id=? AND nonce=?",
                         (dseq, res["seq"], json.dumps(out), row["agent_key_id"], row["nonce"]))
        return out

    def _finish_refused(self, row, dseq):
        out = {"status": "refused", "retry": False, "decision_seq": dseq, "reasons": json.loads(row["reasons_json"])}
        self._cx.execute("UPDATE ops SET state='complete', decision='refuse', decision_seq=?, outcome_json=? WHERE agent_key_id=? AND nonce=?",
                         (dseq, json.dumps(out), row["agent_key_id"], row["nonce"]))
        return out

    def _call_provider(self, fn, *args):
        try:
            return fn(*args)
        except ProviderUnavailable as ex:
            raise _Unavailable("provider_unavailable", "the operation is authorized and witnessed; resend the identical request or recover to settle it (%s)" % ex) from None

    def _drive(self, row):
        """Complete one authorized operation: find or create the provider entry by its stable reference, then witness the result."""
        key = (row["agent_key_id"], row["nonce"])
        if row["state"] == "authorized":
            found = self._call_provider(self._provider.lookup, row["idem_ref"])
            res = found if found else self._call_provider(self._provider.charge, row["idem_ref"], row["amount"])
            self._failpoint("after_provider_commit")
            self._cx.execute("UPDATE ops SET state='charged' WHERE agent_key_id=? AND nonce=?", key)
        else:
            res = self._call_provider(self._provider.lookup, row["idem_ref"])
            if not res:
                raise _Unavailable("provider_unavailable", "provider holds no entry for a charged operation; refusing to guess")
        if res["amount"] != row["amount"]:
            raise _Unavailable("provider_mismatch", "provider amount differs from the accepted amount")
        body = {"action_id": row["request_id"], "idempotency_ref": row["idem_ref"], "provider_operation_id": res["operation_id"],
                "result_state": res["status"], "amount": res["amount"], "provider_cursor": res["cursor"]}
        try:
            rec, _ = self._w.append_witnessed("provider_result", body, self._clock(), self._witness, self._submitter)
        except (WitnessUnavailable, WitnessRefused, WriterBlocked) as ex:
            raise _Unavailable("witness_unavailable", "the provider result is not yet witnessed: %s" % ex) from None
        except ForkSuspected as ex:
            raise _Unavailable("fork_suspected", str(ex)) from None
        self._failpoint("after_result_witnessed")
        return self._finish(row, row["decision_seq"], rec)

    def _settle(self):
        """Resolve a pending record, resync from the witnessed chain, then complete every authorized operation."""
        try:
            self._w.submit_pending(self._witness, self._submitter)
        except (WitnessUnavailable, WitnessRefused) as ex:
            raise _Unavailable("witness_unavailable", str(ex)) from None
        except ForkSuspected as ex:
            raise _Unavailable("fork_suspected", str(ex)) from None
        self._sync_from_chain(self._read_chain("adapter"))
        for row in self._rows_open():
            if row["state"] in ("authorized", "charged"):
                self._drive(row)

    def recover(self) -> dict:
        """Startup / post-restore procedure (architecture 7.3). Rebuilds local state from the witnessed chain and completes authorized operations."""
        with self._lock:
            try:
                try:
                    status = self._w.recover(self._witness, self._submitter)
                except (WitnessUnavailable, WitnessRefused) as ex:
                    raise _Unavailable("witness_unavailable", str(ex)) from None
                except ForkSuspected as ex:
                    raise _Unavailable("fork_suspected", str(ex)) from None
                self._settle()
                return {"status": "recovered", "writer": status, "open_operations": len(self._rows_open())}
            except _Unavailable as ex:
                return {"status": "not_recovered", "code": ex.code, "detail": ex.detail}

    # ------------------------------------------------------------------------------------------ request handling
    def _unavailable(self, ex):
        return {"status": "unavailable", "code": ex.code, "detail": ex.detail}

    def _result_for(self, row):
        row = self._row("agent_key_id=? AND nonce=?", (row["agent_key_id"], row["nonce"]))
        if row["state"] == "complete":
            return dict(json.loads(row["outcome_json"]), retry=True)
        return {"status": "unavailable", "code": "not_settled", "detail": "the operation is recorded but not yet settled"}

    def handle(self, token, proof, *, method, path) -> dict:
        with self._lock:
            now = self._clock()
            try:
                claims = verify_grant(token, self._issuer, audience=self._aud, now=now)
            except GrantError as ex:
                return _rejected("grant_invalid", str(ex))
            if claims["policy_hash"] != self._policy.policy_hash:
                return _rejected("policy_mismatch", "the grant is for a different policy")
            try:
                f = verify_proof(proof, grant_token=token, grant_claims=claims, audience=self._aud, method=method, path=path, now=now, max_skew=self._skew)
            except ProofError as ex:
                return _rejected("proof_invalid", str(ex))
            cap, agent, ph = claims["cap"], claims["sub"], hash_obj(proof)

            row = self._row("agent_key_id=? AND nonce=?", (agent, f["nonce"]))
            if row:
                if row["proof_hash"] != ph:
                    return _rejected("replay", "this nonce was already used")
                try:
                    self._settle()
                except _Unavailable as ex:
                    return self._unavailable(ex)
                return self._result_for(row)
            if self._row("agent_key_id=? AND request_id=?", (agent, f["request_id"])):
                return _rejected("request_id_reused", "this request id was already used with a different nonce")

            try:
                self._settle()
                transitions = self._read_chain("transitions")
            except _Unavailable as ex:
                return self._unavailable(ex)
            eff = max(now, self._hwm())
            level = self._level_at(cap, eff, transitions)
            if level is None:
                return _rejected("capability_unregistered", "no witnessed registration for this capability and policy")

            dec = decide(self._policy, level, {"amount": f["amount"], "action_class": f["action_class"]})
            idem = idempotency_ref(cap, f["request_id"])
            self._cx.execute("BEGIN IMMEDIATE")                      # nonce reservation and high-water mark are one atomic step
            try:
                self._cx.execute("INSERT INTO ops(agent_key_id, nonce, request_id, proof_hash, capability_id, idem_ref, amount, action_class, decision,"
                                 " reasons_json, level, effective, state) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,'reserved')",
                                 (agent, f["nonce"], f["request_id"], ph, cap, idem, f["amount"], f["action_class"],
                                  "accept" if dec.accept else "refuse", json.dumps(list(dec.reasons)), level, eff))
                self._bump_hwm(eff)
                self._cx.execute("COMMIT")
            except BaseException:
                if self._cx.in_transaction:
                    self._cx.execute("ROLLBACK")
                raise
            self._failpoint("after_reserve")

            body = {"capability_id": cap, "action_id": f["request_id"], "amount": f["amount"], "action_class": f["action_class"],
                    "decision": "accept" if dec.accept else "refuse", "request_nonce": f["nonce"], "effective_time": eff, "idempotency_ref": idem,
                    "policy_level": level, "agent_key_id": agent, "grant_id": claims["jti"], "clock_mark": eff, "reasons": list(dec.reasons)}
            try:
                rec, _ = self._w.append_witnessed("request_decision", body, now, self._witness, self._submitter)
            except (WitnessUnavailable, WitnessRefused, WriterBlocked) as ex:
                return {"status": "unavailable", "code": "witness_unavailable",
                        "detail": "the decision is not witnessed, so nothing was done; it may still be completed on recovery: resend the identical request to learn the outcome (%s)" % ex}
            except ForkSuspected as ex:
                return {"status": "unavailable", "code": "fork_suspected", "detail": str(ex)}
            row = self._row("agent_key_id=? AND nonce=?", (agent, f["nonce"]))
            if not dec.accept:
                self._failpoint("after_decision_witnessed")
                return self._finish_refused(row, rec["seq"])
            self._cx.execute("UPDATE ops SET state='authorized', decision_seq=? WHERE agent_key_id=? AND nonce=?", (rec["seq"], agent, f["nonce"]))
            self._failpoint("after_decision_witnessed")
            row = self._row("agent_key_id=? AND nonce=?", (agent, f["nonce"]))
            try:
                return self._drive(row)
            except _Unavailable as ex:
                return self._unavailable(ex)
            except ProviderError as ex:
                return {"status": "error", "code": ex.code, "detail": ex.detail}
