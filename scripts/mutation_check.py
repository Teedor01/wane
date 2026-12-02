import importlib.util
import os
import pathlib
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
PY = str(ROOT / ".venv/bin/python")

MUTANTS = [
    ("policy: allow max to rise", "src/wane/kernel/policy.py", 'if spec["type"] == "max" and vb > va:', 'if spec["type"] == "max" and vb > va + 10**9:', "tests/test_policy.py"),
    ("policy: allow set to gain members", "src/wane/kernel/policy.py", 'if spec["type"] == "set" and not set(vb) <= set(va):', 'if False:', "tests/test_policy.py"),
    ("evaluator: level_due off by one", "src/wane/kernel/evaluator.py", "if now >= anchor + policy.offset(name):", "if now > anchor + policy.offset(name):", "tests/test_evaluator.py"),
    ("evaluator: ignore min_amount", "src/wane/kernel/evaluator.py", "if type(amt) is not int or amt < min_amount:", "if type(amt) is not int:", "tests/test_evaluator.py"),
    ("evaluator: allow skipping a level", "src/wane/kernel/evaluator.py", "if next_level(policy, from_level) != to_level:", "if False:", "tests/test_evaluator.py"),
    ("crypto: drop domain separation", "src/wane/kernel/crypto.py", "return self._sk.sign(_domain(context) + message).hex()", "return self._sk.sign(message).hex()", "tests/test_crypto.py"),
    ("records: hash ignores body", "src/wane/kernel/records.py", "return {k: rec[k] for k in CORE_FIELDS}", 'return {k: rec[k] for k in CORE_FIELDS if k != "body"}', "tests/test_records.py"),
    ("records: chain ignores prev_hash links", "src/wane/kernel/records.py", "if rec.get(\"prev_hash\") != prev:", "if False:", "tests/test_records.py"),
    ("trustroot: allow one key in two roles", "src/wane/kernel/trustroot.py", "if len(set(ids)) != len(ids):", "if False:", "tests/test_trustroot.py"),
    ("grants: remove header alg check", "src/wane/tether/grants.py", '        if header.get("alg") != ALG:\n', "        if False:\n", "tests/test_grants_jwt.py"),
    ("grants: loosen algorithm pin", "src/wane/tether/grants.py", "algorithms=[ALG], audience=audience", 'algorithms=["EdDSA", "HS256"], audience=audience', "tests/test_grants_jwt.py"),
    ("witness: skip predecessor check", "src/wane/witness/store.py", "if prev != head_hash:", "if False:", "tests/test_witness_store.py"),
    ("witness: skip role authorization", "src/wane/witness/store.py", "if self._trust.role_of_key_id(kid) != CHAIN_RULES[record[\"chain_id\"]][\"role\"]:", "if False:", "tests/test_witness_store.py"),
    ("witness: duplicate gets a fresh ack", "src/wane/witness/store.py", "return SubmitResult(True, \"duplicate\", self._ack_from_row(chain, seq, *existing))", "return SubmitResult(True, \"ok\", self._ack_from_row(chain, seq, existing[0], self._clock(), existing[2]))", "tests/test_witness_store.py"),
    ("witness: unbounded conflict storage", "src/wane/witness/store.py", "if n >= self._cfg.max_conflicts_per_chain:", "if False:", "tests/test_witness_store.py"),
    ("witness: no size limit", "src/wane/witness/store.py", "if size > self._cfg.max_record_bytes:", "if False:", "tests/test_witness_store.py"),
    ("witness: no disk floor", "src/wane/witness/store.py", "if self._free_bytes() < self._cfg.min_free_bytes:", "if False:", "tests/test_witness_store.py"),
    ("witness: ack before durable commit order (no fsync setting)", "src/wane/witness/store.py", 'self._cx.execute("PRAGMA synchronous=FULL")', 'self._cx.execute("PRAGMA synchronous=OFF")', "tests/test_witness_store.py"),
    ("client: accept unvalidated ack", "src/wane/witness/client.py", "            if not verify_ack(body.get(\"ack\"), self._pub, record):\n                raise WitnessUnavailable(\"witness returned an invalid acknowledgement\")\n            return body[\"ack\"]", "            return body.get(\"ack\")", "tests/test_witness_http.py"),
    ("writer: allow append while pending", "src/wane/witness/writer.py", "if self.pending_records():\n            raise WriterBlocked", "if False:\n            raise WriterBlocked", "tests/test_chainwriter.py"),
    ("writer: accept mismatched ack", "src/wane/witness/writer.py", "!= (rec[\"chain_id\"], rec[\"seq\"], rec[\"record_hash\"]):\n                    raise WitnessUnavailable", "!= (rec[\"chain_id\"], rec[\"seq\"], rec[\"record_hash\"]) and False:\n                    raise WitnessUnavailable", "tests/test_chainwriter.py"),
    ("writer: ignore divergence at recovery", "src/wane/witness/writer.py", "if it is None or it[\"record\"][\"record_hash\"] != mine[\"record_hash\"]:", "if False:", "tests/test_chainwriter.py"),
    ("checkpoint: skip cosignature check", "src/wane/witness/checkpoint.py", "if not verify_signature(witness_public, \"witness-ack\", msg, cp[\"cosignature\"]):", "if False:", "tests/test_checkpoint.py"),
    ("checkpoint: skip rollback length check", "src/wane/witness/checkpoint.py", "if head[\"seq\"] < cp[\"seq\"]:", "if False:", "tests/test_checkpoint.py"),
    # --- verifier
    ("verifier: observation needs no witness receipt", "src/wane/verifier/verify.py", 'if wit_view is None or not obs_chain.witnessed(o["seq"]):', "if False:", "tests/test_verifier_levels.py tests/test_verifier_never_upgrade.py"),
    ("verifier: ignore observer_id binding", "src/wane/verifier/verify.py", 'if b["observer_id"] != o["author_key_id"]:', "if False:", "tests/test_verifier_levels.py"),
    ("verifier: observation need not reference a real claim", "src/wane/verifier/verify.py", "if tgt is None:\n            problems.append", "if False:\n            problems.append", "tests/test_verifier_levels.py"),
    ("verifier: contradiction does not override corroboration", "src/wane/verifier/verify.py", 'if "CONTRADICTED" in verdicts or contra_snap:', 'if ("CONTRADICTED" in verdicts and "CORROBORATED" not in verdicts) or contra_snap:', "tests/test_verifier_levels.py"),
    ("verifier: snapshot mismatch does not contradict", "src/wane/verifier/verify.py", "contra_snap = state is not None and state[0] in (MISMATCHED, ACCEPTED_NO_CHARGE)", "contra_snap = False", "tests/test_verifier_levels.py"),
    ("verifier: matching snapshot upgrades to corroborated", "src/wane/verifier/verify.py", "            c[\"level3\"] = {\"status\": NOT_OBSERVED, \"reason\": why, \"evidence\": []}", "            c[\"level3\"] = {\"status\": \"CORROBORATED\" if state is not None and state[0] == MATCHED else NOT_OBSERVED, \"reason\": why, \"evidence\": []}", "tests/test_verifier_levels.py tests/test_verifier_never_upgrade.py tests/test_verifier_report.py"),
    ("verifier: unwitnessed decision counts as recorded", "src/wane/verifier/verify.py", "elif not wit:\n            l2 =", "elif False:\n            l2 =", "tests/test_verifier_levels.py"),
    ("verifier: skip the over-cap rule", "src/wane/verifier/verify.py", 'rules.append(rule("accepted-request-within-limits-of-the-level-due", dec.accept, "; ".join(dec.reasons)))', "pass", "tests/test_verifier_levels.py"),
    ("verifier: skip nonce uniqueness", "src/wane/verifier/verify.py", 'rules.append(rule("request-nonce-unique", nk not in seen_nonce,', 'rules.append(rule("request-nonce-unique", True or nk not in seen_nonce,', "tests/test_verifier_levels.py"),
    ("verifier: take claims from the local copy, not the witness copy", "src/wane/verifier/verify.py", "            ch.records = list(base)\n", "            ch.records = list(local)\n", "tests/test_verifier_integrity.py"),
    ("verifier: no witness comparison", "src/wane/verifier/verify.py", 'if local[i]["record_hash"] != base[i]["record_hash"]:', "if False:", "tests/test_verifier_integrity.py"),
    ("verifier: restoration needs no approval", "src/wane/verifier/verify.py", 'rule("cites-a-valid-approval", ap_valid,', 'rule("cites-a-valid-approval", True,', "tests/test_verifier_levels.py"),
    ("verifier: approval signature not checked", "src/wane/verifier/verify.py", 'rules = [rule("approver-signature-valid", ok_sig),', 'rules = [rule("approver-signature-valid", True),', "tests/test_verifier_levels.py"),
    ("verifier: restoration does not re-anchor", "src/wane/verifier/verify.py", "effective_anchor(policy, b[\"target_level\"], b[\"effective_time\"])))", "timeline[cap][0][2]))", "tests/test_verifier_levels.py"),
    ("report: allow the word verified", "src/wane/verifier/report.py", 'if re.search(r"\\bverified\\b", s, re.IGNORECASE):', "if False:", "tests/test_verifier_report.py"),
    ("report: allow CORROBORATED without an observation", "src/wane/verifier/report.py", 'if not any(isinstance(e, dict) and e.get("chain_id") == "observations" for e in l3["evidence"]):', "if False:", "tests/test_verifier_report.py"),
    ("reconcile: incomplete snapshot treated as proof of no charge", "src/wane/verifier/reconcile.py", "elif complete and snap[\"created_time\"] >= b[\"effective_time\"] + completion_window:", "elif snap[\"created_time\"] >= b[\"effective_time\"] + completion_window:", "tests/test_verifier_levels.py"),
    # --- stage 3: witness export, bundle loader, CLI, conformance suite
    ("export: skip acknowledgement verification", "src/wane/witness/export.py", "if not verify_ack(ack, self._pub, rec):", "if False:", "tests/test_witness_export.py"),
    ("export: skip record hash recomputation", "src/wane/witness/export.py", "if not intact:", "if False:", "tests/test_witness_export.py"),
    ("export: allow duplicate or unordered items", "src/wane/witness/export.py", 'or rec["seq"] <= last:', "or False:", "tests/test_witness_export.py"),
    ("export: accept an item filed under the wrong chain", "src/wane/witness/export.py", 'rec.get("chain_id") != cid or', "False or", "tests/test_witness_export.py"),
    ("bundle: accept unknown manifest keys", "src/wane/evidence/bundle.py", "    if extra:\n", "    if False:\n", "tests/test_bundle.py"),
    ("bundle: evaluation time may be missing", "src/wane/evidence/bundle.py", "    if now is None:\n        raise BundleError(\"no evaluation time", "    if False:\n        raise BundleError(\"no evaluation time", "tests/test_bundle.py"),
    ("bundle: overwrite an existing bundle", "src/wane/evidence/bundle.py", "root.mkdir(parents=True, exist_ok=False)", "root.mkdir(parents=True, exist_ok=True)", "tests/test_bundle.py"),
    ("cli: integrity findings still exit zero", "src/wane/evidence/cli.py", 'return 3 if report["integrity"]["findings"] else 0', "return 0", "tests/test_verifier_cli.py"),
    ("cli: overwrite an existing report file", "src/wane/evidence/cli.py", 'open(args.out, "x")', 'open(args.out, "w")', "tests/test_verifier_cli.py"),
    ("cli: refused report still exits zero", "src/wane/evidence/cli.py", "        return 4\n", "        return 0\n", "tests/test_verifier_cli.py"),
    ("conformance: unavailable-mode statuses not checked", "src/wane/conformance/suite.py", 'for c in r["claims"] if c["level3"]["status"] not in UNOBSERVED]', 'for c in r["claims"] if False]', "tests/test_conformance.py"),
    ("conformance: chain author role not checked", "src/wane/conformance/suite.py", 'if role != CHAIN_RULES[cid]["role"]:', "if False:", "tests/test_conformance.py"),
    ("conformance: no corroboration required in the enabled run", "src/wane/conformance/suite.py", "    if not corr:\n", "    if False:\n", "tests/test_conformance.py"),
    ("conformance: verifier independence not checked", "src/wane/conformance/suite.py", "for m in mods if m.startswith(prefixes)]", "for m in mods if False]", "tests/test_conformance.py"),
    ("conformance: a check that raises counts as passed", "src/wane/conformance/suite.py", 'ok, detail = False, "check could not be evaluated: %r" % ex', 'ok, detail = True, ""', "tests/test_conformance.py"),
    # --- stage 4: provider, proof, enforcement point, observer, EP HTTP
    ("provider: same reference with another amount allowed", "src/wane/tether/provider.py", "if row[3] != amount:", "if False:", "tests/test_provider.py"),
    ("provider: charge without the write credential", "src/wane/tether/provider.py", "        if not self._ok(credential, self._wd):\n            raise Unauthorized()\n        if not isinstance(idempotency_ref", "        if False:\n            raise Unauthorized()\n        if not isinstance(idempotency_ref", "tests/test_provider.py"),
    ("provider: snapshot without the read-only credential", "src/wane/tether/provider.py", "if not self._ok(credential, self._rd):", "if False:", "tests/test_provider.py"),
    ("provider: allow identical read and write credentials", "src/wane/tether/provider.py", "if write_credential == read_credential:", "if False:", "tests/test_provider.py"),
    ("proof: key not bound to the grant subject", "src/wane/tether/proof.py", 'if key_id(pub) != grant_claims.get("sub"):', "if False:", "tests/test_proof.py"),
    ("proof: no skew window", "src/wane/tether/proof.py", 'if abs(now - f["issued_at"]) > max_skew:', "if False:", "tests/test_proof.py"),
    ("proof: audience, method and path not matched to the request", "src/wane/tether/proof.py", "if f[name] != actual:", "if False:", "tests/test_proof.py"),
    ("proof: not bound to the grant", "src/wane/tether/proof.py", 'if f["grant_hash"] != sha256_hex(grant_token.encode("utf-8")) or f["grant_id"] != grant_claims.get("jti"):', "if False:", "tests/test_proof.py"),
    ("ep: a replayed nonce is treated as a retry", "src/wane/tether/ep.py", 'if row["proof_hash"] != ph:', "if False:", "tests/test_ep.py"),
    ("ep: request id reuse allowed", "src/wane/tether/ep.py", 'if self._row("agent_key_id=? AND request_id=?"', 'if False and self._row("agent_key_id=? AND request_id=?"', "tests/test_ep.py"),
    ("ep: effective time ignores the high-water mark", "src/wane/tether/ep.py", "eff = max(now, self._hwm())", "eff = now", "tests/test_ep.py"),
    ("ep: unregistered capability not rejected", "src/wane/tether/ep.py", "if level is None:", "if False:", "tests/test_ep.py"),
    ("ep: grant for another policy accepted", "src/wane/tether/ep.py", 'if claims["policy_hash"] != self._policy.policy_hash:', "if False:", "tests/test_ep.py"),
    ("ep: provider amount mismatch ignored", "src/wane/tether/ep.py", 'if res["amount"] != row["amount"]:', "if False:", "tests/test_ep.py"),
    ("ep: refusals charged anyway", "src/wane/tether/ep.py", "            if not dec.accept:\n                self._failpoint", "            if False:\n                self._failpoint", "tests/test_ep.py"),
    ("ep: policy decision always accepts", "src/wane/tether/ep.py", "dec = decide(self._policy, level, {\"amount\": f[\"amount\"], \"action_class\": f[\"action_class\"]})", "dec = type('D', (), {'accept': True, 'reasons': ()})()", "tests/test_ep.py"),
    ("observer: duplicate observations written", "src/wane/tether/observer.py", "if latest.get(key) == verdict:", "if False:", "tests/test_observer.py"),
    ("observer: invalid snapshot accepted", "src/wane/tether/observer.py", "        if errs:\n            res.update(status=\"snapshot_invalid\"", "        if False:\n            res.update(status=\"snapshot_invalid\"", "tests/test_observer.py"),
    ("observer: mismatch recorded as corroborated", "src/wane/tether/observer.py", 'MISMATCHED: "CONTRADICTED"', 'MISMATCHED: "CORROBORATED"', "tests/test_observer.py"),
    ("observer: accepted-no-charge recorded as corroborated", "src/wane/tether/observer.py", 'ACCEPTED_NO_CHARGE: "CONTRADICTED"', 'ACCEPTED_NO_CHARGE: "CORROBORATED"', "tests/test_observer.py"),
    ("ep http: no body size limit", "src/wane/tether/ep_service.py", "if n > MAX_BODY:", "if False:", "tests/test_ep_http.py"),
    ("ep http: refusal reported as success", "src/wane/tether/ep_service.py", '    if s == "refused":\n        return 403', '    if s == "refused":\n        return 200', "tests/test_ep_http.py"),
    ("provider http: a missing credential is not rejected up front", "src/wane/tether/provider_service.py", "if self._cred() is None:", "if False:", "tests/test_provider_http.py"),
]


def run(tests):
    p = subprocess.run([PY, "-B", "-m", "pytest", "-o", "addopts=", "-q", "-x", "-p", "no:cacheprovider"] + tests.split(), cwd=ROOT, capture_output=True, text=True, timeout=280,
                       env=dict(os.environ, PYTHONDONTWRITEBYTECODE="1"))
    return p.returncode, (p.stdout.strip().splitlines() or [""])[-1]


def main():
    survivors = []
    for name, rel, old, new, tests in MUTANTS:
        f = ROOT / rel
        original = f.read_text()
        if old not in original:
            print("%-62s PATTERN NOT FOUND" % name)
            survivors.append(name + " (pattern not found)")
            continue
        try:
            f.write_text(original.replace(old, new, 1))
            rc, last = run(tests)
        finally:
            f.write_text(original)
            pyc = pathlib.Path(importlib.util.cache_from_source(str(f)))
            if pyc.exists():
                pyc.unlink()
        verdict = "killed" if rc != 0 else "SURVIVED"
        print("%-62s %-9s %s" % (name, verdict, last[:60]))
        if rc == 0:
            survivors.append(name)
    print("\n%d mutants, %d killed, %d survived" % (len(MUTANTS), len(MUTANTS) - len(survivors), len(survivors)))
    if survivors:
        print("SURVIVORS:", survivors)
    return 1 if survivors else 0


if __name__ == "__main__":
    sys.exit(main())
