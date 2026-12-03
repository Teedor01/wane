"""The verifier (architecture section 8). Reads chains, the witness copy, the trust root, the signed policy, optional trusted
checkpoints and provider snapshots; emits structured JSON. It imports nothing from any adapter (tests enforce that).

What it can and cannot establish:
  Level 1  if the recorded events are true, they are consistent with the signed policy;
  Level 2  the adapter asserts it performed the action, and its records agree with each other (adapter-asserted, not independent);
  Level 3  a pinned observer's witnessed observation corroborates or contradicts the claim. Only an observation can corroborate;
           a provider snapshot may contradict but never upgrades a claim.
"""
import json
from dataclasses import dataclass, field
from typing import Optional

from wane.kernel.canonical import CanonicalError, canonical_bytes
from wane.kernel.crypto import key_id, verify_signature
from wane.kernel.evaluator import check_decay_transition, check_restoration, decide, effective_anchor, level_due
from wane.kernel.policy import Policy, PolicyError, verify_signed_policy
from wane.kernel.records import CHAIN_RULES, GENESIS, record_ref, verify_record
from wane.kernel.snapshot import verify_snapshot
from wane.kernel.trustroot import TrustRoot
from wane.verifier.reconcile import ACCEPTED_NO_CHARGE, MATCHED, MISMATCHED, PENDING, reconcile
from wane.verifier.report import FORMAT, check_report
from wane.witness.checkpoint import check_checkpoint
from wane.witness.errors import WitnessUnavailable

NOT_OBSERVED = "NOT INDEPENDENTLY OBSERVED"


@dataclass
class VerifierInput:
    trust_root: TrustRoot
    signed_policy: dict
    local_chains: dict
    witness: Optional[object]
    now: int
    checkpoints: dict = field(default_factory=dict)
    snapshots: list = field(default_factory=list)
    run_id: str = "run"
    local_enqueue_times: dict = field(default_factory=dict)     # chain_id -> {seq: enqueue_time}; writer-asserted, untrusted
    observer_expected: bool = False
    completion_window: int = 0


def _ref(r):
    return record_ref(r)


def _key(r):
    return (r["chain_id"], r["seq"], r["record_hash"])


class _Chain:
    """Records of one chain as the verifier evaluates them: witness copy first, then the locally held unwitnessed suffix."""

    def __init__(self, chain_id):
        self.chain_id, self.records, self.receipt = chain_id, [], {}     # receipt: seq -> witness receive time

    def witnessed(self, seq):
        return seq in self.receipt


def _valid_prefix(records, trust):
    """Return (valid_records, first_error_or_None). Stops at the first defective record."""
    out, prev = [], GENESIS
    for i, r in enumerate(records):
        if not isinstance(r, dict) or r.get("seq") != i + 1:
            return out, "seq %r found where %d was expected" % (r.get("seq") if isinstance(r, dict) else None, i + 1)
        if r.get("prev_hash") != prev:
            return out, "prev_hash at seq %d does not link to the previous record" % r["seq"]
        pub = trust.resolve_key(r.get("author_key_id"))
        if pub is None:
            return out, "unknown author key at seq %d" % r["seq"]
        errs = verify_record(r, pub)
        if errs:
            return out, "seq %d: %s" % (r["seq"], errs[0])
        if r["chain_id"] in CHAIN_RULES and trust.role_of_key_id(r["author_key_id"]) != CHAIN_RULES[r["chain_id"]]["role"]:
            return out, "seq %d: author key does not hold the %s role" % (r["seq"], CHAIN_RULES[r["chain_id"]]["role"])
        out.append(r)
        prev = r["record_hash"]
    return out, None


def _approval_message(b):
    return canonical_bytes({k: b[k] for k in ("capability_id", "target_level", "scope", "expiry", "approver_id", "evidence_digest", "nonce")})


def verify_bundle(inp: VerifierInput) -> dict:
    trust, now = inp.trust_root, inp.now
    findings = []

    def finding(code, severity, reason, chain_id=None, ref=None):
        findings.append({"code": code, "severity": severity, "reason": reason, "chain_id": chain_id, "evidence": [ref] if ref else []})

    # ---- 2. policy
    policy, pol_status = None, {"status": "INVALID"}
    try:
        policy = verify_signed_policy(inp.signed_policy, trust.public_key("policy_authority"))
        pol_status = {"status": "VALID", "policy_id": policy.policy_id, "version": policy.version, "policy_hash": policy.policy_hash}
    except PolicyError as ex:
        finding("POLICY_INVALID", "critical", "signed policy was rejected: %s" % ex)

    # ---- 3 + 4. chains, witness copy, unwitnessed suffix
    wit_view, wit_heads, chains, unwitnessed = inp.witness, {}, {}, {}
    wit_pub = trust.public_key("witness")
    for cid in CHAIN_RULES:
        local, err = _valid_prefix(list(inp.local_chains.get(cid, [])), trust)
        if err:
            finding("CHAIN_INVALID", "critical", "chain %s: %s; %d later local records are ignored" % (
                cid, err, len(inp.local_chains.get(cid, [])) - len(local)), cid)
        ch = _Chain(cid)
        items, head_seq = {}, 0
        if wit_view is not None:
            try:
                h = wit_view.head(cid)
                head_seq = h["seq"]
                wit_heads[cid] = {"seq": h["seq"], "record_hash": h["record_hash"]}
                nxt = 1
                while nxt <= head_seq:
                    got = wit_view.items(cid, nxt, 100)
                    if not got:
                        break
                    for it in got:
                        items[it["record"]["seq"]] = it
                        nxt = it["record"]["seq"] + 1
            except WitnessUnavailable as ex:
                wit_view = None
                finding("WITNESS_UNREACHABLE", "high", "the witness copy could not be read: %s" % ex, cid)
        if wit_view is not None and head_seq:
            wrecs = [items[i]["record"] for i in sorted(items)]
            wvalid, werr = _valid_prefix(wrecs, trust)
            if werr or len(wvalid) != head_seq:
                finding("WITNESS_COPY_INVALID", "critical", "witness copy of chain %s is defective: %s" % (cid, werr or "incomplete"), cid)
            base = wvalid
            for i, r in enumerate(base, 1):
                ch.receipt[i] = items[i]["ack"]["witness_receive_time"]
            # compare local with witness copy
            for i in range(min(len(local), len(base))):
                if local[i]["record_hash"] != base[i]["record_hash"]:
                    finding("WITNESS_MISMATCH", "critical", "local chain %s differs from the witness copy at seq %d (rewrite or fork)" % (cid, i + 1),
                            cid, _ref(base[i]))
                    break
            else:
                if len(local) < len(base):
                    finding("LOCAL_CHAIN_TRUNCATED", "critical", "local chain %s has %d records but the witness holds %d" % (cid, len(local), len(base)), cid)
            ch.records = list(base)
            suffix = [r for r in local[len(base):]] if local[:len(base)] == base[:len(local)] or len(local) > len(base) and all(
                local[i]["record_hash"] == base[i]["record_hash"] for i in range(len(base))) else []
            prev = base[-1]["record_hash"] if base else GENESIS
            for r in suffix:
                if r["prev_hash"] != prev:
                    break
                ch.records.append(r)
                prev = r["record_hash"]
        else:
            ch.records = list(local)
        n_unw = len([r for r in ch.records if not ch.witnessed(r["seq"])])
        if n_unw:
            times = inp.local_enqueue_times.get(cid, {})
            ages = [now - times[r["seq"]] for r in ch.records if not ch.witnessed(r["seq"]) and r["seq"] in times]
            unwitnessed[cid] = {"count": n_unw, "oldest_local_enqueue_age": max(ages) if ages else None,
                                "note": "age is writer-asserted and not independently trusted; these records can be rewritten by a key holder undetected"}
            finding("UNWITNESSED_SUFFIX", "high", "%d record(s) on chain %s are not in the witness copy" % (n_unw, cid), cid)
        chains[cid] = ch
    if wit_view is None and not any(f["code"] == "WITNESS_UNREACHABLE" for f in findings):
        finding("NO_WITNESS_COPY", "high", "no witness copy was supplied, so nothing can be shown to have been witnessed")

    # ---- 5. trusted checkpoints
    checkpoint_status = {}
    for cid in CHAIN_RULES:
        cp = inp.checkpoints.get(cid)
        if cp is None:
            checkpoint_status[cid] = {"status": "NOT SUPPLIED"}
        elif wit_view is None:
            checkpoint_status[cid] = {"status": "NOT CHECKED", "reason": "no witness view is available"}
        else:
            fs = check_checkpoint(cp, wit_view, wit_pub)
            checkpoint_status[cid] = {"status": fs[0]["code"] if fs else "CONSISTENT", "seq": cp.get("seq")}
            for f in fs:
                finding(f["code"], "critical", f["detail"], cid)

    # ---- 6. policy state replay (scheduled decay separately from approval-authorized restorations)
    policy_state, timeline, approvals, used_nonces, consumed, regs, level = [], {}, {}, set(), set(), {}, {}

    def pcheck(rec, rules):
        status = "FAIL" if any(r["result"] == "FAIL" for r in rules) else "PASS"
        policy_state.append({"ref": _ref(rec), "kind": rec["kind"], "level1": {"status": status, "rules": rules, "evidence": [_ref(rec)]}})

    def rule(name, ok, detail=""):
        return {"rule": name, "result": "PASS" if ok else "FAIL", "detail": detail}

    for rec in chains["transitions"].records:
        b, k = rec["body"], rec["kind"]
        if policy is None:
            pcheck(rec, [rule("policy-valid", False, "the signed policy was rejected, so nothing can be checked against it")])
            continue
        if k == "register":
            cap = b["capability_id"]
            rules = [rule("registered-under-this-policy", b["policy_hash"] == policy.policy_hash, "policy hash %s" % b["policy_hash"][:12]),
                     rule("registered-once", cap not in regs)]
            if cap not in regs:
                regs[cap] = rec["seq"]
                timeline.setdefault(cap, []).append((b["anchor"], rec["seq"], b["anchor"]))
                level[cap] = policy.level_names[0]
            pcheck(rec, rules)
        elif k == "decay_transition":
            cap = b["capability_id"]
            ev = [e for e in timeline.get(cap, []) if e[0] <= b["effective_time"]]
            anchor = max(ev)[2] if ev else None
            if anchor is None:
                pcheck(rec, [rule("capability-registered", False)])
                continue
            errs = check_decay_transition(policy, anchor, b["from_level"], b["to_level"], b["due_time"], b["effective_time"])
            rules = [rule("transition-follows-schedule", not errs, "; ".join(errs)),
                     rule("from-level-matches-recorded-state", b["from_level"] == level.get(cap), "recorded level is %s" % level.get(cap))]
            if not errs and b["from_level"] == level.get(cap):
                level[cap] = b["to_level"]
            pcheck(rec, rules)
        elif k == "approval":
            cap, ok_sig = b["capability_id"], False
            approver_pub = trust.public_key("approver")
            ok_sig = b["approver_id"] == key_id(approver_pub) and verify_signature(approver_pub, "approval", _approval_message(b), b["approver_signature"])
            rules = [rule("approver-signature-valid", ok_sig),
                     rule("approval-nonce-unused", b["nonce"] not in used_nonces),
                     rule("approval-target-in-ladder", policy.has_level(b["target_level"]))]
            used_nonces.add(b["nonce"])
            approvals[rec["seq"]] = (rec, all(r["result"] == "PASS" for r in rules))
            pcheck(rec, rules)
        elif k == "restoration":
            cap, ref = b["capability_id"], b["approval_ref"]
            ap = approvals.get(ref["seq"])
            ok_ref = bool(ap) and ap[0]["record_hash"] == ref["record_hash"] and ref["chain_id"] == "transitions"
            ap_valid = ok_ref and ap[1]
            apb = ap[0]["body"] if ok_ref else {}
            errs = check_restoration(policy, b["from_level"], b["target_level"])
            rules = [rule("cites-a-valid-approval", ap_valid, "approval record seq %d" % ref["seq"]),
                     rule("approval-consumed-once", ref["seq"] not in consumed),
                     rule("approval-matches-restoration", ok_ref and apb.get("capability_id") == cap and apb.get("target_level") == b["target_level"]),
                     rule("approval-not-expired", ok_ref and b["effective_time"] <= apb.get("expiry", -1)),
                     rule("restoration-within-ceiling-and-upward", not errs, "; ".join(errs)),
                     rule("from-level-matches-recorded-state", b["from_level"] == level.get(cap), "recorded level is %s" % level.get(cap))]
            consumed.add(ref["seq"])
            if all(r["result"] == "PASS" for r in rules):
                level[cap] = b["target_level"]
                timeline.setdefault(cap, []).append((b["effective_time"], rec["seq"], effective_anchor(policy, b["target_level"], b["effective_time"])))
            pcheck(rec, rules)
        elif k == "revocation_snapshot":
            pcheck(rec, [rule("issued-by-the-signer-role", trust.role_of_key_id(rec["author_key_id"]) == "signer")])

    def level_at(cap, t):
        ev = [e for e in timeline.get(cap, []) if e[0] <= t]
        if not ev:
            return None
        return level_due(policy, max(ev)[2], t)

    # ---- 7 + 8. decisions (level 1) and 9. adapter records (level 2)
    adapter = chains["adapter"]
    decisions = [r for r in adapter.records if r["kind"] == "request_decision"]
    results = {}
    for r in adapter.records:
        if r["kind"] == "provider_result":
            results.setdefault((r["body"]["action_id"], r["body"]["idempotency_ref"]), []).append(r)

    claims, claim_by_key, seen_nonce, max_eff = [], {}, {}, None
    for d in decisions:
        b = d["body"]
        rules, due = [], (level_at(b["capability_id"], b["effective_time"]) if policy else None)
        rules.append(rule("capability-registered-at-effective-time", due is not None))
        nk = (b["agent_key_id"], b["request_nonce"])
        rules.append(rule("request-nonce-unique", nk not in seen_nonce, "first seen at adapter seq %s" % seen_nonce.get(nk)))
        seen_nonce.setdefault(nk, d["seq"])
        rules.append(rule("effective-time-monotonic", max_eff is None or b["effective_time"] >= max_eff))
        max_eff = b["effective_time"] if max_eff is None else max(max_eff, b["effective_time"])
        rules.append(rule("clock-mark-covers-effective-time", b["clock_mark"] >= b["effective_time"]))
        if due is not None:
            rules.append(rule("policy-level-tag-matches-schedule", b["policy_level"] == due, "recorded %s, due %s" % (b["policy_level"], due)))
            if b["decision"] == "accept":
                dec = decide(policy, due, {"amount": b["amount"], "action_class": b["action_class"]})
                rules.append(rule("accepted-request-within-limits-of-the-level-due", dec.accept, "; ".join(dec.reasons)))
            else:
                rules.append(rule("refusal-is-conservative", True, "refusals do not exceed policy"))
        l1_status = "FAIL" if any(r["result"] == "FAIL" for r in rules) else "PASS"
        claim = {"claim_id": "adapter:%d:%s" % (d["seq"], d["record_hash"][:12]), "kind": "tether.decision", "ref": _ref(d),
                 "subject": {"action_id": b["action_id"], "capability_id": b["capability_id"], "decision": b["decision"], "amount": b["amount"]},
                 "level1": {"status": l1_status, "rules": rules, "evidence": [_ref(d)]}}
        # level 2
        wit = adapter.witnessed(d["seq"])
        res = results.get((b["action_id"], b["idempotency_ref"]), [])
        if wit_view is None:
            l2 = ("MISSING", "no witness copy: cannot show the decision was witnessed before any effect", [_ref(d)])
        elif not wit:
            l2 = (("INCONSISTENT" if res else "MISSING"), "the decision record is not in the witness copy%s" % (
                " but a provider result is recorded" if res else ""), [_ref(d)] + [_ref(x) for x in res])
        elif b["decision"] == "accept":
            if not res:
                l2 = ("MISSING", "accepted, but no provider_result record exists", [_ref(d)])
            else:
                bad = []
                for x in res:
                    if x["body"]["amount"] != b["amount"]:
                        bad.append("provider_result seq %d amount %d differs from the accepted amount %d" % (x["seq"], x["body"]["amount"], b["amount"]))
                    if not adapter.witnessed(x["seq"]):
                        bad.append("provider_result seq %d is not in the witness copy" % x["seq"])
                    elif adapter.receipt[x["seq"]] < adapter.receipt[d["seq"]] or x["seq"] < d["seq"]:
                        bad.append("provider_result seq %d was witnessed before the decision (effect before witness acknowledgement)" % x["seq"])
                if len([x for x in res if x["body"]["result_state"] == "committed"]) > 1:
                    bad.append("more than one committed provider_result for one action")
                l2 = (("INCONSISTENT", "; ".join(bad), [_ref(d)] + [_ref(x) for x in res]) if bad else
                      ("RECORDED", "adapter-asserted: the enforcement point recorded a witnessed decision and a matching provider result", [_ref(d)] + [_ref(x) for x in res]))
        else:
            l2 = (("INCONSISTENT", "refused, but a provider_result is recorded for the same reference", [_ref(d)] + [_ref(x) for x in res]) if res else
                  ("RECORDED", "adapter-asserted: the enforcement point recorded a witnessed refusal", [_ref(d)]))
        claim["level2"] = {"status": l2[0], "reason": l2[1], "evidence": l2[2]}
        claims.append(claim)
        claim_by_key[_key(d)] = claim

    # ---- 10. observations
    # A positive verdict is never taken on the observer's word alone. It counts only if the observation cites (input_digest) a provider
    # snapshot that is present in the bundle, validly signed by the pinned provider key and digest-consistent, and the verifier's own
    # reconciliation of the claim against that snapshot also says MATCHED (decision D-27).
    provider_pub = trust.public_key("provider_statement")
    cited_pool = {s_["digest"]: s_ for s_ in inp.snapshots if not verify_snapshot(s_, provider_pub)}
    obs_chain = chains["observations"]
    valid_obs, unbacked = {}, {}
    for o in obs_chain.records:
        b = o["body"]
        cref = b["claim_ref"]
        tgt = next((r for r in adapter.records if _key(r) == (cref["chain_id"], cref["seq"], cref["record_hash"])), None)
        problems = []
        if b["observer_id"] != o["author_key_id"]:
            problems.append("observer_id does not match the signing key")
        if tgt is None:
            problems.append("the claim reference does not match any adapter record")
        if wit_view is None or not obs_chain.witnessed(o["seq"]):
            problems.append("the observation is not in the witness copy")
        elif tgt is not None and adapter.witnessed(tgt["seq"]) and obs_chain.receipt[o["seq"]] < adapter.receipt[tgt["seq"]]:
            problems.append("the observation was witnessed before the claim it refers to")
        cited = None
        if not problems and b["verdict"] == "CORROBORATED":
            cited = cited_pool.get(b["input_digest"])
            if cited is None:
                unbacked.setdefault(_key(tgt), []).append(o)       # not an integrity finding: the evidence is absent, not tampered
                continue
            if b["snapshot_cursor"] != cited["cursor"]:
                problems.append("the observation's snapshot_cursor %s differs from the cited snapshot's cursor %s" % (b["snapshot_cursor"], cited["cursor"]))
            if b["source_id"] != cited["provider_id"]:
                problems.append("the observation's source_id differs from the cited snapshot's provider")
            if cited["created_time"] > o["author_time"]:
                problems.append("the cited snapshot is dated after the observation that cites it")
            if tgt["kind"] != "request_decision":
                problems.append("a positive verdict can only be re-derived for a request decision")
            if not problems:
                state, detail = reconcile([{"ref": _ref(tgt), "body": tgt["body"]}], cited, inp.completion_window)[0][_key(tgt)]
                if state != MATCHED:
                    problems.append("the observer says CORROBORATED but the verifier's own reconciliation against the cited snapshot gives %s: %s" % (state, detail))
        if problems:
            finding("INVALID_OBSERVATION", "high", "observation seq %d is not counted: %s" % (o["seq"], "; ".join(problems)), "observations", _ref(o))
            continue
        if cited is not None:
            o = dict(o, _cited=cited)
        valid_obs.setdefault(_key(tgt), []).append(o)

    # ---- 11. provider snapshots (may contradict; never upgrade)
    snap, recon, unattributed = None, {}, []
    good = []
    for s in inp.snapshots:
        errs = verify_snapshot(s, provider_pub)
        if errs:
            finding("INVALID_SNAPSHOT", "high", "a provider snapshot was rejected: %s" % "; ".join(errs))
        else:
            good.append(s)
    if good:
        snap = max(good, key=lambda s: (s["cursor"], s["created_time"]))
        recon, unattributed = reconcile([{"ref": c["ref"], "body": next(d["body"] for d in decisions if _key(d) == _key(c["ref"]))} for c in claims],
                                        snap, inp.completion_window)
    snap_ref = ({"kind": "provider_snapshot", "provider_id": snap["provider_id"], "cursor": snap["cursor"], "digest": snap["digest"]} if snap else None)

    for c in claims:
        k = _key(c["ref"])
        obs = valid_obs.get(k, [])
        verdicts = [o["body"]["verdict"] for o in obs]
        state = recon.get(k)
        contra_snap = state is not None and state[0] in (MISMATCHED, ACCEPTED_NO_CHARGE)
        if "CONTRADICTED" in verdicts or contra_snap:
            ev = [_ref(o) for o in obs if o["body"]["verdict"] == "CONTRADICTED"]
            reasons = []
            if ev:
                reasons.append("a pinned observer's witnessed observation contradicts the claim")
            if contra_snap:
                ev.append(snap_ref)
                reasons.append("the signed provider snapshot disagrees: %s" % state[1])
            c["level3"] = {"status": "CONTRADICTED", "reason": "; ".join(reasons), "evidence": ev}
            if "CORROBORATED" in verdicts:
                c["level3"]["reason"] += " (a positive observation is overridden)"
        elif obs and obs[-1]["body"]["verdict"] == "CORROBORATED":
            b, cs = obs[-1]["body"], obs[-1]["_cited"]
            c["level3"] = {"status": "CORROBORATED",
                           "reason": "a pinned observer's witnessed observation, re-derived by the verifier against the provider snapshot it cites "
                                     "(pinned provider signature, digest, cursor continuity and reconciliation all checked)",
                           "evidence": [_ref(obs[-1]), {"kind": "provider_snapshot", "provider_id": cs["provider_id"], "cursor": cs["cursor"], "digest": cs["digest"]}],
                           "scope": b["scope"], "proves": b["proves"], "does_not_prove": b["does_not_prove"]}
        elif obs:
            c["level3"] = {"status": "PENDING", "reason": "the latest observation is inconclusive", "evidence": [_ref(obs[-1])]}
        elif k in unbacked:
            c["level3"] = {"status": NOT_OBSERVED, "evidence": [],
                           "reason": "a pinned observer asserted CORROBORATED, but the provider snapshot it cites (digest %s) is not in the bundle, "
                                     "so the verifier cannot re-derive it; an observer's assertion alone is not counted" % unbacked[k][-1]["body"]["input_digest"][:12]}
        elif inp.observer_expected:
            c["level3"] = {"status": "OBSERVER UNAVAILABLE", "reason": "an observer is expected for this claim but produced no valid witnessed observation", "evidence": []}
        else:
            why = "no valid witnessed observation by a pinned observer exists for this claim"
            if state is not None and state[0] == MATCHED:
                why += "; a supplied provider snapshot is consistent, but it is not counted without an observation"
            c["level3"] = {"status": NOT_OBSERVED, "reason": why, "evidence": []}

    for e in unattributed:
        claims.append({"claim_id": "provider:%s:%d" % (snap["provider_id"], e["cursor"]), "kind": "provider.unattributed_charge", "ref": None,
                       "subject": {"idempotency_ref": e["idempotency_ref"], "amount": e["amount"], "provider_operation_id": e["operation_id"]},
                       "level1": {"status": "NOT APPLICABLE", "reason": "there is no accepted request to check against the policy", "evidence": []},
                       "level2": {"status": "NOT APPLICABLE", "reason": "no enforcement point record claims this charge", "evidence": []},
                       "level3": {"status": "CONTRADICTED", "reason": "the signed provider snapshot contains a charge with no matching accepted request",
                                  "evidence": [dict(snap_ref, entry_cursor=e["cursor"])]}})
        finding("UNATTRIBUTED_CHARGE", "high", "provider entry %d (%s) has no matching accepted request" % (e["cursor"], e["idempotency_ref"]))

    # ---- 12. assemble (no aggregate score)
    def count(level, vocab):
        out = {v: 0 for v in vocab}
        for c in claims:
            out[c[level]["status"]] += 1
        return out

    from wane.verifier.report import L1_WITH_NA, L2, L3
    sev = {}
    for f in findings:
        sev[f["severity"]] = sev.get(f["severity"], 0) + 1
    report = {
        "report_format": FORMAT, "run_id": inp.run_id, "generated_at": now, "trust_root_hash": trust.hash, "policy": pol_status,
        "witness": {"heads": wit_heads or "NOT AVAILABLE", "checkpoints": checkpoint_status, "unwitnessed_suffix": unwitnessed},
        "integrity": {"findings": findings, "by_severity": sev, "critical": sev.get("critical", 0) > 0},
        "policy_state": policy_state,
        "claims": claims,
        "summary": {"claims_total": len(claims), "level1": count("level1", L1_WITH_NA), "level2": count("level2", L2), "level3": count("level3", L3),
                    "policy_state_checks": {"PASS": sum(1 for p in policy_state if p["level1"]["status"] == "PASS"),
                                            "FAIL": sum(1 for p in policy_state if p["level1"]["status"] == "FAIL")}},
    }
    check_report(report)
    return report
