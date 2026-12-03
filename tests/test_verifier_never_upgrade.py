"""K-5 and K-6: level 3 is never reported without a valid, witnessed observation by a pinned observer key."""
import copy
import random

import pytest
from hypothesis import HealthCheck, event, given, settings, strategies as st

from scenario import Scenario, claim_for, codes
from wane.kernel.crypto import SigningKey
from wane.kernel.records import record_ref

pytestmark = pytest.mark.slow

OBS_MODES = ["valid", "valid", "valid", "bad_ref", "wrong_observer_id", "unwitnessed"]
VERDICTS = ["CORROBORATED", "CORROBORATED", "CONTRADICTED", "INCONCLUSIVE"]
step = st.one_of(
    st.tuples(st.just("decision"), st.integers(1, 60000), st.sampled_from(["accept", "refuse"])),
    st.tuples(st.just("result"), st.integers(0, 40)),
    st.tuples(st.just("observe"), st.integers(0, 40), st.sampled_from(VERDICTS), st.sampled_from(OBS_MODES)),
    st.tuples(st.just("observe"), st.integers(0, 40), st.sampled_from(VERDICTS), st.sampled_from(OBS_MODES)),
    st.tuples(st.just("observe"), st.integers(0, 40), st.sampled_from(VERDICTS), st.sampled_from(OBS_MODES)),
    st.tuples(st.just("ledger"), st.integers(1, 60000)),
    st.tuples(st.just("mutate"), st.integers(0, 10**6)),
)
initial = st.lists(st.integers(1, 9000), min_size=1, max_size=4)          # honest accepted decisions that always exist


@settings(max_examples=1000, deadline=None, suppress_health_check=list(HealthCheck))
@given(initial, st.lists(step, max_size=12), st.booleans())
def test_corroborated_only_with_a_valid_pinned_witnessed_observation(first_amounts, program, with_snapshot):
    s = Scenario(memory=True); s.register()
    t, decs, legit, mutate_seed, blocked = 1000, [], set(), None, set()
    for a in first_amounts:
        t += 7
        d = s.decision(amount=a, t=t); s.result(d, t=t + 1); decs.append(d)
    for op in program:
        if op[0] == "decision":
            t += 7
            decs.append(s.decision(amount=op[1], decision=op[2], t=t))
        elif op[0] == "result" and decs:
            d = decs[op[1] % len(decs)]
            if d["body"]["decision"] == "accept" and not any(x["kind"] == "provider_result" and x["body"]["action_id"] == d["body"]["action_id"] for x in s.writers["adapter"].records()):
                s.result(d, t=t + 1)
        elif op[0] == "observe" and "observations" not in blocked:
            d = decs[op[1] % len(decs)]
            mode = op[3]
            t += 3
            s.observation(d, op[2], t=t, claim_hash="b" * 64 if mode == "bad_ref" else None,
                          observer_id="k_nobody" if mode == "wrong_observer_id" else None, witnessed=(mode != "unwitnessed"))
            if mode == "unwitnessed":
                blocked.add("observations")
            if mode == "valid" and op[2] == "CORROBORATED":
                legit.add(tuple(record_ref(d).values()))
        elif op[0] == "ledger":
            s.ledger("idem-ghost-%d" % len(s.entries), op[1])
        elif op[0] == "mutate":
            mutate_seed = op[1]
    chains = s.local_chains()
    if mutate_seed is not None:                                                  # tamper with one random local record
        rnd = random.Random(mutate_seed)
        cid = rnd.choice(list(chains))
        if chains[cid]:
            r = rnd.choice(chains[cid]); r["author_time"] += 1
    report = s.run(local_chains=chains, snapshots=[s.snapshot()] if with_snapshot else [])
    event("legitimate corroboration exists=%s" % bool(legit))
    event("reported CORROBORATED=%s" % (report["summary"]["level3"]["CORROBORATED"] > 0))
    event("a mutation was applied=%s" % (mutate_seed is not None))
    event("invalid observation ignored=%s" % ("INVALID_OBSERVATION" in codes(report)))
    event("chain defect found=%s" % ("CHAIN_INVALID" in codes(report)))
    event("contradiction reported=%s" % (report["summary"]["level3"]["CONTRADICTED"] > 0))
    for c in report["claims"]:
        if c["level3"]["status"] == "CORROBORATED":
            assert tuple(c["ref"].values()) in legit, "reported CORROBORATED without a legitimate observation"
            assert any(e["chain_id"] == "observations" for e in c["level3"]["evidence"])
    if not legit:
        assert report["summary"]["level3"]["CORROBORATED"] == 0


def test_no_observation_records_at_all_never_yields_corroborated():
    s = Scenario(); s.register()
    for i in range(5):
        s.result(s.decision("a%d" % i, t=1010 + 10 * i))
    r = s.run(snapshots=[s.snapshot()])
    assert r["summary"]["level3"]["CORROBORATED"] == 0 and r["summary"]["level3"]["NOT INDEPENDENTLY OBSERVED"] == 5


# ---- K-6: observer keys must be pinned and distinct from adapter and signer keys
@pytest.mark.parametrize("signer_role", ["adapter", "signer", "witness", "approver", "provider_statement", "unpinned"])
def test_observations_signed_by_any_non_observer_key_are_ignored(signer_role):
    s = Scenario(); s.register(); d = s.decision("a1", t=1010); s.result(d)
    key = SigningKey.generate() if signer_role == "unpinned" else s.keys[signer_role]
    body = {"claim_ref": record_ref(d), "observer_id": key.key_id, "source_type": "provider_ledger", "source_id": "x", "snapshot_cursor": 1,
            "window": {"start": 1, "end": 2}, "verdict": "CORROBORATED", "scope": "s", "proves": "p", "does_not_prove": "d", "input_digest": "9" * 64}
    chains = s.local_chains()
    chains["observations"] = [s.forge("observations", "observation", body, key)]
    r = s.run(local_chains=chains)
    assert claim_for(r, "a1")["level3"]["status"] == "NOT INDEPENDENTLY OBSERVED" and "CHAIN_INVALID" in codes(r)


def test_the_adapter_cannot_corroborate_itself_even_if_the_witness_would_accept_the_record_shape():
    s = Scenario(); s.register(); d = s.decision("a1", t=1010); s.result(d)
    from wane.witness.errors import WitnessRefused
    body = {"claim_ref": record_ref(d), "observer_id": s.keys["adapter"].key_id, "source_type": "provider_ledger", "source_id": "x",
            "snapshot_cursor": 1, "window": {"start": 1, "end": 2}, "verdict": "CORROBORATED", "scope": "s", "proves": "p", "does_not_prove": "d",
            "input_digest": "9" * 64}
    forged = s.forge("observations", "observation", body, s.keys["adapter"])
    res = s.store.submit(forged, "adapter")                                      # the witness itself refuses it
    assert not res.ok and res.code == "invalid"
