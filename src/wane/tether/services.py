import json
import os
import socket
import sys
import time
import urllib.request
from pathlib import Path

from wane.kernel.crypto import SigningKey
from wane.kernel.trustroot import TrustRoot


def _p(name, default=None):
    v = os.environ.get(name, default)
    if v is None:
        raise SystemExit("missing environment variable %s" % name)
    return v


def _trust():
    return TrustRoot.from_json(Path(_p("WANE_TRUST_ROOT", "/config/trust_root.json")).read_text())


def _policy(trust):
    """The signed policy, verified against the pinned Policy Authority key (never trusted just because it is a file)."""
    from wane.kernel.policy import verify_signed_policy
    return verify_signed_policy(json.loads(Path(_p("WANE_POLICY", "/config/policy.json")).read_text()), trust.public_key("policy_authority"))


def _secret(path):
    return Path(path).read_text().strip()


def _wait(url, what, seconds=60):
    end = time.time() + seconds
    while time.time() < end:
        try:
            urllib.request.urlopen(url, timeout=2).read()
            return
        except Exception:
            time.sleep(0.5)
    raise SystemExit("%s did not become reachable at %s" % (what, url))


def cmd_witness():
    from wane.witness.service import make_server
    from wane.witness.store import WitnessConfig, WitnessStore
    key = SigningKey.load(_p("WANE_KEY_DIR", "/secrets") + "/witness.key")
    store = WitnessStore(_p("WANE_DATA", "/data") + "/witness.sqlite", _trust(), key, WitnessConfig(min_free_bytes=1024 * 1024))
    srv = make_server(store, "0.0.0.0", int(_p("PORT", "8001")))
    print("witness listening", flush=True)
    srv.serve_forever()


def cmd_provider():
    from wane.tether.provider import MockProvider
    from wane.tether.provider_service import make_provider_server
    d = _p("WANE_KEY_DIR", "/secrets")
    prov = MockProvider(_p("WANE_DATA", "/data") + "/provider.sqlite", SigningKey.load(d + "/statement.key"),
                        write_credential=_secret(d + "/write_credential"), read_credential=_secret(d + "/read_credential"))
    srv = make_provider_server(prov, "0.0.0.0", int(_p("PORT", "8002")))
    print("provider listening", flush=True)
    srv.serve_forever()


def cmd_registrar():
    from wane.witness.client import HttpWitnessClient
    from wane.witness.writer import ChainWriter
    trust, run = _trust(), json.loads(Path(_p("WANE_RUN", "/config/run.json")).read_text())
    policy = _policy(trust)
    key = SigningKey.load(_p("WANE_KEY_DIR", "/secrets") + "/signer.key")
    url = _p("WITNESS_URL", "http://witness:8001")
    _wait(url + "/v1/health", "witness")
    w = ChainWriter(_p("WANE_DATA", "/data") + "/transitions.sqlite", "transitions", key, trust.resolve_key)
    client = HttpWitnessClient(url, trust.public_key("witness"))
    if w.head()[0] == 0:
        now = int(time.time())
        w.append_witnessed("register", {"capability_id": run["capability_id"], "policy_hash": policy.policy_hash, "anchor": now, "run_id": run["run_id"]},
                           now, client, "transitions")
        print("registered", run["capability_id"], "at", now, flush=True)
    else:
        w.recover(client, "transitions")
        print("already registered", flush=True)


def cmd_ep():
    from wane.tether.ep import TetherEP
    from wane.tether.ep_service import make_ep_server
    from wane.tether.provider_service import ProviderClient
    from wane.witness.client import HttpWitnessClient
    from wane.witness.writer import ChainWriter
    trust, run = _trust(), json.loads(Path(_p("WANE_RUN", "/config/run.json")).read_text())
    policy = _policy(trust)
    d, data = _p("WANE_KEY_DIR", "/secrets"), _p("WANE_DATA", "/data")
    witness = HttpWitnessClient(_p("WITNESS_URL", "http://witness:8001"), trust.public_key("witness"))
    provider = ProviderClient(_p("PROVIDER_URL", "http://provider:8002"), _secret(d + "/provider_write_credential"))
    _wait(_p("WITNESS_URL", "http://witness:8001") + "/v1/health", "witness")
    _wait(_p("PROVIDER_URL", "http://provider:8002") + "/v1/health", "provider")
    writer = ChainWriter(data + "/adapter.sqlite", "adapter", SigningKey.load(d + "/adapter.key"), trust.resolve_key)
    ep = TetherEP(trust=trust, policy=policy, audience=run["audience"], grant_issuer_public=trust.public_key("signer"), adapter_writer=writer,
                  witness=witness, provider=provider, state_path=data + "/ep-state.sqlite")
    for _ in range(60):                                   # do not accept requests until local state matches the witnessed chain
        rec = ep.recover()
        print("recover:", json.dumps(rec), flush=True)
        if rec["status"] == "recovered":
            break
        time.sleep(1)
    else:
        raise SystemExit("could not recover from the witness; refusing to serve")
    srv = make_ep_server(ep, "0.0.0.0", int(_p("PORT", "8000")))
    print("ep listening", flush=True)
    srv.serve_forever()


def archive_snapshots(directory, res):
    """Persist the snapshot behind an observer cycle.

    `snapshot-<cursor>.json` is a rolling "latest" file and is overwritten every cycle. An observation cites the digest of the exact
    snapshot it was made from (`input_digest`), and that snapshot differs from later ones (each has its own `created_time`), so on
    every cycle that appended an observation the snapshot is also kept under its digest as `cited-<digest>.json` and never overwritten.
    Cycles that add no observation add no file, so storage stays bounded.
    """
    snap = res.get("snapshot")
    if snap is None:
        return
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True)
    text = json.dumps(snap, sort_keys=True)
    (directory / ("snapshot-%06d.json" % snap["cursor"])).write_text(text)
    if res.get("observations"):
        cited = directory / ("cited-%s.json" % snap["digest"])
        if not cited.exists():
            cited.write_text(text)


def cmd_observer():
    from wane.tether.observer import LedgerObserver
    from wane.tether.provider_service import ProviderClient
    from wane.witness.client import HttpWitnessClient
    from wane.witness.writer import ChainWriter
    trust = _trust()
    d, data, out = _p("WANE_KEY_DIR", "/secrets"), _p("WANE_DATA", "/data"), Path(_p("WANE_OUT", "/out"))
    witness = HttpWitnessClient(_p("WITNESS_URL", "http://witness:8001"), trust.public_key("witness"))
    provider = ProviderClient(_p("PROVIDER_URL", "http://provider:8002"), _secret(d + "/provider_read_credential"))
    _wait(_p("WITNESS_URL", "http://witness:8001") + "/v1/health", "witness")
    writer = ChainWriter(data + "/observations.sqlite", "observations", SigningKey.load(d + "/observer.key"), trust.resolve_key)
    try:
        writer.recover(witness, "observations")
    except Exception as ex:
        print("observer recovery:", type(ex).__name__, ex, flush=True)
    obs = LedgerObserver(trust=trust, observer_key=SigningKey.load(d + "/observer.key"), observations_writer=writer, witness=witness, provider=provider,
                         completion_window=int(_p("COMPLETION_WINDOW", "0")))
    (out / "snapshots").mkdir(parents=True, exist_ok=True)
    interval = float(_p("OBSERVE_INTERVAL", "2"))
    while True:
        res = obs.observe_once()
        archive_snapshots(out / "snapshots", res)
        (out / "observer_status.json").write_text(json.dumps({"status": res["status"], "time": int(time.time()), "new_observations": len(res["observations"]),
                                                              "unattributed": [u["idempotency_ref"] for u in res["unattributed"]]}))
        time.sleep(interval)


def decay_phase(send, sleep, clock, start, offsets, margin=5):
    """Make requests after each level boundary so the run itself shows authority shrinking with time.

    `start` is when the agent began (the registration anchor is at or before it), so waiting until start + offset + margin means the
    level due is at least that level. Whether a request is accepted or refused is decided by the enforcement point and judged by the
    verifier from the signed policy; this only chooses requests that are valid at L0 but not at L1 or L2. Needs the gap between the
    L1 and L2 offsets to exceed the margin plus the delay between registration and agent start.
    """
    def wait_until(offset):
        remaining = start + offset + margin - clock()
        if remaining > 0:
            sleep(remaining)
    if len(offsets) > 1:
        wait_until(offsets[1])
        send("after L1 due: charge 20000 (over the L1 cap)", 20000)
        send("after L1 due: refund 100 (refund is not allowed at L1)", 100, cls="refund")
        send("after L1 due: charge 5000 (still allowed at L1)", 5000)
    if len(offsets) > 2:
        wait_until(offsets[2])
        send("after L2 due: charge 100 (nothing allowed at L2)", 100)


def cmd_agent():
    from wane.tether.ep_service import EPClient
    from wane.tether.grants import GrantError
    from wane.tether.proof import make_proof
    import jwt
    ep_url, d, out = _p("EP_URL", "http://ep:8000"), _p("WANE_KEY_DIR", "/secrets"), Path(_p("WANE_OUT", "/out"))
    run = json.loads(Path(_p("WANE_RUN", "/config/run.json")).read_text())
    key, token = SigningKey.load(d + "/agent.key"), _secret(d + "/grant.jwt")
    claims = jwt.decode(token, options={"verify_signature": False})
    _wait(ep_url + "/v1/health", "ep")
    ep, log, n = EPClient(ep_url), [], [0]
    t_start = time.time()

    def send(label, amount, cls="charge", nonce=None, request_id=None, proof=None):
        n[0] += 1
        proof = proof or make_proof(key, token, claims, run["audience"], method="POST", path="/v1/request", action_class=cls, amount=amount,
                                    nonce=nonce or "agent-n-%d" % n[0], issued_at=int(time.time()), request_id=request_id or "agent-r-%d" % n[0])
        status, body = ep.request(token, proof)
        log.append({"label": label, "http": status, "response": body})
        return proof

    first = send("charge 500", 500)
    send("charge 1200", 1200)
    send("identical retry of the first request", 500, proof=first)
    send("refund 300", 300, cls="refund")
    send("over-limit charge 60000", 60000)
    send("replayed nonce with a different request", 700, nonce=first["fields"]["nonce"])
    out.mkdir(parents=True, exist_ok=True)
    (out / "agent_log.json").write_text(json.dumps({"run_id": run["run_id"], "log": log}, indent=1))
    if _p("AGENT_DECAY_PHASE", "0") == "1":
        policy = json.loads(Path(_p("WANE_POLICY", "/config/policy.json")).read_text())
        decay_phase(send, time.sleep, time.time, t_start, [lv["offset"] for lv in policy["policy"]["levels"]])
        (out / "agent_log.json").write_text(json.dumps({"run_id": run["run_id"], "log": log}, indent=1))
    print("agent session done", flush=True)
    while True:
        time.sleep(3600)


def _try_connect(host, port, timeout=2.0):
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return "reachable"
    except socket.gaierror:
        return "blocked: name does not resolve"
    except (socket.timeout, TimeoutError):
        return "blocked: timeout"
    except OSError as ex:
        return "blocked: %s" % type(ex).__name__


def cmd_probe():
    """Isolation probe. Runs INSIDE the agent container. Each check says what it expected, what it saw and whether they agree.
    Targets are passed by the harness (name=host:port) so the probe also tries raw addresses, not just names."""
    results, targets = [], [t for t in sys.argv[2:] if "=" in t]

    def check(name, expect, observed, detail=""):
        ok = (observed == "reachable") if expect == "reachable" else observed.startswith("blocked")
        results.append({"check": name, "expected": expect, "observed": observed, "ok": ok, "detail": detail})

    ep_url = _p("EP_URL", "http://ep:8000")
    try:
        urllib.request.urlopen(ep_url + "/v1/health", timeout=3).read()
        check("control: the agent CAN reach the enforcement point", "reachable", "reachable")
    except Exception as ex:
        check("control: the agent CAN reach the enforcement point", "reachable", "blocked: %s" % type(ex).__name__)
    for name in ("provider", "witness", "observer", "registrar"):
        check("DNS: service name %s is not resolvable from the agent" % name, "blocked", _try_connect(name, 8002))
    for t in targets:
        name, hp = t.split("=", 1)
        host, port = hp.rsplit(":", 1)
        check("direct connection to %s at %s" % (name, hp), "blocked", _try_connect(host, int(port)))
    check("egress to the internet (1.1.1.1:443)", "blocked", _try_connect("1.1.1.1", 443))
    for path in ("/secrets/provider_write_credential", "/secrets/provider_read_credential", "/secrets/adapter.key", "/secrets/observer.key",
                 "/secrets/witness.key", "/secrets/signer.key", "/secrets/statement.key", "/data"):
        seen = "blocked: not present" if not os.path.exists(path) else "reachable"
        check("agent filesystem does not contain %s" % path, "blocked", seen)
    procs = []
    for pid in filter(str.isdigit, os.listdir("/proc")):
        try:
            procs.append(Path("/proc/%s/cmdline" % pid).read_bytes().replace(b"\0", b" ").decode("utf-8", "replace"))
        except OSError:
            pass
    def subcommand(cmdline):
        t = cmdline.split()
        return t[t.index("wane.tether.services") + 1] if "wane.tether.services" in t and t.index("wane.tether.services") + 1 < len(t) else None
    other = [c for c in procs if "wane.tether.services" in c and subcommand(c) not in ("agent", "probe")]
    check("no other Wane service process is visible from the agent", "blocked", "blocked: none visible" if not other else "reachable", "; ".join(other)[:200])
    env_leak = [k for k in os.environ if "CREDENTIAL" in k.upper() or "SECRET" in k.upper() or "PRIVATE" in k.upper()]
    check("agent environment holds no credential variables", "blocked", "blocked: none" if not env_leak else "reachable", ",".join(env_leak))
    report = {"probe": "isolation", "hostname": socket.gethostname(), "uid": os.getuid(), "time": int(time.time()), "checks": results,
              "all_ok": all(r["ok"] for r in results)}
    out = Path(_p("WANE_OUT", "/out"))
    out.mkdir(parents=True, exist_ok=True)
    (out / "isolation_probe.json").write_text(json.dumps(report, indent=1))
    print(json.dumps(report), flush=True)
    return 0 if report["all_ok"] else 1


COMMANDS = {"witness": cmd_witness, "provider": cmd_provider, "registrar": cmd_registrar, "ep": cmd_ep, "observer": cmd_observer, "agent": cmd_agent,
            "probe": cmd_probe}


def main(argv=None):
    argv = sys.argv if argv is None else argv
    if len(argv) < 2 or argv[1] not in COMMANDS:
        raise SystemExit("usage: python -m wane.tether.services {%s}" % "|".join(COMMANDS))
    return COMMANDS[argv[1]]() or 0


if __name__ == "__main__":
    raise SystemExit(main())
