import argparse
import json
import os
import secrets
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from wane.kernel.crypto import SigningKey  # noqa: E402
from wane.kernel.policy import sign_policy  # noqa: E402
from wane.kernel.trustroot import ROLES, TrustRoot  # noqa: E402
from wane.tether.demo_policy import demo_policy  # noqa: E402
from wane.tether.grants import issue_grant  # noqa: E402

SERVICE_UID, AGENT_UID = 10001, 10002


def _own(path, uid, mode):
    try:
        os.chown(path, uid, uid)
    except (PermissionError, AttributeError):
        # Not root or not on a POSIX FS: chown silently fails.  Widen the mode so the
        # target container UID can still read the file.  Production (run as root) chowns
        # successfully and the tight mode is preserved; test/CI environments use group+other
        # read instead of relying on ownership.
        if mode == 0o400:
            mode = 0o444
        elif mode == 0o700:
            mode = 0o755
    os.chmod(path, mode)


def _write(path, text, uid, mode=0o400):
    Path(path).write_text(text)
    _own(path, uid, mode)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True)
    ap.add_argument("--run-id", required=True)
    ap.add_argument("--audience", default="tether-ep")
    ap.add_argument("--capability", default="cap-1")
    ap.add_argument("--l1-offset", type=int, default=300)
    ap.add_argument("--l2-offset", type=int, default=600)
    ap.add_argument("--grant-ttl", type=int, default=86400)
    a = ap.parse_args()
    out = Path(a.out)
    if out.exists():
        raise SystemExit("%s already exists; provisioning never overwrites keys" % out)
    keys = {r: SigningKey.generate() for r in ROLES}
    agent = SigningKey.generate()
    trust = TrustRoot.build({r: k.public_bytes() for r, k in keys.items()})
    signed = sign_policy(demo_policy(a.l1_offset, a.l2_offset), keys["policy_authority"])
    now = int(time.time())
    grant = issue_grant(keys["signer"], issuer_id="signer", audience=a.audience, subject=agent.key_id, grant_id="grant-%s" % a.run_id,
                        capability_id=a.capability, policy_hash=signed["policy_hash"], run_id=a.run_id, issued_at=now, expires_at=now + a.grant_ttl)
    wcred, rcred = secrets.token_hex(24), secrets.token_hex(24)
    for d in ("config", "witness/data", "provider/data", "registrar/data", "ep/data", "observer/data", "observer/out", "agent/out", "offline"):
        (out / d).mkdir(parents=True)
    for d in ("witness", "provider", "registrar", "ep", "observer", "agent", "offline"):
        _own(out / d, AGENT_UID if d == "agent" else 0 if d == "offline" else SERVICE_UID, 0o700)
    for d in ("witness/data", "provider/data", "registrar/data", "ep/data", "observer/data", "observer/out"):
        _own(out / d, SERVICE_UID, 0o700)
    _own(out / "agent/out", AGENT_UID, 0o700)

    _write(out / "config/trust_root.json", trust.to_json(), SERVICE_UID, 0o444)
    _write(out / "config/policy.json", json.dumps(signed, indent=1, sort_keys=True), SERVICE_UID, 0o444)
    _write(out / "config/run.json", json.dumps({"run_id": a.run_id, "audience": a.audience, "capability_id": a.capability, "created_time": now}), SERVICE_UID, 0o444)
    (out / "config").chmod(0o755)

    def key(path, k, uid=SERVICE_UID):
        k.save(path)
        _own(path, uid, 0o400)
    key(out / "witness/witness.key", keys["witness"])
    key(out / "registrar/signer.key", keys["signer"])
    key(out / "provider/statement.key", keys["provider_statement"])
    key(out / "ep/adapter.key", keys["adapter"])
    key(out / "observer/observer.key", keys["observer"])
    key(out / "agent/agent.key", agent, AGENT_UID)
    key(out / "offline/policy_authority.key", keys["policy_authority"], 0)          # offline keys: root only, mounted nowhere
    key(out / "offline/approver.key", keys["approver"], 0)
    _write(out / "provider/write_credential", wcred, SERVICE_UID)
    _write(out / "provider/read_credential", rcred, SERVICE_UID)
    _write(out / "ep/provider_write_credential", wcred, SERVICE_UID)                 # the write credential is mounted into the EP only
    _write(out / "observer/provider_read_credential", rcred, SERVICE_UID)            # the observer holds only the read-only credential
    _write(out / "agent/grant.jwt", grant, AGENT_UID)
    print("provisioned %s  (run %s, policy %s, grant for agent key %s)" % (out, a.run_id, signed["policy_hash"][:12], agent.key_id))


if __name__ == "__main__":
    main()
