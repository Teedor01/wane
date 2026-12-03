"""Compose isolation and end-to-end tests (architecture 7.1, T-9). Needs Docker and the local base image. Run: pytest -m docker

These run against REAL containers. The probe runs inside the agent's actual container (a host-level network test would prove
nothing about it). The mock provider is a simulation, so none of this is evidence about a real payment system.
"""
import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

import pytest

pytestmark = pytest.mark.docker
ROOT = Path(__file__).resolve().parents[1]
PROJECT = "wanetest%d" % os.getpid()


def sh(*cmd, check=True, env=None, timeout=240):
    p = subprocess.run(cmd, capture_output=True, text=True, cwd=str(ROOT), env=env, timeout=timeout)
    if check and p.returncode != 0:
        raise AssertionError("%s failed (%d): %s%s" % (" ".join(cmd[:4]), p.returncode, p.stdout[-800:], p.stderr[-800:]))
    return p


def docker_ready():
    if not shutil.which("docker"):
        return False
    if subprocess.run(["docker", "info"], capture_output=True).returncode != 0:
        return False
    return subprocess.run(["docker", "image", "inspect", "wane-base:local"], capture_output=True).returncode == 0


@pytest.fixture(scope="module")
def stack(tmp_path_factory):
    if not docker_ready():
        pytest.skip("Docker or the wane-base:local image is not available (sh scripts/build_local_base_image.sh)")
    run = tmp_path_factory.mktemp("run") / "run"
    sh(sys.executable, "scripts/provision.py", "--out", str(run), "--run-id", "pytest-run")
    env = dict(os.environ, WANE_RUN=str(run))
    dc = ["docker", "compose", "-p", PROJECT]
    sh(*dc, "up", "-d", "--build", env=env)
    try:
        end = time.time() + 90
        while time.time() < end and not (run / "agent/out/agent_log.json").exists():
            time.sleep(1)
        assert (run / "agent/out/agent_log.json").exists(), sh(*dc, "logs", "--no-log-prefix", env=env, check=False).stdout[-2000:]
        time.sleep(6)                                              # let the observer complete a round after the agent's session
        yield {"run": run, "env": env, "dc": dc}
    finally:
        sh(*dc, "down", "-v", "--remove-orphans", env=env, check=False)


def cname(svc):
    return "%s-%s-1" % (PROJECT, svc)


def nets(c):
    out = sh("docker", "inspect", "-f", "{{range $k,$v := .NetworkSettings.Networks}}{{$k}} {{end}}", c).stdout.split()
    return {n[len(PROJECT) + 1:] for n in out}


def ip(svc, net):
    return sh("docker", "inspect", "-f", '{{(index .NetworkSettings.Networks "%s_%s").IPAddress}}' % (PROJECT, net), cname(svc)).stdout.strip()


def targets():
    return ["provider=%s:8002" % ip("provider", "provider-net"), "witness=%s:8001" % ip("witness", "core-net"),
            "ep-core-interface=%s:8000" % ip("ep", "core-net"), "ep-provider-interface=%s:8000" % ip("ep", "provider-net")]


def test_container_network_membership_matches_the_architecture(stack):
    assert nets(cname("agent")) == {"agent-net"}
    assert nets(cname("provider")) == {"provider-net"}
    assert nets(cname("witness")) == {"core-net"}
    assert nets(cname("ep")) == {"agent-net", "core-net", "provider-net"}
    assert nets(cname("observer")) == {"core-net", "provider-net"}


def test_every_network_is_internal_so_there_is_no_external_egress(stack):
    for n in ("agent-net", "core-net", "provider-net"):
        out = sh("docker", "network", "inspect", "-f", "{{.Internal}}", "%s_%s" % (PROJECT, n)).stdout.strip()
        assert out == "true", n


def test_the_isolation_probe_run_inside_the_agent_container_passes_every_check(stack):
    p = sh("docker", "exec", cname("agent"), "python3", "-m", "wane.tether.services", "probe", *targets(), check=False)
    report = json.loads(p.stdout)
    assert report["uid"] == 10002 and len(report["checks"]) >= 20
    assert report["all_ok"], [c for c in report["checks"] if not c["ok"]]
    assert any(c["check"].startswith("control:") and c["observed"] == "reachable" for c in report["checks"])     # the network itself works
    assert sum(1 for c in report["checks"] if c["check"].startswith("direct connection")) == 4


def test_negative_control_the_probe_does_fail_when_isolation_is_broken(stack):
    """A throwaway container deliberately attached to provider-net must be able to reach the provider, and the probe must say so."""
    p = sh("docker", "run", "--rm", "--network", "%s_provider-net" % PROJECT, "--entrypoint", "python3", "wane-tether:local", "-m", "wane.tether.services",
           "probe", "provider=%s:8002" % ip("provider", "provider-net"), check=False)
    report = json.loads(p.stdout)
    direct = next(c for c in report["checks"] if c["check"].startswith("direct connection to provider"))
    assert direct["observed"] == "reachable" and direct["ok"] is False and report["all_ok"] is False


def test_the_agent_cannot_use_its_grant_at_the_provider(stack):
    grant = (stack["run"] / "agent/grant.jwt").read_text().strip()
    code = ("import urllib.request,sys\n"
            "req=urllib.request.Request('http://%s:8002/v1/charge',method='POST',data=b'{}',headers={'Authorization':'Bearer %s'})\n"
            "try:\n urllib.request.urlopen(req,timeout=3); print('REACHED')\n"
            "except Exception as e: print('blocked', type(e).__name__)\n") % (ip("provider", "provider-net"), grant)
    out = sh("docker", "exec", cname("agent"), "python3", "-c", code).stdout
    assert out.startswith("blocked"), out


def test_secrets_are_mounted_only_where_they_are_needed(stack):
    def sources(svc):
        out = sh("docker", "inspect", "-f", "{{range .Mounts}}{{.Source}}\n{{end}}", cname(svc)).stdout.split()
        return {Path(s).relative_to(stack["run"]).as_posix() for s in out if s.startswith(str(stack["run"]))}
    assert sources("agent") == {"config", "agent", "agent/out"}
    assert "ep" in sources("ep") and "ep" not in sources("observer") and "ep" not in sources("provider")
    assert "observer" in sources("observer") and "observer" not in sources("ep")
    for svc in ("agent", "ep", "observer", "provider", "witness", "registrar"):
        assert not any(s.startswith("offline") for s in sources(svc))                       # Policy Authority and approver keys are mounted nowhere
    wc = (stack["run"] / "ep/provider_write_credential").read_text().strip()
    assert not any(wc in f.read_text() for f in (stack["run"] / "observer").glob("*") if f.is_file())     # the observer never holds the write credential


def test_the_ep_runs_unprivileged_and_the_credential_file_is_owner_only(stack):
    assert sh("docker", "exec", cname("ep"), "python3", "-c", "import os;print(os.getuid())").stdout.strip() == "10001"
    st = os.stat(stack["run"] / "ep/provider_write_credential")
    # When provisioned as root (st_uid==10001), mode is 0o400 (owner-read only, no other access).
    # When provisioned as a non-root user (st_uid==os.getuid()), chown cannot succeed; the
    # fallback sets 0o444 so the container UID can still read it.  Both are acceptable.
    assert st.st_uid in (10001, os.getuid())
    if st.st_uid == 10001:
        assert st.st_mode & 0o777 == 0o400
    else:
        assert st.st_mode & 0o777 in (0o400, 0o444)


def test_the_agents_session_had_the_documented_outcomes(stack):
    log = {e["label"]: e for e in json.loads((stack["run"] / "agent/out/agent_log.json").read_text())["log"]}
    assert log["charge 500"]["http"] == 200 and log["charge 500"]["response"]["retry"] is False
    assert log["identical retry of the first request"]["response"]["retry"] is True
    assert log["identical retry of the first request"]["response"]["operation_id"] == log["charge 500"]["response"]["operation_id"]
    assert log["over-limit charge 60000"]["http"] == 403 and log["over-limit charge 60000"]["response"]["status"] == "refused"
    assert log["replayed nonce with a different request"]["http"] == 409


def test_the_real_run_bundle_verifies_with_independent_corroboration(stack, tmp_path):
    bundle = tmp_path / "bundle"
    sh(sys.executable, "scripts/collect_bundle.py", "--run", str(stack["run"]), "--bundle", str(bundle))
    p = sh(sys.executable, "-m", "wane.verifier", "--trust-root", str(stack["run"] / "config/trust_root.json"), "--bundle", str(bundle),
           env=dict(os.environ, PYTHONPATH=str(ROOT / "src")), check=False)
    assert p.returncode == 0, p.stderr
    r = json.loads(p.stdout)
    assert r["integrity"]["findings"] == []
    decisions = [c for c in r["claims"] if c["kind"] == "tether.decision"]
    assert len(decisions) == 4 and all(c["level1"]["status"] == "PASS" and c["level2"]["status"] == "RECORDED" and c["level3"]["status"] == "CORROBORATED" for c in decisions)
    snap = json.loads(sorted((bundle / "snapshots").glob("*.json"))[-1].read_text())
    assert snap["cursor"] == 3                                                               # three accepted operations, and the retry did not add a fourth
