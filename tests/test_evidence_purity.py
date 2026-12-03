"""The evidence loader and CLI sit beside the verifier and feed it. They obey the same rule: no adapter code, no dynamic execution,
no subprocess/network. (os and sys are allowed here because this is where file and stream I/O lives; the verifier package itself
keeps the stricter rule, enforced in test_verifier_report.py.)"""
import ast
import pathlib

import wane.evidence as evidence_pkg

FORBIDDEN_WANE = ("wane.tether", "wane.conformance")
FORBIDDEN_STD = {"subprocess", "socket", "importlib", "ctypes", "pickle", "runpy", "http", "urllib", "requests"}


def test_the_evidence_package_imports_no_adapter_code_and_executes_nothing():
    offenders, files = [], list(pathlib.Path(evidence_pkg.__file__).parent.glob("*.py"))
    assert {f.name for f in files} >= {"bundle.py", "cli.py"}
    for path in files:
        for n in ast.walk(ast.parse(path.read_text())):
            mods = [a.name for a in n.names] if isinstance(n, ast.Import) else [n.module or ""] if isinstance(n, ast.ImportFrom) else []
            offenders += ["%s imports %s" % (path.name, m) for m in mods if m.startswith(FORBIDDEN_WANE) or m.split(".")[0] in FORBIDDEN_STD]
            if isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and n.func.id in ("exec", "eval", "__import__", "compile"):
                offenders.append("%s calls %s" % (path.name, n.func.id))
    assert offenders == []


def test_the_loader_and_cli_never_read_the_clock():
    for path in pathlib.Path(evidence_pkg.__file__).parent.glob("*.py"):
        tree = ast.parse(path.read_text())
        mods = {a.name for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names} | \
               {n.module for n in ast.walk(tree) if isinstance(n, ast.ImportFrom)}
        assert not {"time", "datetime"} & mods, path.name
