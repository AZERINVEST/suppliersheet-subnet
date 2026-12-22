#!/usr/bin/env python3
"""
Container-Isolated Sandbox for executing untrusted miner converter code on private holdout sheets (v4).

Security architecture:
  - Production default (`backend="docker"`): Docker OS-level isolation IS the real security boundary:
      `--pull=never --network none --read-only --cap-drop ALL --security-opt no-new-privileges
       --pids-limit 32 --memory 128m --cpus 0.5 --user 65534:65534`
    pinned to immutable local tag `suppliersheet-sandbox:v4` with ZERO mounted host paths.
    Unique `--name` is explicitly killed via `docker rm -f` on timeout.
    FAIL-CLOSED: if Docker or the pinned image is unavailable, returns SANDBOX_UNAVAILABLE (never falls back to host).
  - Strict JSON / output hardening:
      * `allow_nan=False` inside runner + `_reject_non_finite` on host `json.loads` (blocks `Infinity`/`NaN` DoS)
      * Hard 256 KB stdout cap (`MAX_STDOUT_BYTES`) before JSON parsing
  - Python AST gate + restricted builtins are strictly defense-in-depth (NOT a standalone boundary).
"""
from __future__ import annotations
import ast
import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
import uuid
from pathlib import Path

ALLOWED_IMPORTS = {"csv", "re", "io", "json", "math", "decimal"}
FORBIDDEN_CALLS = {
    "eval", "exec", "compile", "open", "__import__", "input", "breakpoint",
    "globals", "locals", "vars", "getattr", "setattr", "delattr", "dir", "type", "object",
}
FORBIDDEN_ATTRS = {
    "open", "FileIO", "BufferedReader", "BufferedWriter", "system", "popen",
    "gi_frame", "gi_code", "cr_frame", "cr_code", "ag_frame", "ag_code",
    "f_back", "f_builtins", "f_globals", "f_locals", "f_code",
    "tb_frame", "tb_next",
}
SANDBOX_IMAGE = "suppliersheet-sandbox:v4"
MAX_STDOUT_BYTES = 262_144  # 256 KB hard cap on miner output


def _reject_non_finite(token: str):
    raise ValueError(f"Non-finite JSON constant rejected: {token}")


def ast_safety_check(code: str) -> tuple[bool, str]:
    """Defense-in-depth static filter (NOT a replacement for Docker OS isolation)."""
    try:
        tree = ast.parse(code)
    except SyntaxError as e:
        return False, f"SyntaxError: {e}"

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                root = alias.name.split(".")[0]
                if root not in ALLOWED_IMPORTS:
                    return False, f"Forbidden import: {alias.name}"
        elif isinstance(node, ast.ImportFrom):
            root = (node.module or "").split(".")[0]
            if root not in ALLOWED_IMPORTS:
                return False, f"Forbidden import-from: {node.module}"
            for alias in node.names:
                if alias.name.startswith("_") or alias.name in FORBIDDEN_ATTRS:
                    return False, f"Forbidden imported symbol: {alias.name}"
        elif isinstance(node, ast.Call):
            if isinstance(node.func, ast.Name) and node.func.id in FORBIDDEN_CALLS:
                return False, f"Forbidden builtin call: {node.func.id}"
        elif isinstance(node, ast.Attribute):
            if node.attr.startswith("_"):
                return False, f"Forbidden private/dunder attribute: {node.attr}"
            if node.attr in FORBIDDEN_ATTRS:
                return False, f"Forbidden introspection/IO attribute: {node.attr}"
        elif isinstance(node, ast.Name):
            if node.id.startswith("__"):
                return False, f"Forbidden dunder name: {node.id}"
    return True, "OK"


def canonical_ast_hash(code: str) -> str:
    """Secondary telemetry fingerprint (primary anti-copying is marginal-improvement gating)."""
    try:
        dump = ast.dump(ast.parse(code), include_attributes=False)
    except SyntaxError:
        dump = code.strip()
    return hashlib.sha256(dump.encode("utf-8")).hexdigest()[:16]


RUNNER_SCRIPT = r'''
import json as _json, sys as _sys, io as _io, csv as _csv, re as _re, math as _math, decimal as _decimal
from types import SimpleNamespace as _NS

_ALLOWED_PROXIES = {
    "io": _NS(StringIO=_io.StringIO),
    "csv": _NS(reader=_csv.reader, DictReader=_csv.DictReader),
    "re": _NS(
        compile=_re.compile, match=_re.match, search=_re.search, fullmatch=_re.fullmatch,
        sub=_re.sub, findall=_re.findall, split=_re.split, I=_re.I, IGNORECASE=_re.IGNORECASE,
    ),
    "json": _NS(loads=_json.loads, dumps=_json.dumps),
    "math": _NS(floor=_math.floor, ceil=_math.ceil, isfinite=_math.isfinite, isnan=_math.isnan),
    "decimal": _NS(Decimal=_decimal.Decimal, InvalidOperation=_decimal.InvalidOperation),
}

def _safe_import(name, globals=None, locals=None, fromlist=(), level=0):
    if name not in _ALLOWED_PROXIES:
        raise ImportError(f"Blocked import: {name}")
    return _ALLOWED_PROXIES[name]

_SAFE_BUILTINS = {
    "__import__": _safe_import,
    "abs": abs, "all": all, "any": any, "bool": bool, "dict": dict,
    "enumerate": enumerate, "filter": filter, "float": float, "frozenset": frozenset,
    "int": int, "isinstance": isinstance, "len": len, "list": list, "map": map,
    "max": max, "min": min, "next": next, "pow": pow, "range": range,
    "reversed": reversed, "round": round, "set": set, "slice": slice,
    "sorted": sorted, "str": str, "sum": sum, "tuple": tuple, "zip": zip,
    "ValueError": ValueError, "TypeError": TypeError, "KeyError": KeyError,
    "IndexError": IndexError, "ZeroDivisionError": ZeroDivisionError,
    "OverflowError": OverflowError, "OSError": OSError,
    "Exception": Exception, "True": True, "False": False, "None": None,
}

_payload = _json.loads(_sys.stdin.read())
_code = _payload["code"]
_raw_text = _payload["raw_text"]

_ns = {"__builtins__": _SAFE_BUILTINS}
exec(compile(_code, "<miner_converter>", "exec"), _ns, _ns)
if "convert" not in _ns or not callable(_ns["convert"]):
    raise RuntimeError("Miner code must define callable convert(raw_text: str) -> list[dict]")

_result = _ns["convert"](_raw_text)
if not isinstance(_result, list):
    raise RuntimeError("convert() must return a list of dicts")

# Strict JSON: allow_nan=False rejects Infinity / -Infinity / NaN inside sandbox!
_out = _json.dumps({"ok": True, "rows": _result}, allow_nan=False)
if len(_out.encode("utf-8")) > 262144:
    raise RuntimeError("Output exceeds 256 KB limit")
_sys.stdout.write(_out)
'''


def _force_remove_container(docker_bin: str, container_name: str) -> None:
    """Guarantees a timed-out or orphaned Docker container is killed and removed on the daemon."""
    try:
        subprocess.run(
            [docker_bin, "rm", "-f", container_name],
            capture_output=True,
            text=True,
            timeout=5.0,
        )
    except Exception:
        pass


def _parse_sandbox_stdout(stdout_str: str) -> dict:
    if len(stdout_str.encode("utf-8")) > MAX_STDOUT_BYTES:
        return {"ok": False, "error": f"OUTPUT_TOO_LARGE (>{MAX_STDOUT_BYTES} bytes)", "rows": []}
    try:
        parsed = json.loads(stdout_str, parse_constant=_reject_non_finite)
    except Exception as e:
        return {"ok": False, "error": f"INVALID_JSON_OUTPUT: {e}", "rows": []}
    if not isinstance(parsed, dict) or not isinstance(parsed.get("rows"), list):
        return {"ok": False, "error": "INVALID_OUTPUT_SCHEMA", "rows": []}
    return parsed


def run_converter_in_sandbox(
    code: str,
    raw_text: str,
    timeout_s: float = 3.0,
    backend: str = "docker",
    skip_ast_gate: bool = False,
) -> dict:
    """
    Runs untrusted miner code in the requested sandbox backend.
    - `backend="docker"` is the production default and FAILS CLOSED if Docker or pinned image is unavailable.
    - `skip_ast_gate=True` is ONLY for security tests verifying Docker OS containment directly.
    """
    if not skip_ast_gate:
        ok, reason = ast_safety_check(code)
        if not ok:
            return {"ok": False, "error": f"SANDBOX_REJECTED: {reason}", "rows": []}

    stdin_payload = json.dumps({"code": code, "raw_text": raw_text})

    if backend == "docker":
        docker_bin = shutil.which("docker")
        if not docker_bin:
            return {"ok": False, "error": "SANDBOX_UNAVAILABLE: docker binary not found (fail-closed)", "rows": []}

        container_name = f"suppliersheet_sbx_{uuid.uuid4().hex[:12]}"
        cmd = [
            docker_bin, "run", "--rm", "-i",
            "--pull=never",
            "--name", container_name,
            "--network", "none",
            "--read-only",
            "--cap-drop", "ALL",
            "--security-opt", "no-new-privileges",
            "--pids-limit", "32",
            "--memory", "128m",
            "--cpus", "0.5",
            "--user", "65534:65534",
            SANDBOX_IMAGE,
            RUNNER_SCRIPT,
        ]
        try:
            proc = subprocess.run(cmd, input=stdin_payload, capture_output=True, text=True, timeout=timeout_s + 2.0)
            if proc.returncode != 0:
                return {"ok": False, "error": f"DOCKER_RUNTIME_ERROR: {(proc.stderr or proc.stdout).strip()[-350:]}", "rows": []}
            return _parse_sandbox_stdout(proc.stdout)
        except subprocess.TimeoutExpired:
            _force_remove_container(docker_bin, container_name)
            return {"ok": False, "error": f"DOCKER_TIMEOUT ({timeout_s}s) — container {container_name} killed", "rows": []}
        except Exception as e:
            _force_remove_container(docker_bin, container_name)
            return {"ok": False, "error": f"DOCKER_EXCEPTION: {e}", "rows": []}

    if backend != "local_dev":
        return {"ok": False, "error": f"UNKNOWN_BACKEND: {backend}", "rows": []}

    with tempfile.NamedTemporaryFile("w", suffix=".py", delete=False) as tf:
        tf.write(RUNNER_SCRIPT)
        runner_path = Path(tf.name)

    try:
        proc = subprocess.run(
            [sys.executable, "-I", str(runner_path)],
            input=stdin_payload,
            capture_output=True,
            text=True,
            timeout=timeout_s,
        )
        if proc.returncode != 0:
            err = (proc.stderr or proc.stdout).strip()[-400:]
            return {"ok": False, "error": f"RUNTIME_ERROR: {err}", "rows": []}
        return _parse_sandbox_stdout(proc.stdout)
    except subprocess.TimeoutExpired:
        return {"ok": False, "error": f"TIMEOUT ({timeout_s}s)", "rows": []}
    except Exception as e:
        return {"ok": False, "error": f"SANDBOX_EXCEPTION: {e}", "rows": []}
    finally:
        try:
            runner_path.unlink()
        except OSError:
            pass
