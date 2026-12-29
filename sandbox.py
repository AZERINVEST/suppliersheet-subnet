#!/usr/bin/env python3
"""
Container-Isolated Sandbox for executing untrusted miner converter code on private holdout sheets (v5).

Security architecture:
  - Production default (`backend="docker"`): Docker OS-level isolation IS the real security boundary:
      `--pull=never --network none --read-only --cap-drop ALL --security-opt no-new-privileges
       --pids-limit 32 --memory 128m --cpus 0.5 --user 65534:65534`
    pinned to immutable local tag `suppliersheet-sandbox:v4` (with optional SHA-256 image digest pinning via
    `expected_image_digest` or `SUPPLIERSHEET_SANDBOX_DIGEST`, fail-closed on mismatch!) with ZERO mounted host paths.
  - Sandbox v5 Streaming Cap (Anti-OOM):
      * Reads child stdout/stderr in bounded 8 KB streaming chunks via `subprocess.Popen`
      * Immediately terminates/removes the container if stdout exceeds `MAX_STDOUT_BYTES` (256 KB) DURING execution,
        preventing a malicious miner from exhausting host validator RAM before `json.loads`!
      * `allow_nan=False` inside runner + `_reject_non_finite` on host `json.loads`
  - Python AST gate + restricted builtins are strictly defense-in-depth (NOT a standalone boundary).
"""
from __future__ import annotations
import ast
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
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
SANDBOX_IMAGE = os.environ.get("SUPPLIERSHEET_SANDBOX_IMAGE", "suppliersheet-sandbox:v4")
MAX_CODE_BYTES = 65_536     # 64 KB hard cap on miner source code (prevents AST parser OOM/DoS)
MAX_STDOUT_BYTES = 262_144  # 256 KB hard streaming cap on miner stdout
MAX_STDERR_BYTES = 16_384   # 16 KB hard streaming cap on miner stderr


def _reject_non_finite(token: str):
    raise ValueError(f"Non-finite JSON constant rejected: {token}")


def ast_safety_check(code: str) -> tuple[bool, str]:
    """Defense-in-depth static filter (NOT a replacement for Docker OS isolation)."""
    if not isinstance(code, str) or not code.strip():
        return False, "Empty or non-string code"
    try:
        raw_bytes = code.encode("utf-8")
    except UnicodeEncodeError:
        return False, "Invalid UTF-8 / lone surrogate in code"
    if len(raw_bytes) > MAX_CODE_BYTES:
        return False, f"Code exceeds {MAX_CODE_BYTES} byte limit"

    try:
        tree = ast.parse(code)
    except (SyntaxError, ValueError, RecursionError, MemoryError) as e:
        return False, f"ASTParseError: {e.__class__.__name__}"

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
    if not isinstance(code, str):
        return ""
    try:
        raw_bytes = code.encode("utf-8")
    except UnicodeEncodeError:
        return ""
    if len(raw_bytes) > MAX_CODE_BYTES:
        return hashlib.sha256(raw_bytes[:MAX_CODE_BYTES]).hexdigest()[:16]
    try:
        dump = ast.dump(ast.parse(code), include_attributes=False)
        return hashlib.sha256(dump.encode("utf-8")).hexdigest()[:16]
    except (SyntaxError, ValueError, RecursionError, MemoryError, UnicodeEncodeError):
        return hashlib.sha256(raw_bytes).hexdigest()[:16]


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

_out = _json.dumps({"ok": True, "rows": _result}, allow_nan=False)
if len(_out.encode("utf-8")) > 262144:
    raise RuntimeError("Output exceeds 256 KB limit")
_sys.stdout.write(_out)
'''


def _force_remove_container(docker_bin: str, container_name: str) -> None:
    """Guarantees a timed-out or cap-exceeded Docker container is killed and removed on the daemon."""
    try:
        subprocess.run(
            [docker_bin, "rm", "-f", container_name],
            capture_output=True,
            text=True,
            timeout=5.0,
        )
    except Exception:
        pass


def verify_docker_image_digest(docker_bin: str, image: str, expected_digest: str | None) -> tuple[bool, str]:
    """
    Verifies local Docker image ID (`sha256:...`) against `expected_digest` (fail-closed).
    Returns (ok, actual_digest_or_error).
    """
    try:
        proc = subprocess.run(
            [docker_bin, "image", "inspect", "--format", "{{.Id}}", image],
            capture_output=True,
            text=True,
            timeout=5.0,
        )
        if proc.returncode != 0:
            return False, f"SANDBOX_IMAGE_NOT_FOUND: {image}"
        actual = proc.stdout.strip()
        if expected_digest and actual != expected_digest.strip():
            return False, f"SANDBOX_IMAGE_DIGEST_MISMATCH: expected={expected_digest.strip()} got={actual}"
        return True, actual
    except Exception as e:
        return False, f"SANDBOX_IMAGE_INSPECT_ERROR: {e}"


def _run_with_streaming_cap(
    cmd: list[str],
    stdin_bytes: bytes,
    timeout_s: float,
    max_stdout: int = MAX_STDOUT_BYTES,
    max_stderr: int = MAX_STDERR_BYTES,
    on_abort=None,
) -> tuple[int | None, bytes, bytes, str | None]:
    """
    Executes `cmd` with bounded streaming readers on stdout & stderr.
    If stdout exceeds `max_stdout` bytes at ANY point during execution, immediately kills the child
    (and invokes `on_abort()` to `docker rm -f`), preventing host validator OOM!
    Returns (returncode, stdout_bytes, stderr_bytes, abort_reason).
    """
    proc = subprocess.Popen(
        cmd,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )

    out_chunks: list[bytes] = []
    err_chunks: list[bytes] = []
    abort_reason: list[str | None] = [None]
    abort_lock = threading.Lock()

    def _trigger_abort(reason: str):
        with abort_lock:
            if abort_reason[0] is None:
                abort_reason[0] = reason
        try:
            proc.kill()
        except Exception:
            pass
        if on_abort:
            try:
                on_abort()
            except Exception:
                pass

    def _read_bounded(stream, chunks: list[bytes], limit: int, is_stdout: bool):
        total = 0
        try:
            while True:
                chunk = stream.read(8192)
                if not chunk:
                    break
                total += len(chunk)
                if total > limit:
                    if is_stdout:
                        _trigger_abort(f"OUTPUT_STREAM_CAP_EXCEEDED (>{limit} bytes)")
                        break
                    else:
                        # Truncate stderr silently without OOMing
                        remaining = max(0, limit - (total - len(chunk)))
                        if remaining > 0:
                            chunks.append(chunk[:remaining])
                        continue
                chunks.append(chunk)
        except Exception:
            pass
        finally:
            try:
                stream.close()
            except Exception:
                pass

    def _write_stdin():
        try:
            if proc.stdin:
                proc.stdin.write(stdin_bytes)
                proc.stdin.flush()
                proc.stdin.close()
        except Exception:
            pass

    t_in = threading.Thread(target=_write_stdin, daemon=True)
    t_out = threading.Thread(target=_read_bounded, args=(proc.stdout, out_chunks, max_stdout, True), daemon=True)
    t_err = threading.Thread(target=_read_bounded, args=(proc.stderr, err_chunks, max_stderr, False), daemon=True)
    t_in.start()
    t_out.start()
    t_err.start()

    deadline = time.monotonic() + timeout_s
    while proc.poll() is None:
        if abort_reason[0] is not None:
            break
        if time.monotonic() >= deadline:
            _trigger_abort("TIMEOUT")
            break
        time.sleep(0.02)

    try:
        proc.wait(timeout=2.0)
    except Exception:
        try:
            proc.kill()
        except Exception:
            pass

    t_out.join(timeout=1.0)
    t_err.join(timeout=1.0)
    return proc.returncode, b"".join(out_chunks), b"".join(err_chunks), abort_reason[0]


def _parse_sandbox_stdout(stdout_bytes: bytes) -> dict:
    if len(stdout_bytes) > MAX_STDOUT_BYTES:
        return {"ok": False, "error": "OUTPUT_TOO_LARGE", "rows": []}
    try:
        stdout_str = stdout_bytes.decode("utf-8")
        parsed = json.loads(stdout_str, parse_constant=_reject_non_finite)
    except Exception:
        # NEVER include raw stdout/exception text (prevents secret holdout exfiltration!)
        return {"ok": False, "error": "INVALID_JSON_OUTPUT", "rows": []}
    if not isinstance(parsed, dict) or not isinstance(parsed.get("rows"), list):
        return {"ok": False, "error": "INVALID_OUTPUT_SCHEMA", "rows": []}
    return parsed


def run_converter_in_sandbox(
    code: str,
    raw_text: str,
    timeout_s: float = 3.0,
    backend: str = "docker",
    skip_ast_gate: bool = False,
    expected_image_digest: str | None = None,
    allow_unsafe_local_dev: bool = False,
) -> dict:
    """
    Runs untrusted miner code in the requested sandbox backend (v5 streaming cap + digest pinning).
    - `backend="docker"` is the production default and FAILS CLOSED if Docker or pinned image is unavailable.
    - `skip_ast_gate=True` is ONLY for security tests verifying Docker OS containment directly.
    - `backend="local_dev"` is REFUSED unless `allow_unsafe_local_dev=True` or
      `SUPPLIERSHEET_ALLOW_UNSAFE_LOCAL_DEV=1` is explicitly set.
    """
    if not isinstance(code, str) or not code.strip():
        return {"ok": False, "error": "SANDBOX_REJECTED: EMPTY_CODE", "rows": []}
    try:
        code_bytes = code.encode("utf-8")
    except UnicodeEncodeError:
        return {"ok": False, "error": "SANDBOX_REJECTED: INVALID_UTF8", "rows": []}
    if len(code_bytes) > MAX_CODE_BYTES:
        return {"ok": False, "error": "SANDBOX_REJECTED: CODE_TOO_LARGE", "rows": []}

    if not skip_ast_gate:
        ok, reason = ast_safety_check(code)
        if not ok:
            return {"ok": False, "error": f"SANDBOX_REJECTED: {reason}", "rows": []}

    try:
        stdin_bytes = json.dumps({"code": code, "raw_text": raw_text}).encode("utf-8")
    except (TypeError, ValueError, UnicodeEncodeError):
        return {"ok": False, "error": "SANDBOX_REJECTED: INVALID_PAYLOAD", "rows": []}
    pinned_digest = expected_image_digest or os.environ.get("SUPPLIERSHEET_SANDBOX_DIGEST")

    if backend == "docker":
        docker_bin = shutil.which("docker")
        if not docker_bin:
            return {"ok": False, "error": "SANDBOX_UNAVAILABLE: docker binary not found (fail-closed)", "rows": []}

        if pinned_digest:
            img_ok, img_info = verify_docker_image_digest(docker_bin, SANDBOX_IMAGE, pinned_digest)
            if not img_ok:
                return {"ok": False, "error": img_info, "rows": []}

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
            "--memory-swap", "128m",
            "--cpus", "0.5",
            "--ulimit", "cpu=5:5",
            "--user", "65534:65534",
            SANDBOX_IMAGE,
            RUNNER_SCRIPT,
        ]
        rc, out_b, err_b, aborted = _run_with_streaming_cap(
            cmd,
            stdin_bytes,
            timeout_s=max(timeout_s + 2.0, 6.0),
            on_abort=lambda: _force_remove_container(docker_bin, container_name),
        )
        if aborted == "TIMEOUT":
            return {"ok": False, "error": "DOCKER_TIMEOUT", "rows": []}
        if aborted:
            return {"ok": False, "error": "DOCKER_OUTPUT_STREAM_CAP_EXCEEDED", "rows": []}
        if rc != 0:
            # STRICT ANTI-EXFILTRATION: never return container stderr/stdout (miner could raise(raw_text)!)
            return {"ok": False, "error": "DOCKER_RUNTIME_ERROR", "rows": []}
        return _parse_sandbox_stdout(out_b)

    if backend != "local_dev":
        return {"ok": False, "error": "UNKNOWN_BACKEND", "rows": []}

    if not (allow_unsafe_local_dev or os.environ.get("SUPPLIERSHEET_ALLOW_UNSAFE_LOCAL_DEV") == "1"):
        return {
            "ok": False,
            "error": "SANDBOX_UNAVAILABLE: local_dev refused without SUPPLIERSHEET_ALLOW_UNSAFE_LOCAL_DEV=1",
            "rows": [],
        }

    with tempfile.NamedTemporaryFile("w", suffix=".py", delete=False) as tf:
        tf.write(RUNNER_SCRIPT)
        runner_path = Path(tf.name)

    try:
        rc, out_b, err_b, aborted = _run_with_streaming_cap(
            [sys.executable, "-I", str(runner_path)],
            stdin_bytes,
            timeout_s=timeout_s,
        )
        if aborted == "TIMEOUT":
            return {"ok": False, "error": "TIMEOUT", "rows": []}
        if aborted:
            return {"ok": False, "error": "OUTPUT_STREAM_CAP_EXCEEDED", "rows": []}
        if rc != 0:
            # STRICT ANTI-EXFILTRATION: never return child stderr/stdout!
            return {"ok": False, "error": "RUNTIME_ERROR", "rows": []}
        return _parse_sandbox_stdout(out_b)
    finally:
        try:
            runner_path.unlink()
        except OSError:
            pass
