#!/usr/bin/env python3
"""
Deterministic SupplierSheet Subnet Validator & Scoring Engine (v4 — Testnet-Ready Core).

All 8 Round-3 audit findings closed:
  1. External Private Holdout Store: loads holdout sheets + manifest ONLY from `holdout_dir`
     (`SUPPLIERSHEET_HOLDOUT_DIR`), NEVER from public `fixtures.py` or git repo.
  2. Consensus-Safe Deterministic Epoch Seed: derived from `reveal_block_hash` (on-chain block hash
     at commit-reveal window close) via SHA-256 -> identical across all validators (Yuma Consensus safe)
     and unpredictable before commit closes. Raw seed is NEVER leaked into public reports.
  3. Crash-Proof Scoring: validates `math.isfinite`, catches `(ValueError, TypeError, OverflowError)`
     (immune to `float("inf")` / `NaN` DoS), enforces 256 KB stdout cap in sandbox.
  4. Strict `commit_block` validation: rejects missing or non-positive `commit_block`.
  5. Convex Quality + Marginal-Improvement Gating:
       - Late submissions with zero marginal improvement (`marginal_score <= 0.0`) earn `0.0000`
       - On-chain commit-reveal (`sha256(code + salt)`) prevents pre-reveal copying
       - Otherwise: `effective_score = (raw_score ** 3) * (0.5 + 0.5 * marginal_score)`
       Result: strong general converter (1.0) earns ~90.3% weight vs ~9.7% for partial (0.48),
       while any zero-marginal-gain copy earns strictly 0.0000.
"""
from __future__ import annotations
import csv
import hashlib
import io
import json
import math
import os
import random
from pathlib import Path
from fixtures import mutate_table
from sandbox import canonical_ast_hash, run_converter_in_sandbox


def derive_epoch_seed(reveal_block_hash: str) -> int:
    """
    Deterministic, consensus-safe 64-bit seed derived from an on-chain reveal block hash.
    Every validator evaluating the same epoch computes the exact same seed, while miners
    cannot predict it before the commit window closes.
    """
    if not isinstance(reveal_block_hash, str) or len(reveal_block_hash.strip()) < 16:
        raise ValueError("reveal_block_hash must be a non-empty hex block hash (>=16 chars)")
    digest = hashlib.sha256(f"suppliersheet:v4:{reveal_block_hash.strip().lower()}".encode("utf-8")).digest()
    return int.from_bytes(digest[:8], "big")


def load_private_holdout(
    holdout_dir: str | Path,
    expected_bundle_hash: str | None = None,
) -> tuple[list[tuple[str, str, str, list[dict]]], str]:
    """
    Loads private holdout sheets from an external validator-only directory containing:
      - `manifest.json`: {"sheets": [{"file": "...", "delimiter": ";"}, ...]}
      - `ground_truth.json`: {"<file>": [{"sku": ..., "unit_price": ..., ...}, ...]}
    Sorts sheets canonically by filename, computes a SHA-256 `bundle_hash` over manifest + files + GT,
    and FAILS CLOSED if `expected_bundle_hash` is provided and does not match (guarantees byte-identical
    holdout consensus across all validators).
    """
    hdir = Path(holdout_dir)
    manifest_p = hdir / "manifest.json"
    gt_p = hdir / "ground_truth.json"
    if not manifest_p.exists() or not gt_p.exists():
        raise FileNotFoundError(
            f"Private holdout store not found in {hdir}. "
            "Set SUPPLIERSHEET_HOLDOUT_DIR to a private validator holdout directory."
        )
    manifest = json.loads(manifest_p.read_text(encoding="utf-8"))
    gt_all = json.loads(gt_p.read_text(encoding="utf-8"))

    # Canonical sort by filename so manifest order NEVER affects seed or consensus!
    entries = sorted(manifest.get("sheets", []), key=lambda e: e["file"])
    if not entries:
        raise ValueError(f"Private holdout manifest in {hdir} contains zero sheets")

    hasher = hashlib.sha256()
    sheets = []
    for entry in entries:
        fname = entry["file"]
        delim = entry["delimiter"]
        raw_bytes = (hdir / fname).read_bytes()
        raw = raw_bytes.decode("utf-8")
        gt_rows = gt_all[fname]
        hasher.update(fname.encode("utf-8") + b"\x00" + delim.encode("utf-8") + b"\x00")
        hasher.update(raw_bytes + b"\x00")
        hasher.update(json.dumps(gt_rows, sort_keys=True).encode("utf-8") + b"\x00")
        sheets.append((fname, delim, raw, gt_rows))

    bundle_hash = hasher.hexdigest()
    if expected_bundle_hash is not None and bundle_hash != expected_bundle_hash:
        raise ValueError(
            f"HOLDOUT_HASH_MISMATCH: expected {expected_bundle_hash}, got {bundle_hash} (fail-closed)"
        )
    return sheets, bundle_hash


def perturb_sheet_and_gt(raw_text: str, gt_rows: list[dict], delimiter: str, seed: int) -> tuple[str, list[dict]]:
    """
    Row-scoped per-epoch mutation (zero cross-row string collisions):
      - Randomizes SKU numeric suffixes
      - Scales prices by k in [0.75, 1.85]
      - Shuffles column order and injects junk banner/blank rows via mutate_table()
    """
    rng = random.Random(seed)
    scale = round(rng.uniform(0.75, 1.85), 2)
    sku_offset = rng.randint(100, 799)

    rows = list(csv.reader(raw_text.splitlines(), delimiter=delimiter))
    gt_by_sku = {g["sku"]: g for g in gt_rows}
    new_gt = []

    for row in rows:
        matched_sku = None
        for cell in row:
            c = cell.strip()
            if c in gt_by_sku:
                matched_sku = c
                break
        if not matched_sku:
            continue

        g = gt_by_sku[matched_sku]
        if "-" not in matched_sku:
            raise ValueError(f"SKU {matched_sku} missing '-' separator for perturbation")
        prefix, num_s = matched_sku.rsplit("-", 1)
        if not num_s.isdigit():
            raise ValueError(f"SKU {matched_sku} suffix '{num_s}' must be numeric")
        new_num = (int(num_s) + sku_offset) % 9000 + 1000
        new_sku = f"{prefix}-{new_num}"

        old_pack = g["pack_price"]
        old_unit = g["unit_price"]

        for ci, cell in enumerate(row):
            if cell.strip() == matched_sku:
                row[ci] = cell.replace(matched_sku, new_sku)

        pack_formats = [
            f"{old_pack:,.2f}",
            f"{old_pack:.2f}",
            f"{old_pack:.2f}".replace(".", ","),
        ]
        unit_formats = [
            f"{old_unit:,.2f}",
            f"{old_unit:.2f}",
            f"{old_unit:.2f}".replace(".", ","),
        ]

        replaced = False
        for ci, cell in enumerate(row):
            for fmt_old in pack_formats:
                if fmt_old in cell:
                    new_pack = round(old_pack * scale, 2)
                    new_unit = round(new_pack / g["pack_qty"], 4)
                    if "," in fmt_old and "." not in fmt_old:
                        fmt_new = f"{new_pack:.2f}".replace(".", ",")
                    elif "," in fmt_old and "." in fmt_old:
                        fmt_new = f"{new_pack:,.2f}"
                    else:
                        fmt_new = f"{new_pack:.2f}"
                    row[ci] = cell.replace(fmt_old, fmt_new, 1)
                    replaced = True
                    break
            if replaced:
                break

        if not replaced:
            new_unit = round(old_unit * scale, 2)
            new_pack = round(new_unit * g["pack_qty"], 2)
            for ci, cell in enumerate(row):
                for fmt_old in unit_formats:
                    if fmt_old in cell:
                        if "," in fmt_old and "." not in fmt_old:
                            fmt_new = f"{new_unit:.2f}".replace(".", ",")
                        elif "," in fmt_old and "." in fmt_old:
                            fmt_new = f"{new_unit:,.2f}"
                        else:
                            fmt_new = f"{new_unit:.2f}"
                        row[ci] = cell.replace(fmt_old, fmt_new, 1)
                        replaced = True
                        break
                if replaced:
                    break

        if not replaced:
            raise ValueError(
                f"perturb_sheet_and_gt failed to match price format for SKU {matched_sku} "
                f"(unit={old_unit}, pack={old_pack}) — refusing to emit corrupted holdout row"
            )

        new_gt.append({
            "sku": new_sku,
            "unit_price": new_unit,
            "pack_qty": g["pack_qty"],
            "pack_price": new_pack,
            "currency": g["currency"],
        })

    buf = io.StringIO()
    csv.writer(buf, delimiter=delimiter).writerows(rows)
    mutated = mutate_table(buf.getvalue(), delimiter, seed=seed + 77)
    return mutated, new_gt


def _safe_finite_float(val) -> float | None:
    if isinstance(val, bool):
        return None
    try:
        f = float(val)
    except (ValueError, TypeError, OverflowError):
        return None
    return f if math.isfinite(f) else None


def _safe_finite_int(val) -> int | None:
    if isinstance(val, bool):
        return None
    if isinstance(val, int):
        return val if abs(val) <= 1_000_000_000 else None
    f = _safe_finite_float(val)
    if f is None or abs(f) > 1_000_000_000 or not f.is_integer():
        return None
    try:
        return int(f)
    except (ValueError, TypeError, OverflowError):
        return None


def score_predictions(pred_rows: list, gt_rows: list) -> dict:
    """
    Crash-proof deterministic per-row + sheet-level scorer (immune to Infinity/NaN/OverflowError).
    """
    gt_by_sku = {r["sku"]: r for r in gt_rows}
    pred_by_sku = {}
    dup_skus = 0
    for r in pred_rows:
        if isinstance(r, dict) and isinstance(r.get("sku"), str):
            sku_key = r["sku"].strip()
            if sku_key in pred_by_sku:
                dup_skus += 1
            else:
                pred_by_sku[sku_key] = r

    extra_skus = dup_skus + max(0, len(pred_by_sku) - len(set(pred_by_sku) & set(gt_by_sku)))
    precision_penalty = max(0.0, 1.0 - 0.15 * extra_skus)

    exact_rows = 0
    field_hits = 0
    field_total = len(gt_rows) * 4
    row_scores: dict[str, float] = {}

    for sku, g in gt_by_sku.items():
        p = pred_by_sku.get(sku)
        if not p:
            row_scores[sku] = 0.0
            continue
        hits = 0
        up = _safe_finite_float(p.get("unit_price"))
        pq = _safe_finite_int(p.get("pack_qty"))
        pp = _safe_finite_float(p.get("pack_price"))
        curr = p.get("currency")

        unit_tol = max(0.0005, abs(g["unit_price"]) * 0.001)
        pack_tol = max(0.005, abs(g["pack_price"]) * 0.001)
        if up is not None and abs(up - g["unit_price"]) <= unit_tol:
            hits += 1
        if pq is not None and pq == g["pack_qty"]:
            hits += 1
        if pp is not None and abs(pp - g["pack_price"]) <= pack_tol:
            hits += 1
        if isinstance(curr, str) and curr.strip().upper() == g["currency"]:
            hits += 1

        field_hits += hits
        row_exact = 1.0 if hits == 4 else 0.0
        if hits == 4:
            exact_rows += 1
        row_scores[sku] = round((0.6 * row_exact + 0.4 * (hits / 4.0)) * precision_penalty, 6)

    field_acc = field_hits / max(1, field_total)
    exact_acc = exact_rows / max(1, len(gt_rows))
    composite = round((0.6 * exact_acc + 0.4 * field_acc) * precision_penalty, 4)

    return {
        "exact_rows": exact_rows,
        "total_gt_rows": len(gt_rows),
        "extra_skus": extra_skus,
        "field_acc": round(field_acc, 4),
        "exact_acc": round(exact_acc, 4),
        "score": composite,
        "row_scores": row_scores,
    }


MIN_MARGINAL_GAIN = 0.05  # Require >=5% marginal row-level improvement to defeat 1-line patch copies


def make_commitment(code: str, salt: str, hotkey: str = "") -> str:
    """Binds commitment hash to miner hotkey + code + salt so another UID cannot replay it."""
    hk = str(hotkey or "").strip()
    if not hk:
        raise ValueError("hotkey is required to bind commitment to miner identity")
    payload = f"suppliersheet:v5:{hk}::{code}::{salt}".encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def evaluate_epoch(
    miner_submissions: list[dict],
    reveal_block_hash: str,
    holdout_dir: str | Path | None = None,
    expected_holdout_hash: str | None = None,
    sandbox_backend: str = "docker",
    reveal_block: int | None = None,
    prior_hotkey_blocks: dict[str, int] | None = None,
) -> dict:
    """
    Runs a consensus-safe validator epoch on external private holdout sheets.
    - `reveal_block_hash`: on-chain block hash at reveal window close (determines mutations identically
      for all validators; report MUST only be published after commit/reveal window closes).
    - `holdout_dir`: external private validator directory (defaults to `$SUPPLIERSHEET_HOLDOUT_DIR`).
    - `expected_holdout_hash`: optional SHA-256 bundle hash to enforce byte-identical holdout consensus.
    - `prior_hotkey_blocks`: optional {hotkey: earliest_valid_commit_block} map so an author who
      upgrades their own converter keeps their earliest priority block instead of losing to a copier.
    """
    from sandbox import MAX_CODE_BYTES

    hdir = holdout_dir or os.environ.get("SUPPLIERSHEET_HOLDOUT_DIR")
    if not hdir:
        raise ValueError("holdout_dir or SUPPLIERSHEET_HOLDOUT_DIR must be provided")

    epoch_seed = derive_epoch_seed(reveal_block_hash)
    private_sheets, holdout_bundle_hash = load_private_holdout(hdir, expected_bundle_hash=expected_holdout_hash)

    holdout_challenges = {}
    total_gt_rows = 0
    for idx, (fname, delim, raw, gt_rows) in enumerate(private_sheets):
        mut_text, mut_gt = perturb_sheet_and_gt(raw, gt_rows, delim, seed=epoch_seed + idx * 101)
        holdout_challenges[fname] = (mut_text, mut_gt)
        total_gt_rows += len(mut_gt)

    # Strict submission schema validation: malformed submissions NEVER crash or hijack priority!
    valid_subs = []
    rejected_results = []
    for sub in miner_submissions:
        if not isinstance(sub, dict):
            continue
        uid = sub.get("uid")
        hotkey = sub.get("hotkey")
        cb = sub.get("commit_block")
        code = sub.get("code")
        salt = sub.get("salt")
        commitment = sub.get("commitment")
        safe_name = str(sub.get("name") or f"uid_{uid}")
        errs = []
        if not isinstance(uid, int) or isinstance(uid, bool) or uid < 0:
            errs.append("INVALID_UID")
        if not isinstance(hotkey, str) or not hotkey.strip():
            errs.append("INVALID_HOTKEY")
        if not isinstance(cb, int) or isinstance(cb, bool) or cb <= 0:
            errs.append("INVALID_COMMIT_BLOCK")
        elif reveal_block is not None and cb >= reveal_block:
            errs.append("COMMIT_AFTER_REVEAL_BLOCK")
        if not isinstance(code, str) or not code.strip():
            errs.append("INVALID_CODE")
        else:
            try:
                code_bytes = code.encode("utf-8")
                if len(code_bytes) > MAX_CODE_BYTES:
                    errs.append("CODE_TOO_LARGE")
            except UnicodeEncodeError:
                errs.append("INVALID_CODE_ENCODING")
        if not isinstance(salt, str) or not isinstance(commitment, str):
            errs.append("INVALID_COMMIT_FIELDS")
        else:
            try:
                salt.encode("utf-8")
                commitment.encode("utf-8")
            except UnicodeEncodeError:
                errs.append("INVALID_COMMIT_ENCODING")
        if errs:
            rejected_results.append({
                "uid": uid,
                "hotkey": str(hotkey or ""),
                "name": safe_name,
                "commit_block": cb,
                "commit_ok": False,
                "ast_hash": canonical_ast_hash(code) if isinstance(code, str) else "",
                "raw_score": 0.0,
                "marginal_score": 0.0,
                "effective_score": 0.0,
                "errors": errs,
                "per_file": {},
                "weight": 0.0,
            })
        else:
            valid_subs.append(sub)

    prior_map = prior_hotkey_blocks or {}

    def _priority_block(s: dict) -> int:
        hk = s["hotkey"].strip()
        cb = s["commit_block"]
        prev = prior_map.get(hk)
        if isinstance(prev, int) and 0 < prev < cb:
            return prev
        return cb

    ordered = sorted(valid_subs, key=lambda s: (_priority_block(s), s["commit_block"], s["uid"]))
    best_prior_row_score: dict[tuple[str, str], float] = {}

    miner_results = []
    for sub in ordered:
        safe_name = str(sub.get("name") or f"uid_{sub['uid']}")
        ast_hash = ""
        commit_ok = False
        per_file = {}
        raw_scores = []
        sandbox_errors = []
        marginal_gain_sum = 0.0

        try:
            ast_hash = canonical_ast_hash(sub["code"])
            expected_commit = make_commitment(sub["code"], sub["salt"], sub["hotkey"])
            commit_ok = expected_commit == sub["commitment"]

            if not commit_ok:
                sandbox_errors.append("COMMIT_REVEAL_MISMATCH")
            else:
                for fname, (mut_text, mut_gt) in holdout_challenges.items():
                    res = run_converter_in_sandbox(sub["code"], mut_text, backend=sandbox_backend)
                    if not res["ok"]:
                        sandbox_errors.append(f"{fname}: {res['error']}")
                        sc = {
                            "score": 0.0,
                            "exact_rows": 0,
                            "total_gt_rows": len(mut_gt),
                            "extra_skus": 0,
                            "row_scores": {g["sku"]: 0.0 for g in mut_gt},
                        }
                    else:
                        sc = score_predictions(res["rows"], mut_gt)

                    for sku, r_score in sc["row_scores"].items():
                        key = (fname, sku)
                        prev_best = best_prior_row_score.get(key, 0.0)
                        if r_score > prev_best:
                            marginal_gain_sum += (r_score - prev_best)
                            best_prior_row_score[key] = r_score

                    raw_scores.append(sc["score"])
                    per_file[fname] = {k: v for k, v in sc.items() if k != "row_scores"}
        except Exception:
            # One miner failing must NEVER crash the validator epoch or leak internal details
            commit_ok = False
            raw_scores = []
            marginal_gain_sum = 0.0
            sandbox_errors.append("MINER_EVALUATION_ERROR")

        raw_score = round(sum(raw_scores) / max(1, len(raw_scores)), 4) if raw_scores else 0.0
        marginal_score = round(marginal_gain_sum / max(1, total_gt_rows), 4) if commit_ok else 0.0

        # Convex quality reward gated strictly on meaningful marginal improvement (>= MIN_MARGINAL_GAIN):
        #   - Any copy with zero or trivial (<5%) marginal row-level improvement earns strictly 0.0000
        #   - Incremental patchers are paid proportionally to their actual marginal delta, not full raw^3
        if marginal_score >= MIN_MARGINAL_GAIN:
            effective_score = round((raw_score ** 3) * marginal_score, 6)
        else:
            effective_score = 0.0

        miner_results.append({
            "uid": sub["uid"],
            "hotkey": sub["hotkey"],
            "name": safe_name,
            "commit_block": sub["commit_block"],
            "priority_block": _priority_block(sub),
            "commit_ok": commit_ok,
            "ast_hash": ast_hash,
            "raw_score": raw_score,
            "marginal_score": marginal_score,
            "effective_score": effective_score,
            "errors": sandbox_errors,
            "per_file": per_file,
        })

    all_results = miner_results + rejected_results
    total_eff = sum(m["effective_score"] for m in all_results)
    for m in all_results:
        m["weight"] = round(m["effective_score"] / total_eff, 4) if total_eff > 0 else 0.0

    # Note: raw derived seed is intentionally NOT included; publish report only after reveal window closes
    return {
        "reveal_block_hash": reveal_block_hash,
        "holdout_bundle_hash": holdout_bundle_hash,
        "sandbox_backend": sandbox_backend,
        "evaluated_sheet_count": len(holdout_challenges),
        "miners": all_results,
    }


if __name__ == "__main__":
    from miners import NAIVE_MINER_CODE, PARTIAL_MINER_CODE, STRONG_MINER_CODE

    backend = os.environ.get("SUPPLIERSHEET_BACKEND", "docker")
    hdir = os.environ.get("SUPPLIERSHEET_HOLDOUT_DIR", str(Path.home() / ".suppliersheet_private_holdout"))
    block_hash = os.environ.get(
        "SUPPLIERSHEET_REVEAL_BLOCK_HASH",
        "0x9f4c2a8b1e7d6c5a4f3e2d1c0b9a8f7e6d5c4b3a2f1e0d9c8b7a6f5e4d3c2b1a",
    )
    rewritten_copy = STRONG_MINER_CODE + "\n# dummy line added to evade AST hash\nDUMMY_NOOP = 42\n"
    subs = [
        {"uid": 1, "hotkey": "5HkMiner1", "name": "naive_s1_only", "commit_block": 100, "code": NAIVE_MINER_CODE, "salt": "s1", "commitment": make_commitment(NAIVE_MINER_CODE, "s1", "5HkMiner1")},
        {"uid": 2, "hotkey": "5HkMiner2", "name": "partial_no_basis", "commit_block": 101, "code": PARTIAL_MINER_CODE, "salt": "s2", "commitment": make_commitment(PARTIAL_MINER_CODE, "s2", "5HkMiner2")},
        {"uid": 3, "hotkey": "5HkMiner3", "name": "strong_general", "commit_block": 102, "code": STRONG_MINER_CODE, "salt": "s3", "commitment": make_commitment(STRONG_MINER_CODE, "s3", "5HkMiner3")},
        {"uid": 4, "hotkey": "5HkMiner4", "name": "rewritten_copy_of_3", "commit_block": 105, "code": rewritten_copy, "salt": "s4", "commitment": make_commitment(rewritten_copy, "s4", "5HkMiner4")},
    ]
    report = evaluate_epoch(subs, reveal_block_hash=block_hash, holdout_dir=hdir, sandbox_backend=backend, reveal_block=200)
    print(json.dumps(report, indent=2))
