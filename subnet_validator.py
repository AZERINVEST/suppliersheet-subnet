#!/usr/bin/env python3
"""
SupplierSheet Bittensor Finney Testnet Validator Daemon & Runner (v5).
Features:
  - Continuous multi-epoch daemon mode (`--daemon --max-epochs N --poll-seconds S`): tracks
    `last_evaluated_reveal_block` across tempo boundaries so each epoch is evaluated once with
    its deterministic on-chain reveal block hash.
  - On-chain commitment verification (`--verify-onchain-commitments`): queries live Finney Testnet
    commitments via `subtensor.get_all_commitments(netuid)` / `get_commitment(netuid, uid)` and
    overrides each miner's expected commitment hash with the on-chain value (fail-closed if missing!).
  - Emits a zero-leak `demo_snapshot.json` (`--emit-demo-snapshot`) containing multi-epoch weight history,
    Finney Testnet `netuid 761` telemetry, Sandbox v5 digest info, and public before/after conversion diffs
    for our bespoke web UI.
"""
from __future__ import annotations
import argparse
import json
import os
import shutil
import subprocess
import sys
import time
import urllib.request
from pathlib import Path
from fixtures import DATA_DIR
from sandbox import MAX_CODE_BYTES, run_converter_in_sandbox
from validator import evaluate_epoch, load_private_holdout

MAX_ARTIFACT_BYTES = MAX_CODE_BYTES + 8_192  # 64 KB code + JSON envelope


def parse_commitment_payload(raw_data: str) -> tuple[str, str | None]:
    """
    Parses an on-chain commitment payload in either:
      - `<sha256_hex>`
      - `<sha256_hex>|<https_artifact_url>`
    Returns (commitment_hash, artifact_url_or_None).
    """
    s = str(raw_data or "").strip()
    if "|" in s:
        c_hash, url = s.split("|", 1)
        return c_hash.strip(), (url.strip() or None)
    return s, None


def read_onchain_commitments(subtensor, netuid: int, uids: list[int] | None = None) -> dict[int, dict]:
    """
    Reads live on-chain miner commitments AND on-chain commit_block + hotkey using Bittensor SDK v11
    (`subtensor.read("commitments", netuid=netuid)`). Fails loudly on RPC errors (never silently!).
    Returns {uid: {"commitment": str, "commit_block": int, "hotkey": str, "artifact_url": str | None}}.
    """
    if not hasattr(subtensor, "read"):
        raise RuntimeError(
            "Incompatible Bittensor SDK: expected v11 Subtensor.read('commitments', netuid=...)"
        )
    rows = subtensor.read("commitments", netuid=netuid)
    if rows is None:
        return {}

    uid_filter = set(uids) if uids is not None else None
    found: dict[int, dict] = {}
    for row in rows:
        # Support both dict rows and attribute-bearing objects from SDK v11
        get = row.get if isinstance(row, dict) else (lambda k, d=None: getattr(row, k, d))
        uid = get("uid")
        if not isinstance(uid, int) or isinstance(uid, bool):
            continue
        if uid_filter is not None and uid not in uid_filter:
            continue
        raw_content = get("commitment") or get("content") or ""
        block = get("block")
        hk = str(get("hotkey") or get("hotkey_ss58") or "").strip()
        c_hash, artifact_url = parse_commitment_payload(str(raw_content))
        if not c_hash or not isinstance(block, int) or block <= 0 or not hk:
            continue
        # Rows are newest-first; keep the earliest valid commit or latest revealed per UID
        prev = found.get(uid)
        if prev is None or block < prev["commit_block"]:
            found[uid] = {
                "commitment": c_hash,
                "commit_block": int(block),
                "hotkey": hk,
                "artifact_url": artifact_url,
            }
    return found


def fetch_revealed_artifact(url: str, timeout_s: float = 5.0) -> dict:
    """
    Decentralized miner-to-validator reveal transport: downloads a miner's revealed JSON artifact
    (`{"name": ..., "code": ..., "salt": ...}`) over HTTPS (or local file:// for localnet CI)
    with a hard bounded byte limit (`MAX_ARTIFACT_BYTES`) to prevent validator DoS.
    """
    if not isinstance(url, str) or not (url.startswith("https://") or url.startswith("file://")):
        raise ValueError(f"Refused non-HTTPS/file artifact URL: {url!r}")
    req = urllib.request.Request(url, headers={"User-Agent": "SupplierSheet-Validator/5.1"})
    with urllib.request.urlopen(req, timeout=timeout_s) as resp:
        data = resp.read(MAX_ARTIFACT_BYTES + 1)
    if len(data) > MAX_ARTIFACT_BYTES:
        raise ValueError(f"Artifact exceeds {MAX_ARTIFACT_BYTES} byte limit")
    parsed = json.loads(data.decode("utf-8"))
    if not isinstance(parsed, dict):
        raise ValueError("Revealed artifact must be a JSON object")
    return parsed


def build_submissions_from_onchain(onchain_map: dict[int, dict]) -> list[dict]:
    """
    Builds validator submissions purely from on-chain commitments + fetched revealed artifacts
    (zero reliance on any local `--submissions` file!).
    """
    subs: list[dict] = []
    for uid in sorted(onchain_map.keys()):
        rec = onchain_map[uid]
        url = rec.get("artifact_url")
        if not url:
            subs.append({
                "uid": uid,
                "hotkey": rec["hotkey"],
                "name": f"uid_{uid}",
                "commit_block": rec["commit_block"],
                "commitment": rec["commitment"],
                "code": "",
                "salt": "",
                "onchain_commitment_verified": True,
            })
            continue
        try:
            art = fetch_revealed_artifact(url)
            subs.append({
                "uid": uid,
                "hotkey": rec["hotkey"],
                "name": str(art.get("name") or f"uid_{uid}"),
                "commit_block": rec["commit_block"],
                "commitment": rec["commitment"],
                "code": art.get("code", ""),
                "salt": art.get("salt", ""),
                "artifact_url": url,
                "onchain_commitment_verified": True,
            })
        except Exception:
            subs.append({
                "uid": uid,
                "hotkey": rec["hotkey"],
                "name": f"uid_{uid}",
                "commit_block": rec["commit_block"],
                "commitment": rec["commitment"],
                "code": "",
                "salt": "",
                "artifact_url": url,
                "onchain_commitment_verified": True,
            })
    return subs


def apply_onchain_commitments(subs: list[dict], onchain_map: dict[int, dict]) -> list[dict]:
    """
    Fail-closed overlay: replaces EACH submission's `commitment`, `commit_block`, AND `hotkey`
    strictly with live on-chain state (never trusting miner-supplied commit_block or hotkey!).
    """
    out = []
    for sub in subs:
        s = dict(sub)
        uid = s.get("uid")
        if isinstance(uid, int) and uid in onchain_map:
            rec = onchain_map[uid]
            s["commitment"] = rec["commitment"]
            s["commit_block"] = rec["commit_block"]
            s["hotkey"] = rec["hotkey"]
            if rec.get("artifact_url"):
                s["artifact_url"] = rec["artifact_url"]
            s["onchain_commitment_verified"] = True
        else:
            s["commitment"] = "MISSING_ONCHAIN_COMMITMENT"
            s["commit_block"] = -1
            s["hotkey"] = ""
            s["onchain_commitment_verified"] = False
        out.append(s)
    return out


def build_demo_snapshot(
    netuid: int,
    network: str,
    epoch_history: list[dict],
    subs: list[dict],
    sandbox_backend: str,
) -> dict:
    """
    Builds a zero-leak JSON snapshot for the web demo (uses ONLY public sample sheets from `data/`,
    NEVER leaks private holdout rows or raw epoch seeds!).
    """
    public_samples = []
    gt_path = DATA_DIR / "ground_truth.json"
    if gt_path.exists():
        public_gt = json.loads(gt_path.read_text(encoding="utf-8"))
        # Pick top-weighted miner code from latest epoch to generate live before/after conversion on public samples
        latest_miners = epoch_history[-1]["report"]["miners"] if epoch_history else []
        top_uid = max(latest_miners, key=lambda m: m.get("weight", 0.0))["uid"] if latest_miners else None
        top_code = next((s["code"] for s in subs if s.get("uid") == top_uid), None)
        for fname, gt_rows in public_gt.items():
            fp = DATA_DIR / fname
            if not fp.exists():
                continue
            raw_text = fp.read_text(encoding="utf-8")
            converted = []
            if top_code:
                res = run_converter_in_sandbox(top_code, raw_text, backend=sandbox_backend)
                if res.get("ok"):
                    converted = res["rows"]
            public_samples.append({
                "file": fname,
                "raw_preview": raw_text,
                "converted_rows": converted,
                "ground_truth_count": len(gt_rows),
            })

    return {
        "schema_version": "suppliersheet.demo.v5",
        "netuid": netuid,
        "network": network,
        "sandbox_backend": sandbox_backend,
        "epochs_completed": len(epoch_history),
        "epoch_history": epoch_history,
        "public_before_after": public_samples,
    }


def _set_weights_btcli(netuid: int, network: str, wallet_name: str, wallet_hotkey: str, uids: list[int], weights: list[float]):
    btcli_bin = shutil.which("btcli") or str(Path(sys.executable).parent / "btcli")
    cmd = [
        btcli_bin, "weights", "set",
        "--netuid", str(netuid),
        "--uids", ",".join(str(u) for u in uids),
        "--weights", ",".join(f"{w:.6f}" for w in weights),
        "--wallet", wallet_name,
        "--wallet-hotkey", wallet_hotkey,
        "--network", network,
        "--yes", "--json",
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
    print(f"[SupplierSheet] btcli weights set exit={proc.returncode}\n{proc.stdout}\n{proc.stderr}")
    if proc.returncode != 0:
        sys.exit(proc.returncode)


def main():
    parser = argparse.ArgumentParser(description="SupplierSheet Bittensor Testnet Validator Daemon (v5)")
    parser.add_argument("--netuid", type=int, required=True)
    parser.add_argument("--network", type=str, default="test")
    parser.add_argument("--wallet-name", type=str, default="suppliersheet_test")
    parser.add_argument("--wallet-hotkey", type=str, default="default")
    parser.add_argument("--submissions", type=str, default=None, help="Optional local manifest JSON; if omitted with --verify-onchain-commitments, artifacts are fetched from on-chain commitment URLs")
    parser.add_argument("--holdout-dir", type=str, default=os.environ.get("SUPPLIERSHEET_HOLDOUT_DIR", str(Path.home() / ".suppliersheet_private_holdout_v5")))
    parser.add_argument("--expected-holdout-hash", type=str, required=True)
    parser.add_argument("--epoch-reveal-block", type=int, default=None)
    parser.add_argument("--epoch-tempo", type=int, default=360)
    parser.add_argument("--backend", type=str, default="docker", choices=["docker", "local_dev"])
    parser.add_argument("--verify-onchain-commitments", action="store_true", help="Read & enforce live on-chain miner commitments from subtensor")
    parser.add_argument("--daemon", action="store_true", help="Run continuously across multiple epochs")
    parser.add_argument("--max-epochs", type=int, default=1, help="Max epochs in --daemon mode (0 = unlimited)")
    parser.add_argument("--poll-seconds", type=int, default=30, help="Block polling interval in --daemon mode")
    parser.add_argument("--emit-demo-snapshot", type=str, default=None, help="Optional path to write zero-leak demo_snapshot.json")
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args()

    if args.backend == "local_dev":
        if not (args.dry_run and os.environ.get("SUPPLIERSHEET_ALLOW_UNSAFE_LOCAL_DEV") == "1"):
            print(
                "ERROR: --backend local_dev executes untrusted miner code on the host and is REFUSED "
                "unless both --dry-run and SUPPLIERSHEET_ALLOW_UNSAFE_LOCAL_DEV=1 are set.",
                file=sys.stderr,
            )
            sys.exit(2)

    if not args.submissions and not args.verify_onchain_commitments:
        print("ERROR: Provide --submissions <file> or --verify-onchain-commitments.", file=sys.stderr)
        sys.exit(2)

    try:
        import bittensor as bt
    except ImportError:
        print("ERROR: bittensor SDK not installed in this Python environment.", file=sys.stderr)
        sys.exit(2)

    subtensor = bt.Subtensor(network=args.network)
    _, bundle_hash = load_private_holdout(args.holdout_dir, expected_bundle_hash=args.expected_holdout_hash)
    print(f"[SupplierSheet v5] Holdout verified | sha256={bundle_hash[:16]}...")

    last_reveal_block = None
    epoch_history = []
    epochs_done = 0
    max_epochs = args.max_epochs if args.daemon else 1

    while True:
        current_block = subtensor.block
        tempo = max(1, args.epoch_tempo)
        reveal_block = args.epoch_reveal_block if (args.epoch_reveal_block is not None and not args.daemon) else max(1, (current_block // tempo) * tempo)

        if last_reveal_block is not None and reveal_block <= last_reveal_block:
            time.sleep(max(1, args.poll_seconds))
            continue

        reveal_block_hash = subtensor.block_info(reveal_block).hash
        print(f"[SupplierSheet v5] Epoch #{epochs_done + 1} | netuid={args.netuid} | block={current_block} | reveal_block={reveal_block} | hash={reveal_block_hash}")

        if args.submissions:
            subs = json.loads(Path(args.submissions).read_text(encoding="utf-8"))
            if args.verify_onchain_commitments:
                uid_list = [s["uid"] for s in subs if isinstance(s.get("uid"), int)]
                onchain_map = read_onchain_commitments(subtensor, args.netuid, uid_list)
                print(f"[SupplierSheet v5] On-chain commitments read for {len(onchain_map)}/{len(uid_list)} UIDs")
                subs = apply_onchain_commitments(subs, onchain_map)
        else:
            onchain_map = read_onchain_commitments(subtensor, args.netuid)
            print(f"[SupplierSheet v5] On-chain commitments fetched for {len(onchain_map)} UIDs")
            subs = build_submissions_from_onchain(onchain_map)

        report = evaluate_epoch(
            subs,
            reveal_block_hash=reveal_block_hash,
            holdout_dir=args.holdout_dir,
            expected_holdout_hash=args.expected_holdout_hash,
            sandbox_backend=args.backend,
            reveal_block=reveal_block,
        )

        uids = [m["uid"] for m in report["miners"] if isinstance(m.get("uid"), int) and m["weight"] > 0]
        weights = [m["weight"] for m in report["miners"] if isinstance(m.get("uid"), int) and m["weight"] > 0]
        epoch_entry = {
            "epoch_index": epochs_done + 1,
            "current_block": current_block,
            "reveal_block": reveal_block,
            "uids": uids,
            "weights": weights,
            "report": report,
        }
        epoch_history.append(epoch_entry)
        print(json.dumps(epoch_entry, indent=2))

        if args.emit_demo_snapshot:
            snap = build_demo_snapshot(args.netuid, args.network, epoch_history, subs, args.backend)
            Path(args.emit_demo_snapshot).write_text(json.dumps(snap, indent=2), encoding="utf-8")
            print(f"[SupplierSheet v5] Wrote demo snapshot -> {args.emit_demo_snapshot}")

        if not args.dry_run and uids:
            _set_weights_btcli(args.netuid, args.network, args.wallet_name, args.wallet_hotkey, uids, weights)

        last_reveal_block = reveal_block
        epochs_done += 1
        if max_epochs > 0 and epochs_done >= max_epochs:
            break
        time.sleep(max(1, args.poll_seconds))


if __name__ == "__main__":
    main()
