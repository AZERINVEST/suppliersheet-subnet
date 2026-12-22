#!/usr/bin/env python3
"""
SupplierSheet Bittensor Finney Testnet Validator Runner.
Connects to Bittensor subtensor (`--network test`), reads the deterministic epoch-boundary
on-chain reveal block hash (`--epoch-reveal-block` or aligned to `--epoch-tempo`, default 360),
verifies the external private holdout bundle against a mandatory pinned `--expected-holdout-hash`
(fail-closed), evaluates miner converters inside the pinned Docker sandbox, and submits normalized
weights via `btcli weights set`.

Usage:
  SUPPLIERSHEET_HOLDOUT_DIR=$HOME/.suppliersheet_private_holdout \\
  python3 subnet_validator.py \\
    --netuid 761 \\
    --network test \\
    --wallet-name suppliersheet_test \\
    --wallet-hotkey default \\
    --submissions submissions_live_761.json \\
    --expected-holdout-hash <SHA256_HEX> \\
    [--epoch-reveal-block <BLOCK>] \\
    [--dry-run]
"""
from __future__ import annotations
import argparse
import json
import os
import sys
from pathlib import Path
from validator import evaluate_epoch, load_private_holdout


def main():
    parser = argparse.ArgumentParser(description="SupplierSheet Bittensor Testnet Validator")
    parser.add_argument("--netuid", type=int, required=True, help="Bittensor subnet netuid")
    parser.add_argument("--network", type=str, default="test", help="Bittensor network (default: test)")
    parser.add_argument("--wallet-name", type=str, default="suppliersheet_test")
    parser.add_argument("--wallet-hotkey", type=str, default="default")
    parser.add_argument("--submissions", type=str, required=True, help="JSON file of committed miner submissions")
    parser.add_argument("--holdout-dir", type=str, default=os.environ.get("SUPPLIERSHEET_HOLDOUT_DIR", str(Path.home() / ".suppliersheet_private_holdout")))
    parser.add_argument("--expected-holdout-hash", type=str, required=True, help="Mandatory pinned SHA-256 holdout bundle hash (fail-closed)")
    parser.add_argument("--epoch-reveal-block", type=int, default=None, help="Explicit shared on-chain reveal block (defaults to floor(current_block / epoch_tempo) * epoch_tempo)")
    parser.add_argument("--epoch-tempo", type=int, default=360, help="Subnet tempo in blocks for deterministic epoch-boundary alignment (default: 360)")
    parser.add_argument("--backend", type=str, default="docker", choices=["docker", "local_dev"])
    parser.add_argument("--dry-run", action="store_true", help="Evaluate and print weights without sending btcli weights set")
    args = parser.parse_args()

    try:
        import bittensor as bt
    except ImportError:
        print("ERROR: bittensor SDK not installed in this Python environment.", file=sys.stderr)
        sys.exit(2)

    subtensor = bt.Subtensor(network=args.network)
    current_block = subtensor.block
    if args.epoch_reveal_block is not None:
        reveal_block = args.epoch_reveal_block
    else:
        tempo = max(1, args.epoch_tempo)
        reveal_block = max(1, (current_block // tempo) * tempo)
    reveal_block_hash = subtensor.block_info(reveal_block).hash
    print(f"[SupplierSheet] Connected to {args.network} ({subtensor.endpoint}) | netuid={args.netuid} | block={current_block} | reveal_block={reveal_block} | reveal_hash={reveal_block_hash}")

    _, bundle_hash = load_private_holdout(args.holdout_dir, expected_bundle_hash=args.expected_holdout_hash)
    print(f"[SupplierSheet] Private holdout verified against pinned hash | sha256={bundle_hash[:16]}...")

    subs = json.loads(Path(args.submissions).read_text(encoding="utf-8"))
    report = evaluate_epoch(
        subs,
        reveal_block_hash=reveal_block_hash,
        holdout_dir=args.holdout_dir,
        expected_holdout_hash=args.expected_holdout_hash,
        sandbox_backend=args.backend,
    )

    uids = [m["uid"] for m in report["miners"] if isinstance(m.get("uid"), int) and m["weight"] > 0]
    weights = [m["weight"] for m in report["miners"] if isinstance(m.get("uid"), int) and m["weight"] > 0]
    print(json.dumps({"reveal_block": reveal_block, "uids": uids, "weights": weights, "report": report}, indent=2))

    if args.dry_run:
        print("[SupplierSheet] --dry-run enabled: skipping on-chain set_weights.")
        return

    if not uids:
        print("[SupplierSheet] No non-zero weights to set.")
        return

    import shutil
    import subprocess
    btcli_bin = shutil.which("btcli") or str(Path(sys.executable).parent / "btcli")
    cmd = [
        btcli_bin, "weights", "set",
        "--netuid", str(args.netuid),
        "--uids", ",".join(str(u) for u in uids),
        "--weights", ",".join(f"{w:.6f}" for w in weights),
        "--wallet", args.wallet_name,
        "--wallet-hotkey", args.wallet_hotkey,
        "--network", args.network,
        "--yes", "--json",
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
    print(f"[SupplierSheet] btcli weights set exit={proc.returncode}\n{proc.stdout}\n{proc.stderr}")
    if proc.returncode != 0:
        sys.exit(proc.returncode)


if __name__ == "__main__":
    main()
