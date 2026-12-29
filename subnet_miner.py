#!/usr/bin/env python3
"""
SupplierSheet Bittensor Testnet Miner Commit-Reveal Helper.
Commits `sha256(code + "::" + salt)` on-chain via Bittensor `commit_reveal` / `set_commitment`
and writes the matching submission manifest for the reveal phase.
"""
from __future__ import annotations
import argparse
import json
import secrets
import sys
from pathlib import Path
from validator import make_commitment


def main():
    parser = argparse.ArgumentParser(description="SupplierSheet Miner Commit Helper (Bittensor SDK v11)")
    parser.add_argument("--converter-file", type=str, required=True, help="Path to miner Python converter file")
    parser.add_argument("--uid", type=int, required=True)
    parser.add_argument("--name", type=str, default="miner")
    parser.add_argument("--hotkey", type=str, default=None, help="Miner SS58 hotkey (auto-read from wallet when --netuid is set)")
    parser.add_argument("--artifact-url", type=str, default=None, help="Optional HTTPS URL where revealed artifact JSON is hosted")
    parser.add_argument("--netuid", type=int, default=None, help="If set, commits hash on-chain via Bittensor SDK v11")
    parser.add_argument("--network", type=str, default="test")
    parser.add_argument("--wallet-name", type=str, default="suppliersheet_test")
    parser.add_argument("--wallet-hotkey", type=str, default="default")
    parser.add_argument("--channel", type=int, default=0, help="Channel index for set_channel_commitment")
    parser.add_argument("--out", type=str, default="miner_submission.json")
    args = parser.parse_args()

    code = Path(args.converter_file).read_text(encoding="utf-8")
    salt = secrets.token_hex(16)
    hotkey = (args.hotkey or "").strip()
    commit_block = None

    if args.netuid is not None:
        import bittensor as bt
        subtensor = bt.Subtensor(network=args.network)
        wallet = bt.Wallet(name=args.wallet_name, hotkey=args.wallet_hotkey)
        if not hotkey:
            hotkey = str(wallet.hotkey.ss58_address)
        commitment = make_commitment(code, salt, hotkey)
        payload = f"{commitment}|{args.artifact_url.strip()}" if args.artifact_url else commitment
        subtensor.execute_tool(
            "set_channel_commitment",
            wallet=wallet,
            netuid=args.netuid,
            channel=args.channel,
            data=payload,
        )
        commit_block = int(subtensor.block)
        print(f"[Miner] Committed hash {commitment[:16]}... on {args.network} netuid={args.netuid} at block={commit_block}")
    else:
        if not hotkey:
            print("ERROR: --hotkey is required when --netuid is not set (commitments are hotkey-bound).", file=sys.stderr)
            sys.exit(2)
        commitment = make_commitment(code, salt, hotkey)

    submission = {
        "uid": args.uid,
        "hotkey": hotkey,
        "name": args.name,
        "commit_block": commit_block,
        "code": code,
        "salt": salt,
        "commitment": commitment,
    }
    if args.artifact_url:
        submission["artifact_url"] = args.artifact_url.strip()
    Path(args.out).write_text(json.dumps(submission, indent=2), encoding="utf-8")
    print(f"[Miner] Wrote submission to {args.out}")


if __name__ == "__main__":
    main()
