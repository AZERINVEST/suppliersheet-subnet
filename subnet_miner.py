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
    parser = argparse.ArgumentParser(description="SupplierSheet Miner Commit Helper")
    parser.add_argument("--converter-file", type=str, required=True, help="Path to miner Python converter file")
    parser.add_argument("--uid", type=int, required=True)
    parser.add_argument("--name", type=str, default="miner")
    parser.add_argument("--netuid", type=int, default=None, help="If set, commits hash on-chain to Bittensor testnet")
    parser.add_argument("--network", type=str, default="test")
    parser.add_argument("--wallet-name", type=str, default="suppliersheet_test")
    parser.add_argument("--wallet-hotkey", type=str, default="default")
    parser.add_argument("--out", type=str, default="miner_submission.json")
    args = parser.parse_args()

    code = Path(args.converter_file).read_text(encoding="utf-8")
    salt = secrets.token_hex(16)
    commitment = make_commitment(code, salt)
    commit_block = 1

    if args.netuid is not None:
        import bittensor as bt
        subtensor = bt.Subtensor(network=args.network)
        wallet = bt.Wallet(name=args.wallet_name, hotkey=args.wallet_hotkey)
        subtensor.commit(wallet=wallet, netuid=args.netuid, data=commitment)
        commit_block = subtensor.get_current_block()
        print(f"[Miner] Committed hash {commitment[:16]}... on {args.network} netuid={args.netuid} at block={commit_block}")

    submission = {
        "uid": args.uid,
        "name": args.name,
        "commit_block": commit_block,
        "code": code,
        "salt": salt,
        "commitment": commitment,
    }
    Path(args.out).write_text(json.dumps(submission, indent=2), encoding="utf-8")
    print(f"[Miner] Wrote submission to {args.out}")


if __name__ == "__main__":
    main()
