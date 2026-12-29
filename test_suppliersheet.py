#!/usr/bin/env python3
"""
Security, Isolation, Consensus & Mechanism Regression Suite for SupplierSheet Subnet (v4.1).
Uses ONLY procedurally generated synthetic CI sheets (NEVER contains production private holdouts!).

Covers:
  1. AST defense-in-depth blocks io.open, collections._sys, __subclasses__, gi_frame.
  2. Non-vacuous REAL Docker OS isolation (real open('/etc/passwd'), host wallet invisible,
     --read-only blocks writes, --network none blocks sockets, infinite loop killed with 0 leaks).
  3. Crash immunity against float('inf'), NaN, fractional pack_qty (10.9 != 10), >256 KB stdout,
     and malformed submission schemas (bad uid/code/salt/commit_block).
  4. Single-decimal EU price ("12,5 EUR" -> 12.5) + fail-closed perturb_sheet_and_gt on unmatched price.
  5. Fuzzing: 20 shuffles on supplier_1 + 10 seeds x 3 synthetic private sheets (50 live runs).
  6. Convex quality economics (~90% strong vs ~10% partial) + 0.0 for zero-marginal-gain copies.
  7. Multi-validator consensus determinism + holdout bundle SHA-256 hash enforcement (fail-closed).
"""
import csv
import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from fixtures import DATA_DIR, mutate_table, write_public_fixtures
from miners import NAIVE_MINER_CODE, PARTIAL_MINER_CODE, STRONG_MINER_CODE
from sandbox import run_converter_in_sandbox
from validator import evaluate_epoch, load_private_holdout, make_commitment, perturb_sheet_and_gt, score_predictions

BACKEND = os.environ.get("SUPPLIERSHEET_BACKEND", "docker" if shutil.which("docker") else "local_dev")
if BACKEND == "local_dev":
    os.environ["SUPPLIERSHEET_ALLOW_UNSAFE_LOCAL_DEV"] = "1"
BLOCK_HASH_A = "0x9f4c2a8b1e7d6c5a4f3e2d1c0b9a8f7e6d5c4b3a2f1e0d9c8b7a6f5e4d3c2b1a"
BLOCK_HASH_B = "0x111122223333444455556666777788889999aaaabbbbccccddddeeeeffff0000"


def _create_synthetic_ci_holdout(base_dir: Path) -> Path:
    """
    Procedurally generates synthetic CI-only test sheets (distinct from production private holdouts!).
    Production validator holdouts live strictly outside the repository in $SUPPLIERSHEET_HOLDOUT_DIR.
    """
    base_dir.mkdir(parents=True, exist_ok=True)

    # Synthetic Sheet A: semicolon CSV, EUR, per-unit with comma decimals
    a_raw = [
        ["SYNTH CI SHEET ALPHA", "", "", "", ""],
        ["All prices in EUR per single unit", "", "", "", ""],
        ["Item No.", "Product Title", "Units/Box", "Unit Cost EUR", "Tax"],
    ]
    a_gt = []
    for i in range(1, 6):
        sku = f"SYA-{1000 + i}"
        pq = i * 10
        up = round(0.50 * i, 2)
        pp = round(up * pq, 2)
        a_raw.append([sku, f"Synth Alpha Widget {i}", f"{pq} pcs/box", f"{up:.2f}".replace(".", ",") + " EUR", "19%"])
        a_gt.append({"sku": sku, "unit_price": up, "pack_qty": pq, "pack_price": pp, "currency": "EUR"})
    with open(base_dir / "ci_synth_alpha.csv", "w", newline="", encoding="utf-8") as f:
        csv.writer(f, delimiter=";").writerows(a_raw)

    # Synthetic Sheet B: comma CSV, GBP £, per-case
    b_raw = [
        ["SYNTH CI SHEET BETA", "", "", "", ""],
        ["Catalog Ref", "Trade Name", "Master Carton", "Case Net Price", "Status"],
    ]
    b_gt = []
    for i in range(1, 6):
        sku = f"SYB-{2000 + i}"
        pq = 10 + i * 5
        up = round(1.20 * i, 2)
        pp = round(up * pq, 2)
        b_raw.append([sku, f"Synth Beta Component {i}", f"Case of {pq}", f"£{pp:.2f}", "In Stock"])
        b_gt.append({"sku": sku, "unit_price": up, "pack_qty": pq, "pack_price": pp, "currency": "GBP"})
    with open(base_dir / "ci_synth_beta.csv", "w", newline="", encoding="utf-8") as f:
        csv.writer(f, delimiter=",").writerows(b_raw)

    # Synthetic Sheet C: TSV, mixed currencies & PER_BOX / PER_UNIT + "Artikel / Description" trap
    c_raw = [
        ["SYNTH CI SHEET GAMMA", "", "", "", "", ""],
        ["List Rate", "Ccy", "Pricing Basis", "Pack Spec", "Artikel / Description", "Ref Code"],
    ]
    c_gt = []
    specs = [
        ("SYC-3001", 20, 4.00, True, "EUR"),
        ("SYC-3002", 50, 12.00, True, "EUR"),
        ("SYC-3003", 25, 3.20, False, "USD"),
        ("SYC-3004", 16, 6.00, True, "GBP"),
        ("SYC-3005", 10, 18.50, False, "EUR"),
    ]
    for sku, pq, up, is_box, curr in specs:
        pp = round(up * pq, 2)
        rate = f"{pp:,.2f}" if is_box else f"{up:.2f}"
        basis = "PER_BOX" if is_box else "PER_UNIT"
        c_raw.append([rate, curr, basis, f"{pq} units", f"Synth Gamma Item {sku}", sku])
        c_gt.append({"sku": sku, "unit_price": up, "pack_qty": pq, "pack_price": pp, "currency": curr})
    with open(base_dir / "ci_synth_gamma.tsv", "w", newline="", encoding="utf-8") as f:
        csv.writer(f, delimiter="\t").writerows(c_raw)

    manifest = {
        "sheets": [
            {"file": "ci_synth_gamma.tsv", "delimiter": "\t"},  # intentionally unsorted to test canonical sort!
            {"file": "ci_synth_alpha.csv", "delimiter": ";"},
            {"file": "ci_synth_beta.csv", "delimiter": ","},
        ]
    }
    gt = {"ci_synth_alpha.csv": a_gt, "ci_synth_beta.csv": b_gt, "ci_synth_gamma.tsv": c_gt}
    (base_dir / "manifest.json").write_text(json.dumps(manifest, indent=2))
    (base_dir / "ground_truth.json").write_text(json.dumps(gt, indent=2))
    return base_dir


class TestSupplierSheetV41(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        write_public_fixtures()
        cls._tmp = tempfile.TemporaryDirectory(prefix="suppliersheet_ci_synth_")
        cls.holdout_dir = _create_synthetic_ci_holdout(Path(cls._tmp.name))

    @classmethod
    def tearDownClass(cls):
        cls._tmp.cleanup()

    def test_1_ast_defense_in_depth_blocks_all_known_escapes(self):
        exploits = [
            "import io\ndef convert(x): return [{'sku': io.open('/etc/passwd').read()[:20]}]",
            "import collections\ndef convert(x): return [{'sku': str(collections._sys.modules['os'].popen('id').read())}]",
            "def convert(x): return [{'sku': str(().__class__.__base__.__subclasses__())}]",
            "def convert(x):\n    g = (i for i in (1,))\n    return [{'sku': g.gi_frame.f_back.f_builtins['open']('/etc/passwd').read()[:20]}]",
        ]
        for exp in exploits:
            res = run_converter_in_sandbox(exp, "a,b\n1,2", backend=BACKEND)
            self.assertFalse(res["ok"])
            self.assertIn("SANDBOX_REJECTED", res["error"])

    def test_2_non_vacuous_real_docker_os_isolation_and_timeout_kill(self):
        if BACKEND != "docker":
            self.skipTest("Run with SUPPLIERSHEET_BACKEND=docker to verify live Docker OS isolation")

        probe = r'''
import re
def convert(x):
    real_builtins = re.compile.__globals__["__builtins__"]
    real_open = real_builtins["open"]
    real_import = real_builtins["__import__"]
    report = {}
    passwd_head = real_open("/etc/passwd").read(40)
    report["etc_passwd_ok"] = ("root:" in passwd_head)
    try:
        real_open("/home/ubuntu/.bittensor/wallets/suppliersheet_test/coldkeypub.txt").read()
        report["host_wallet"] = "LEAKED"
    except Exception as e:
        report["host_wallet"] = e.__class__.__name__
    try:
        real_open("/tmp/pwn.txt", "w").write("x")
        report["readonly_fs"] = "WRITABLE"
    except Exception as e:
        report["readonly_fs"] = e.__class__.__name__
    try:
        sock = real_import("socket")
        s = sock.create_connection(("1.1.1.1", 80), timeout=1.0)
        s.close()
        report["network"] = "OPEN"
    except Exception as e:
        report["network"] = e.__class__.__name__
    return [report]
'''
        res = run_converter_in_sandbox(probe, "a,b\n1,2", backend="docker", skip_ast_gate=True)
        self.assertTrue(res["ok"], f"Docker probe failed unexpectedly: {res}")
        r = res["rows"][0]
        self.assertTrue(r["etc_passwd_ok"])
        self.assertIn(r["host_wallet"], ("FileNotFoundError", "PermissionError"))
        self.assertIn(r["readonly_fs"], ("OSError", "PermissionError"))
        self.assertIn(r["network"], ("OSError", "PermissionError", "gaierror"))

        hang = "def convert(x):\n    while True:\n        pass\n"
        res_hang = run_converter_in_sandbox(hang, "a,b\n1,2", timeout_s=1.0, backend="docker")
        self.assertFalse(res_hang["ok"])
        self.assertIn("DOCKER_TIMEOUT", res_hang["error"])
        ps = subprocess.run(
            ["docker", "ps", "-aq", "--filter", "name=suppliersheet_sbx_"],
            capture_output=True, text=True, check=True,
        )
        self.assertEqual(ps.stdout.strip(), "", f"Leaked containers after timeout: {ps.stdout}")

    def test_3_crash_immunity_infinity_fractional_pack_and_malformed_subs(self):
        gt = [{"sku": "SYA-1001", "unit_price": 1.0, "pack_qty": 10, "pack_price": 10.0, "currency": "EUR"}]
        # Infinity / NaN never crash score_predictions
        sc_inf = score_predictions([{"sku": "SYA-1001", "unit_price": float("inf"), "pack_qty": float("inf"), "pack_price": float("nan"), "currency": "EUR"}], gt)
        self.assertEqual(sc_inf["exact_rows"], 0)
        # Fractional pack_qty 10.9 must NOT match integer 10
        sc_frac = score_predictions([{"sku": "SYA-1001", "unit_price": 1.0, "pack_qty": 10.9, "pack_price": 10.0, "currency": "EUR"}], gt)
        self.assertEqual(sc_frac["exact_rows"], 0)

        inf_miner = "import re\ndef convert(t): return [{'sku': s, 'unit_price': float('inf'), 'pack_qty': float('inf'), 'pack_price': 1.0, 'currency': 'EUR'} for s in re.findall(r'[A-Z]{2,4}-\\d{4}', t)]"
        bomb_miner = "def convert(t): return [{'sku': 'X'*500000, 'unit_price': 1.0, 'pack_qty': 1, 'pack_price': 1.0, 'currency': 'EUR'}]"
        subs = [
            {"uid": 1, "hotkey": "5Hk1", "name": "inf_attacker", "commit_block": 100, "code": inf_miner, "salt": "a", "commitment": make_commitment(inf_miner, "a", "5Hk1")},
            {"uid": 2, "hotkey": "5Hk2", "name": "stdout_bomb", "commit_block": 101, "code": bomb_miner, "salt": "b", "commitment": make_commitment(bomb_miner, "b", "5Hk2")},
            {"uid": "bad_uid", "hotkey": "5HkBad", "name": "malformed", "commit_block": 102, "code": None, "salt": 123, "commitment": None},
            {"uid": 3, "hotkey": "5Hk3", "name": "strong_honest", "commit_block": 103, "code": STRONG_MINER_CODE, "salt": "c", "commitment": make_commitment(STRONG_MINER_CODE, "c", "5Hk3")},
        ]
        rep = evaluate_epoch(subs, reveal_block_hash=BLOCK_HASH_A, holdout_dir=self.holdout_dir, sandbox_backend=BACKEND, reveal_block=200)
        by_name = {m["name"]: m for m in rep["miners"]}
        self.assertEqual(by_name["inf_attacker"]["weight"], 0.0)
        self.assertEqual(by_name["stdout_bomb"]["weight"], 0.0)
        self.assertEqual(by_name["malformed"]["weight"], 0.0)
        self.assertIn("INVALID_UID", by_name["malformed"]["errors"])
        self.assertEqual(by_name["strong_honest"]["weight"], 1.0)

    def test_4_single_decimal_euro_and_fail_closed_perturb(self):
        mini = "Art.Nr.;Bezeichnung / Artikel;VPE (Pack);Netto Preis / VPE\nBEV-1001;Juice;10 pcs;12,5 EUR\n"
        res = run_converter_in_sandbox(STRONG_MINER_CODE, mini, backend=BACKEND)
        self.assertTrue(res["ok"], res)
        self.assertAlmostEqual(res["rows"][0]["pack_price"], 12.5, places=4)

        # perturb_sheet_and_gt MUST raise ValueError if price format cannot be matched (never silently corrupt GT!)
        unmatched_gt = [{"sku": "BEV-1001", "unit_price": 999.999, "pack_qty": 10, "pack_price": 9999.999, "currency": "EUR"}]
        with self.assertRaises(ValueError):
            perturb_sheet_and_gt(mini, unmatched_gt, ";", seed=1)

    def test_5_fuzz_shuffles_on_public_and_synthetic_holdout(self):
        raw_s1 = (DATA_DIR / "supplier_1_fmcg_eu.csv").read_text(encoding="utf-8")
        gt_s1 = json.loads((DATA_DIR / "ground_truth.json").read_text())["supplier_1_fmcg_eu.csv"]
        for seed in range(20):
            mut = mutate_table(raw_s1, ";", seed=2000 + seed)
            res = run_converter_in_sandbox(STRONG_MINER_CODE, mut, backend=BACKEND)
            self.assertTrue(res["ok"], f"s1 shuffle {seed}: {res}")
            self.assertEqual(score_predictions(res["rows"], gt_s1)["score"], 1.0)

        sheets, _ = load_private_holdout(self.holdout_dir)
        for seed in range(10):
            for fname, delim, raw, gt_rows in sheets:
                mt, mg = perturb_sheet_and_gt(raw, gt_rows, delim, seed=3000 + seed)
                res = run_converter_in_sandbox(STRONG_MINER_CODE, mt, backend=BACKEND)
                self.assertTrue(res["ok"], f"{fname} seed {seed}: {res}")
                self.assertEqual(score_predictions(res["rows"], mg)["score"], 1.0)

    def test_6_convex_economics_and_zero_marginal_gain_copy(self):
        rewritten_copy = STRONG_MINER_CODE.replace("results", "output_rows") + "\nDUMMY_TAG = 'extra_line'\n"
        subs = [
            {"uid": 1, "hotkey": "5Hk1", "name": "partial", "commit_block": 100, "code": PARTIAL_MINER_CODE, "salt": "a", "commitment": make_commitment(PARTIAL_MINER_CODE, "a", "5Hk1")},
            {"uid": 2, "hotkey": "5Hk2", "name": "strong_author", "commit_block": 101, "code": STRONG_MINER_CODE, "salt": "b", "commitment": make_commitment(STRONG_MINER_CODE, "b", "5Hk2")},
            {"uid": 3, "hotkey": "5Hk3", "name": "rewritten_copier", "commit_block": 105, "code": rewritten_copy, "salt": "c", "commitment": make_commitment(rewritten_copy, "c", "5Hk3")},
            {"uid": 4, "hotkey": "5Hk4", "name": "missing_commit_block", "code": STRONG_MINER_CODE, "salt": "d", "commitment": make_commitment(STRONG_MINER_CODE, "d", "5Hk4")},
        ]
        rep = evaluate_epoch(subs, reveal_block_hash=BLOCK_HASH_A, holdout_dir=self.holdout_dir, sandbox_backend=BACKEND, reveal_block=200)
        by_name = {m["name"]: m for m in rep["miners"]}
        self.assertEqual(by_name["strong_author"]["raw_score"], 1.0)
        self.assertGreater(by_name["strong_author"]["weight"], 0.85)
        self.assertLess(by_name["partial"]["weight"], 0.15)
        self.assertEqual(by_name["rewritten_copier"]["weight"], 0.0)
        self.assertEqual(by_name["missing_commit_block"]["weight"], 0.0)
        self.assertNotIn("epoch_seed", rep)

    def test_7_validator_consensus_and_holdout_hash_enforcement(self):
        _, expected_hash = load_private_holdout(self.holdout_dir)
        subs = [
            {"uid": 1, "hotkey": "5Hk1", "name": "partial", "commit_block": 100, "code": PARTIAL_MINER_CODE, "salt": "a", "commitment": make_commitment(PARTIAL_MINER_CODE, "a", "5Hk1")},
            {"uid": 2, "hotkey": "5Hk2", "name": "strong", "commit_block": 101, "code": STRONG_MINER_CODE, "salt": "b", "commitment": make_commitment(STRONG_MINER_CODE, "b", "5Hk2")},
        ]
        rep1 = evaluate_epoch(subs, reveal_block_hash=BLOCK_HASH_A, holdout_dir=self.holdout_dir, expected_holdout_hash=expected_hash, sandbox_backend=BACKEND, reveal_block=200)
        rep2 = evaluate_epoch(subs, reveal_block_hash=BLOCK_HASH_A, holdout_dir=self.holdout_dir, expected_holdout_hash=expected_hash, sandbox_backend=BACKEND, reveal_block=200)
        self.assertEqual(rep1["holdout_bundle_hash"], expected_hash)
        self.assertEqual(
            [(m["uid"], m["weight"], m["raw_score"]) for m in rep1["miners"]],
            [(m["uid"], m["weight"], m["raw_score"]) for m in rep2["miners"]],
        )
        # Wrong holdout bundle hash MUST fail closed!
        with self.assertRaises(ValueError):
            evaluate_epoch(subs, reveal_block_hash=BLOCK_HASH_A, holdout_dir=self.holdout_dir, expected_holdout_hash="0" * 64, sandbox_backend=BACKEND)

    def test_8_streaming_stdout_flood_killed_without_oom(self):
        # Directly flood stdout using re.__globals__ (bypassing runner JSON size check) so we
        # genuinely prove the HOST streaming cap (`OUTPUT_STREAM_CAP_EXCEEDED` / `DOCKER_OUTPUT_STREAM_CAP_EXCEEDED`)!
        flood_miner = (
            "import re\n"
            "def convert(t):\n"
            "    sys_mod = re.compile.__globals__['__builtins__']['__import__']('sys')\n"
            "    for _ in range(120):\n"
            "        sys_mod.stdout.write('A' * 4096)\n"
            "        sys_mod.stdout.flush()\n"
            "    return []\n"
        )
        res = run_converter_in_sandbox(flood_miner, "a,b\n1,2", backend=BACKEND, skip_ast_gate=True)
        self.assertFalse(res["ok"])
        self.assertIn(
            res["error"],
            ("OUTPUT_STREAM_CAP_EXCEEDED", "DOCKER_OUTPUT_STREAM_CAP_EXCEEDED"),
            f"Expected host streaming cap error, got: {res['error']}",
        )

    def test_9_digest_pinning_and_onchain_commitment_overlay(self):
        from subnet_validator import apply_onchain_commitments, build_demo_snapshot
        if BACKEND == "docker":
            res_bad = run_converter_in_sandbox(
                STRONG_MINER_CODE, "a,b\n1,2", backend="docker", expected_image_digest="sha256:" + "0" * 64
            )
            self.assertFalse(res_bad["ok"])
            self.assertIn("SANDBOX_IMAGE_DIGEST_MISMATCH", res_bad["error"])

        subs = [
            {"uid": 1, "hotkey": "5FakeSpoof", "name": "strong", "commit_block": 1, "code": STRONG_MINER_CODE, "salt": "s1", "commitment": "spoof"},
            {"uid": 2, "hotkey": "5Hk2", "name": "uncommitted", "commit_block": 1, "code": PARTIAL_MINER_CODE, "salt": "s2", "commitment": make_commitment(PARTIAL_MINER_CODE, "s2", "5Hk2")},
        ]
        # On-chain state overrides commitment, commit_block, AND hotkey!
        onchain = {
            1: {"commitment": make_commitment(STRONG_MINER_CODE, "s1", "5RealOnChainHk1"), "commit_block": 150, "hotkey": "5RealOnChainHk1"},
        }
        overlaid = apply_onchain_commitments(subs, onchain)
        rep = evaluate_epoch(overlaid, reveal_block_hash=BLOCK_HASH_A, holdout_dir=self.holdout_dir, sandbox_backend=BACKEND, reveal_block=200)
        by_uid = {m["uid"]: m for m in rep["miners"]}
        self.assertTrue(by_uid[1]["commit_ok"])
        self.assertEqual(by_uid[1]["commit_block"], 150)
        self.assertEqual(by_uid[1]["weight"], 1.0)
        self.assertFalse(by_uid[2]["commit_ok"])
        self.assertEqual(by_uid[2]["weight"], 0.0)

        snap = build_demo_snapshot(761, "test", [{"epoch_index": 1, "reveal_block": 200, "report": rep}], overlaid, BACKEND)
        self.assertEqual(snap["schema_version"], "suppliersheet.demo.v5")
        self.assertEqual(len(snap["public_before_after"]), 3)
        self.assertGreater(len(snap["public_before_after"][0]["converted_rows"]), 0)

    def test_10_p0_security_fixes_zero_stderr_leak_commit_after_reveal_hotkey_and_dups(self):
        # 1. P0 #3: Malicious miner tries to exfiltrate private holdout text via RuntimeError(raw_text)
        exfil_miner = "def convert(raw_text):\n    raise ValueError('LEAK:' + raw_text[:200])\n"
        # 2. P0 #2: Copycat replays UID 1's commitment hash under a different hotkey
        author_commit = make_commitment(STRONG_MINER_CODE, "salt1", "5AuthorHk")
        # 3. P0 #1: Late commit with commit_block >= reveal_block MUST be rejected
        subs = [
            {"uid": 1, "hotkey": "5AuthorHk", "name": "honest_author", "commit_block": 150, "code": STRONG_MINER_CODE, "salt": "salt1", "commitment": author_commit},
            {"uid": 2, "hotkey": "5ExfilHk", "name": "exfil_attacker", "commit_block": 100, "code": exfil_miner, "salt": "s2", "commitment": make_commitment(exfil_miner, "s2", "5ExfilHk")},
            {"uid": 3, "hotkey": "5ReplayHk", "name": "hotkey_replayer", "commit_block": 101, "code": STRONG_MINER_CODE, "salt": "salt1", "commitment": author_commit},
            {"uid": 4, "hotkey": "5LateHk", "name": "after_reveal", "commit_block": 200, "code": STRONG_MINER_CODE, "salt": "s4", "commitment": make_commitment(STRONG_MINER_CODE, "s4", "5LateHk")},
        ]
        rep = evaluate_epoch(subs, reveal_block_hash=BLOCK_HASH_A, holdout_dir=self.holdout_dir, sandbox_backend=BACKEND, reveal_block=200)
        rep_json = json.dumps(rep)
        # ZERO characters of private holdout text or 'LEAK:' may appear anywhere in the report!
        self.assertNotIn("LEAK:", rep_json)
        self.assertNotIn("Synth Alpha", rep_json)
        self.assertNotIn("SYNTH CI SHEET", rep_json)

        by_name = {m["name"]: m for m in rep["miners"]}
        self.assertEqual(by_name["honest_author"]["weight"], 1.0)
        self.assertEqual(by_name["exfil_attacker"]["weight"], 0.0)
        self.assertEqual(by_name["hotkey_replayer"]["weight"], 0.0)
        self.assertIn("COMMIT_REVEAL_MISMATCH", by_name["hotkey_replayer"]["errors"])
        self.assertEqual(by_name["after_reveal"]["weight"], 0.0)
        self.assertIn("COMMIT_AFTER_REVEAL_BLOCK", by_name["after_reveal"]["errors"])

        # 4. P1: Duplicate SKUs in miner predictions MUST be penalized
        gt = [{"sku": "SYA-1001", "unit_price": 1.0, "pack_qty": 10, "pack_price": 10.0, "currency": "EUR"}]
        sc_dup = score_predictions([
            {"sku": "SYA-1001", "unit_price": 1.0, "pack_qty": 10, "pack_price": 10.0, "currency": "EUR"},
            {"sku": "SYA-1001", "unit_price": 1.0, "pack_qty": 10, "pack_price": 10.0, "currency": "EUR"},
        ], gt)
        self.assertEqual(sc_dup["extra_skus"], 1)
        self.assertLess(sc_dup["score"], 1.0)

        # 5. P1: Multi-hyphen SKU perturbs cleanly via rsplit("-", 1)
        multi = "SKU;Price\nAB-CD-1001;10.00 USD\n"
        mt, mg = perturb_sheet_and_gt(multi, [{"sku": "AB-CD-1001", "unit_price": 10.0, "pack_qty": 1, "pack_price": 10.0, "currency": "USD"}], ";", seed=42)
        self.assertTrue(mg[0]["sku"].startswith("AB-CD-"))
        self.assertIn(mg[0]["sku"], mt)

    def test_11_p0_crash_hardening_self_update_transport_and_parser_edge_cases(self):
        from subnet_validator import build_submissions_from_onchain, read_onchain_commitments

        # 1. P0-3: Missing name, 200K AST recursion/memory bomb, lone UTF-16 surrogate NEVER crash epoch!
        ast_bomb = "x=" + "-" * 200000 + "1"
        surrogate_code = "def convert(t):\n    return [{'sku': '\ud800'}]"
        subs = [
            {"uid": 1, "hotkey": "5HkNoName", "commit_block": 100, "code": STRONG_MINER_CODE, "salt": "s1", "commitment": make_commitment(STRONG_MINER_CODE, "s1", "5HkNoName")},
            {"uid": 2, "hotkey": "5HkBomb", "name": "ast_bomb", "commit_block": 101, "code": ast_bomb, "salt": "s2", "commitment": "deadbeef"},
            {"uid": 3, "hotkey": "5HkSurr", "name": "surrogate", "commit_block": 102, "code": surrogate_code, "salt": "s3", "commitment": "deadbeef"},
        ]
        rep = evaluate_epoch(subs, reveal_block_hash=BLOCK_HASH_A, holdout_dir=self.holdout_dir, sandbox_backend=BACKEND, reveal_block=200)
        by_uid = {m["uid"]: m for m in rep["miners"]}
        self.assertEqual(by_uid[1]["weight"], 1.0)
        self.assertEqual(by_uid[1]["name"], "uid_1")
        self.assertEqual(by_uid[2]["weight"], 0.0)
        self.assertIn("CODE_TOO_LARGE", by_uid[2]["errors"])
        self.assertEqual(by_uid[3]["weight"], 0.0)
        self.assertIn("INVALID_CODE_ENCODING", by_uid[3]["errors"])

        # 2. P1: Self-update priority per hotkey protects author from copier holding old code
        subs_upgrade = [
            {"uid": 10, "hotkey": "5CopierHk", "name": "copier", "commit_block": 120, "code": STRONG_MINER_CODE, "salt": "c", "commitment": make_commitment(STRONG_MINER_CODE, "c", "5CopierHk")},
            {"uid": 11, "hotkey": "5AuthorHk", "name": "author_v2", "commit_block": 140, "code": STRONG_MINER_CODE + "\n# v2\n", "salt": "a", "commitment": make_commitment(STRONG_MINER_CODE + "\n# v2\n", "a", "5AuthorHk")},
        ]
        rep_up = evaluate_epoch(
            subs_upgrade,
            reveal_block_hash=BLOCK_HASH_A,
            holdout_dir=self.holdout_dir,
            sandbox_backend=BACKEND,
            reveal_block=200,
            prior_hotkey_blocks={"5AuthorHk": 100},
        )
        by_name = {m["name"]: m for m in rep_up["miners"]}
        self.assertEqual(by_name["author_v2"]["weight"], 1.0)
        self.assertEqual(by_name["copier"]["weight"], 0.0)

        # 3. P0-4 & P0-7: SDK v11 read("commitments") + decentralized artifact URL fetch
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False, encoding="utf-8") as af:
            json.dump({"name": "fetched_strong", "code": STRONG_MINER_CODE, "salt": "s_fetch"}, af)
            art_path = Path(af.name)
        try:
            c_hash = make_commitment(STRONG_MINER_CODE, "s_fetch", "5RemoteHk")

            class _MockV11Subtensor:
                def read(self, name, **kwargs):
                    assert name == "commitments" and kwargs.get("netuid") == 761
                    return [{"uid": 7, "hotkey": "5RemoteHk", "block": 110, "commitment": f"{c_hash}|{art_path.as_uri()}"}]

            oc = read_onchain_commitments(_MockV11Subtensor(), 761)
            fetched_subs = build_submissions_from_onchain(oc)
            rep_fetch = evaluate_epoch(fetched_subs, reveal_block_hash=BLOCK_HASH_A, holdout_dir=self.holdout_dir, sandbox_backend=BACKEND, reveal_block=200)
            self.assertEqual(rep_fetch["miners"][0]["name"], "fetched_strong")
            self.assertEqual(rep_fetch["miners"][0]["weight"], 1.0)
        finally:
            art_path.unlink(missing_ok=True)

        # 4. P1: Parser blind spots (EU 1.250, 24 x 500ml, "Total Care Paste", SEK, Net over RRP, AB1001)
        edge_csv = (
            "SKU;Product Name;Pack;RRP Price SEK;Net Price SEK\n"
            "AB1001;Total Care Paste;24 x 500ml;9.99;1.250\n"
        )
        res_edge = run_converter_in_sandbox(STRONG_MINER_CODE, edge_csv, backend=BACKEND)
        self.assertTrue(res_edge["ok"], res_edge)
        self.assertEqual(len(res_edge["rows"]), 1)
        r0 = res_edge["rows"][0]
        self.assertEqual(r0["sku"], "AB1001")
        self.assertEqual(r0["pack_qty"], 24)
        self.assertEqual(r0["currency"], "SEK")
        self.assertAlmostEqual(r0["unit_price"], 1250.0, places=2)

        # 5. P1: Relative price tolerance rejects 33% error on low-price items ($0.03 vs $0.04)
        sc_low = score_predictions(
            [{"sku": "SYA-1001", "unit_price": 0.04, "pack_qty": 10, "pack_price": 0.30, "currency": "USD"}],
            [{"sku": "SYA-1001", "unit_price": 0.03, "pack_qty": 10, "pack_price": 0.30, "currency": "USD"}],
        )
        self.assertEqual(sc_low["exact_rows"], 0)
        mini = "SKU;Desc;Pack;Price\nPRO-X1-1001;Widget;10 pcs;12.00 EUR\n"
        mt, mg = perturb_sheet_and_gt(mini, [{"sku": "PRO-X1-1001", "unit_price": 1.2, "pack_qty": 10, "pack_price": 12.0, "currency": "EUR"}], ";", seed=42)
        self.assertTrue(mg[0]["sku"].startswith("PRO-X1-"))


if __name__ == "__main__":
    print(f"Running SupplierSheet v5 tests with BACKEND={BACKEND}")
    unittest.main(verbosity=2)
