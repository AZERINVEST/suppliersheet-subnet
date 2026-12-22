# SupplierSheet — Deterministic B2B Price-List Normalization Subnet (Bittensor Track 1)

**Problem:** Wholesale buyers, distributors, and procurement teams receive supplier price lists every week in incompatible CSV/TSV/Excel formats — mixed delimiters (`;`, `,`, `\t`), European vs. US decimals (`11,40 EUR` vs. `$6.45` vs. `£42.00`), shuffled columns, junk banner/subtotal rows, and mixed `PER_BOX` vs. `PER_UNIT` pricing bases. Sending confidential supplier pricing to third-party cloud LLMs leaks commercial margins and produces non-deterministic errors.

**SupplierSheet** is a Bittensor subnet where miners compete to ship **deterministic, zero-API, local Python converter programs** (`convert(raw_text: str) -> list[dict]`) that normalize arbitrary unseen supplier sheets into a strict canonical schema (`sku`, `unit_price`, `pack_qty`, `pack_price`, `currency`). Once scored, the winning converter runs **offline, deterministically, and at `$0` marginal cost** on any commodity laptop or server.

---

## Architecture & Incentive Mechanism

```
Miner (commit-reveal) ──▶ sha256(code + "::" + salt) on-chain
                                      │
                                      ▼  (after commit window closes)
Validator ──▶ On-chain reveal_block_hash ──▶ Deterministic epoch_seed (consensus-safe)
          ──▶ Private holdout bundle ($SUPPLIERSHEET_HOLDOUT_DIR, SHA-256 verified)
          ──▶ Row-scoped mutation (SKU shift + price scaling + column shuffle + junk rows)
          ──▶ Ephemeral Docker sandbox (--pull=never --network none --read-only --cap-drop ALL --user 65534:65534)
          ──▶ Deterministic field-level scorer (no LLM-as-a-judge)
          ──▶ Convex quality + marginal-improvement weights ──▶ Finney Testnet
```

### Core Mechanism Properties (Verified by Automated Tests)

| Property | Implementation | Status |
|---|---|---|
| **OS-Level Sandbox Isolation** | Ephemeral Docker container (`suppliersheet-sandbox:v4`, `--pull=never`, `--network none`, `--read-only`, `--cap-drop ALL`, `--security-opt no-new-privileges`, `--pids-limit 32`, `--memory 128m`, `--cpus 0.5`, `--user 65534:65534`, `docker rm -f` on timeout). Fail-closed if Docker is unavailable. Python AST/builtins filter is defense-in-depth only. | Verified in live Docker (`test_2`) |
| **Crash-Proof Scoring** | `json.dumps(..., allow_nan=False)` in runner + `_reject_non_finite` on host + `math.isfinite` + integer-only `pack_qty` + `256 KB` stdout cap + strict submission schema validation (`uid`, `commit_block`, `code`, `salt`). | Verified (`test_3`) |
| **Validator Consensus Safety** | `epoch_seed` derived deterministically from on-chain `reveal_block_hash` (identical across all validators); private holdout sheets are canonically sorted and verified against a SHA-256 `holdout_bundle_hash` (fail-closed on mismatch). | Verified (`test_7`) |
| **External Private Holdouts** | Public repo ships **only** 3 public sample sheets (`fixtures.py`) and procedural synthetic CI sheets (`test_suppliersheet.py`). Production validator holdouts live strictly outside the repository in `$SUPPLIERSHEET_HOLDOUT_DIR`. | Verified |
| **Convex Quality & Zero-Marginal-Gain Gating** | Ordered by `(commit_block, uid)`. Submissions with zero marginal row-level improvement (`marginal_score <= 0`) earn **`0.0000`** weight (defeats verbatim or rewritten late copies). Positive-gain submissions earn `(raw_score ** 3) * (0.5 + 0.5 * marginal_score)` so complete general converters dominate partial heuristics (~90.3% vs. ~9.7%). On-chain commit-reveal (`sha256(code + "::" + salt)`) prevents pre-reveal copying. | Verified (`test_6`) |

---

## Live Verification Results (Docker 29.1.3 + Finney Testnet)

### 1. Security & Mechanism Regression Suite (`7/7 OK` in real Docker)
Run on Ubuntu ARM64 (`Docker 29.1.3`, pinned image `suppliersheet-sandbox:v4`):
- `test_1_ast_defense_in_depth_blocks_all_known_escapes` (`io.open`, `collections._sys`, `__subclasses__`, `gi_frame.f_back.f_builtins`) — **PASS**
- `test_2_non_vacuous_real_docker_os_isolation_and_timeout_kill` (bypasses AST gate via `re.compile.__globals__`, proves container `/etc/passwd` reads while host wallet raises `FileNotFoundError`, `--read-only` blocks writes, `--network none` blocks sockets, infinite loop killed with `0` leaked containers) — **PASS**
- `test_3_crash_immunity_infinity_fractional_pack_and_malformed_subs` (`float("inf")`, `NaN`, `10.9`, 500 KB stdout bomb, bad `uid`/`code`) — **PASS**
- `test_4_single_decimal_euro_and_fail_closed_perturb` (`"12,5 EUR"` → `12.5`, fail-closed `ValueError` on unmatched price) — **PASS**
- `test_5_fuzz_shuffles_on_public_and_synthetic_holdout` (50 live Docker runs: 20 shuffles on `supplier_1` + 10 seeds × 3 synthetic sheets) — **PASS (`1.0000`)**
- `test_6_convex_economics_and_zero_marginal_gain_copy` — **PASS**
- `test_7_validator_consensus_and_holdout_hash_enforcement` — **PASS**

### 2. Live Finney Testnet Validator Dry-Run (`wss://test.finney.opentensor.ai:443`)
Evaluated on real Finney Testnet block **`8718690`** (`reveal_block_hash = 0xdb841ecd55219508aa6dbd0f8bf36a41e3cd18026c9ba57acaca8bacf79fead0`, `bittensor==11.3.16`) against an external SHA-256-verified private holdout bundle inside real Docker:

| UID | Miner | Commit Block | Raw Score | Marginal Score | Effective Score | Assigned Weight |
|---:|---|---:|---:|---:|---:|---:|
| 1 | `naive_s1_only` | 100 | `0.0000` | `0.0000` | `0.000000` | **`0.0000`** |
| 2 | `partial_no_basis` | 101 | `0.4800` | `0.4800` | `0.081838` | **`0.0972`** |
| 3 | `strong_general` | 102 | `1.0000` | `0.5200` | `0.760000` | **`0.9028`** |
| 4 | `rewritten_copy_of_3` (+extra line) | 105 | `1.0000` | `0.0000` | `0.000000` | **`0.0000`** |

---

## Quickstart (Reproduce Locally in Docker)

```bash
# 1. Build the pinned local sandbox image
bash scripts/build_sandbox.sh

# 2. Run the full 7/7 Docker security, isolation & consensus test suite
SUPPLIERSHEET_BACKEND=docker python3 test_suppliersheet.py

# 3. Run the Finney Testnet validator dry-run against your private holdout directory
SUPPLIERSHEET_HOLDOUT_DIR=/path/to/private_holdout \
python3 subnet_validator.py \
  --netuid <NETUID> \
  --network test \
  --submissions submissions_demo.json \
  --backend docker \
  --dry-run
```

---

## Current Status & Roadmap to Final Submission (Jan 19)

- **Done (Checkpoint #2 Core):** Hardened Docker sandbox, deterministic on-chain block-hash seeding, SHA-256 holdout integrity verification, crash-proof scoring, convex marginal-gated weights, live Finney Testnet `Subtensor` connection (`bittensor==11.3.16`), funded Finney Testnet wallet (`3.0000 tTAO`).
- **In Progress (Testnet Slot):** Automated registration loop waiting for the next Finney Testnet `netuid` cooldown window (~2.4h global rate limit) to register our live subnet and publish an on-chain `set_weights` extrinsic.
- **Planned Before Jan 19 Final:**
  1. Live multi-miner Finney Testnet loop (`netuid` + registered validator & 3 miner hotkeys + continuous `set_weights`).
  2. Expanded private holdout dataset of 10+ anonymized real-world B2B wholesale sheets (XLSX/CSV/TSV).
  3. Streaming stdout cap in `sandbox.py` and digest-pinned base image (`python:3.12-alpine@sha256:...`).
  4. Interactive before/after web demo showing an offline converter normalizing a messy supplier sheet with zero cloud calls.
