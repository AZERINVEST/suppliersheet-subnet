# SupplierSheet — Deterministic B2B Price-List Normalization Subnet (Bittensor Track 1)

**Live Interactive Demo & Verification Proof:** https://azerinvest.github.io/suppliersheet-subnet/

**Problem:** Wholesale buyers, distributors, and procurement teams receive supplier price lists every week in incompatible CSV/TSV/Excel formats — mixed delimiters (`;`, `,`, `\t`), European vs. US decimals (`11,40 EUR` vs. `1.250 SEK` vs. `$6.45` vs. `£42.00`), shuffled columns, RRP vs. Net price columns, junk banner/subtotal rows, and mixed `PER_BOX` vs. `PER_UNIT` pricing bases. Sending confidential supplier pricing to third-party cloud LLMs leaks commercial margins, costs per-token fees on every catalog update, and produces non-deterministic rounding/schema errors.

**SupplierSheet** is a Bittensor subnet (`Finney Testnet netuid 761`) where miners compete to ship **deterministic, zero-API, local Python converter programs** (`convert(raw_text: str) -> list[dict]`) that normalize arbitrary unseen supplier sheets into a strict canonical schema (`sku`, `unit_price`, `pack_qty`, `pack_price`, `currency`). Once scored, the winning converter runs **offline, deterministically, and at `$0` marginal cost** on any buyer's laptop or ERP pipeline.

---

## Why Bittensor? (Continuous Format Intake & vs. LLM Comparison)

| Approach | Data Privacy | Marginal Cost per 10K-row Sheet | Determinism | Handles New Supplier Formats |
|---|---|---:|---|---|
| **Cloud LLM (GPT / Claude)** | Leaks wholesale margins to 3rd party | `$0.50–$5.00+` | Non-deterministic | Yes, but hallucinates pack math |
| **Manual ERP Import Wizard** | Local | Hours of analyst time | Deterministic | Breaks whenever a supplier changes columns |
| **SupplierSheet Subnet (Ours)** | **100% local offline execution** | **`$0.00` (local Python)** | **100% deterministic** | **Continuous:** buyers submit failing anonymized format tickets → validators add them to the rotating private holdout pool → miners continuously compete to solve new edge cases |

**Go-to-Market (GTM):** B2B distributors, Amazon/Shopify wholesale aggregators, and ERP integrators subscribe to the **SupplierSheet Converter SDK** (pinned winning miner artifact + deterministic test harness) and submit newly encountered broken supplier schemas into the validator holdout rotation. Subnet emissions fund continuous maintenance of an ever-broader universal parser without exposing buyer pricing to cloud AI APIs.

---

## Architecture & Incentive Mechanism (v5.1)

```
Miner (SDK v11 set_channel_commitment)
   ──▶ On-chain payload: sha256("suppliersheet:v5:" + hotkey + "::" + code + "::" + salt) + "|" + artifact_url
                                      │
                                      ▼  (after commit cutoff: commit_block < reveal_block enforced from chain)
Validator (SDK v11 subtensor.read("commitments", netuid=761))
   ──▶ Pulls on-chain (commitment, commit_block, hotkey, artifact_url) — discards any miner-supplied block/hotkey
   ──▶ Fetches revealed artifact over HTTPS (64 KB streaming cap) & verifies hotkey-bound SHA-256
   ──▶ Derives deterministic epoch_seed from on-chain reveal_block_hash (tempo-aligned)
   ──▶ Mutates external private holdout bundle ($SUPPLIERSHEET_HOLDOUT_DIR, pinned SHA-256)
   ──▶ Executes each miner inside ephemeral hardened Docker sandbox (zero host mounts, 256 KB stream cap)
   ──▶ Scores with relative price tolerance + hotkey self-update priority + 5% min marginal gain
   ──▶ Commits normalized weights on-chain ──▶ Finney Testnet netuid 761
```

### Core Mechanism & Security Properties (Verified in Live Docker)

| Property | Implementation | Verification |
|---|---|---|
| **Chain-Derived Priority & Hotkey Binding** | `read_onchain_commitments()` queries live Bittensor SDK v11 `subtensor.read("commitments", netuid=...)` (fail-loud, no silent swallow). Replaces `commitment`, `commit_block`, and `hotkey` strictly from chain; rejects `commit_block >= reveal_block`. Preimage binds `hotkey`: `sha256("suppliersheet:v5:" + hotkey + "::" + code + "::" + salt)`. | Verified (`test_9`, `test_10`, `test_11`) |
| **Decentralized Artifact Transport** | On-chain commitment carries `<sha256>|<artifact_url>`; validators deterministically fetch revealed artifacts with a 64 KB cap and verify the hotkey-bound hash before execution. | Verified (`test_11`) |
| **Anti-Copying & Self-Update Protection** | Ordered by `(first_seen_hotkey_block, commit_block, uid)` so authors upgrading their own converter keep priority over older copiers. Any late submission with `< 5%` marginal row-level improvement (`MIN_MARGINAL_GAIN = 0.05`) earns **`0.0000`**. Surviving miners earn `(raw_score ** 3) * marginal_score` (pays incremental improvers strictly for their delta). | Verified (`test_6`, `test_11`) |
| **Hardened Docker Sandbox & Mid-Stream Anti-OOM** | `--pull=never --network none --read-only --cap-drop ALL --security-opt no-new-privileges --pids-limit 32 --memory 128m --memory-swap 128m --cpus 0.5 --ulimit cpu=5:5 --user 65534:65534`, optional SHA-256 image digest pinning, 64 KB code cap, 256 KB mid-stream stdout kill (`docker rm -f`), opaque error codes (zero stderr/stdout leak). `--backend local_dev` is refused unless `--dry-run` AND `SUPPLIERSHEET_ALLOW_UNSAFE_LOCAL_DEV=1` are explicitly set. | Verified in live Docker (`test_1`, `test_2`, `test_8`, `test_9`, `test_10`) |
| **Crash-Proof Validator Epoch** | Guards against missing `name`, 200K-char AST recursion/memory bombs (`MAX_CODE_BYTES = 65_536`), lone UTF-16 surrogates (`\ud800`), `float('inf')`/`NaN`, fractional `pack_qty`, duplicate SKUs, and wraps every miner evaluation in `try/except` so one bad submission scores `0.0` instead of ending the epoch. | Verified (`test_3`, `test_10`, `test_11`) |
| **Tight Relative Price Scoring** | Unit/pack price tolerance uses relative precision (`max(0.0005, 0.1% of ground truth)`) so low-price items (`$0.03` vs `$0.04`) cannot pass with a 33% error. | Verified (`test_11`) |

---

## Live Verification Results (Docker + Finney Testnet)

### 1. Security, Isolation & Mechanism Regression Suite (`11/11 OK` in Real Docker)
Run on Ubuntu ARM64 with `SUPPLIERSHEET_BACKEND=docker` (`suppliersheet-sandbox:v4`):
- `test_1_ast_defense_in_depth_blocks_all_known_escapes` — **PASS**
- `test_2_non_vacuous_real_docker_os_isolation_and_timeout_kill` (bypasses AST gate, proves host wallet unreadable, `--read-only` blocks writes, `--network none` blocks sockets, infinite loop killed with `0` leaked containers) — **PASS**
- `test_3_crash_immunity_infinity_fractional_pack_and_malformed_subs` — **PASS**
- `test_4_single_decimal_euro_and_fail_closed_perturb` — **PASS**
- `test_5_fuzz_shuffles_on_public_and_synthetic_holdout` (50 live Docker runs) — **PASS (`1.0000`)**
- `test_6_convex_economics_and_zero_marginal_gain_copy` — **PASS**
- `test_7_validator_consensus_and_holdout_hash_enforcement` — **PASS**
- `test_8_streaming_stdout_flood_killed_without_oom` (direct stdout flood bypassing runner check, killed mid-stream with `DOCKER_OUTPUT_STREAM_CAP_EXCEEDED`) — **PASS**
- `test_9_digest_pinning_and_onchain_commitment_overlay` — **PASS**
- `test_10_p0_security_fixes_zero_stderr_leak_commit_after_reveal_hotkey_and_dups` — **PASS**
- `test_11_p0_crash_hardening_self_update_transport_and_parser_edge_cases` (missing `name`, 200K AST bomb, `\ud800` surrogate, hotkey self-update priority, SDK v11 `read("commitments")` + artifact fetch, EU `1.250` / `24 x 500ml` / `"Total Care Paste"` / `SEK` / Net over RRP / `AB1001`, relative price tolerance) — **PASS**

### 2. Live Finney Testnet Deployment (`netuid 761`, `wss://test.finney.opentensor.ai:443`)

All on-chain extrinsics executed live on Bittensor Finney Testnet (`bittensor==11.3.16`):

| On-Chain Step | Block | Extrinsic ID | Block Hash / Proof |
|---|---:|---|---|
| **Subnet Created (`netuid 761`)** | `8719532` | `8719532-0007` | `0xabd6ebf24d45b3169e3d941c0b6747dbe77d45730c8402976e834bfca5b83f5b` |
| **Emissions Activated (`hparams start`)** | `8719743` | `8719743-0011` | `0x72f273c0c4c4a491f486fe73710086cddae377ecb0ea8a8f87e2b6f6b5b0c1f4` |
| **Miner `UID 1` (`miner_partial`) Registered** | `8719749` | `8719749-0007` | `5ChXiAYrumdPi6VVEHc3QXGpfiHMscDBk7HjbUesKirLNKsR` |
| **Miner `UID 2` (`miner_strong`) Registered** | `8719751` | `8719751-0007` | `5CmFFAYPsFZByjq8wvwbtNhTpYmVVuiKmt8W1A7LjXLtKYGi` |
| **Live Docker-Scored `set_weights` (`reveal_round 35059705`)** | `8719754` | `8719754-0006` | `0xe4a93db68e30b9cad759d09b6a5962fbc217d6197617d951544be4424fad7b46` |

---

## Quickstart (Reproduce Locally in Docker)

```bash
# 1. Build the pinned local sandbox image
bash scripts/build_sandbox.sh

# 2. Run the full 11/11 Docker security, isolation & consensus test suite
SUPPLIERSHEET_BACKEND=docker python3 test_suppliersheet.py

# 3. Run the Finney Testnet validator (SDK v11 on-chain commitments + artifact fetch)
SUPPLIERSHEET_HOLDOUT_DIR=/path/to/private_holdout \
python3 subnet_validator.py \
  --netuid 761 \
  --network test \
  --verify-onchain-commitments \
  --expected-holdout-hash <PINNED_SHA256_HEX> \
  --epoch-tempo 360 \
  --backend docker \
  --emit-demo-snapshot docs/demo_snapshot.json \
  --dry-run
```
