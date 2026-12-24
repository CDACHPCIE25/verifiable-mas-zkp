# `verifiable-mas-zkp`

Reproducible companion artifact for the *IEEE Access* manuscript:
**"Verifiable Multi-Agent Artificial Intelligence Systems Using Blockchain and Zero-Knowledge Proofs"**

- **Authors:** Prabhat Karlekar *(Corresponding Author, `kprabhat@cdac.in`)*, Puneet Bakshi, Pradyumna Munjewar, Rishi Tirpude, and Vinodh Kumar M — HPC I&E Group, Centre for Development of Advanced Computing (C-DAC), Pune, Maharashtra 411007, India
- **Release:** [`v1.1.0`](https://github.com/CDACHPCIE25/verifiable-mas-zkp/tree/v1.1.0) (commit `9dd0870`)
- **Inventory:** 31 custom source files, **5,421 nonempty source lines** (including comments; excluding `node_modules/`, build outputs, and generated `Groth16Verifier.sol`; see [benchmarks/artifact_manifest.json](benchmarks/artifact_manifest.json))
- **Tests:** **37 passing automated tests** (8 Hardhat Mocha + 29 `pytest`) + **12 constructed negative proof/tampering checks** + 3-tier output-opening checks + end-to-end integration trace

> **Security Warning — Experimental Prototype Only (Do Not Deploy to Production)**
> 1. **BN254 curve advisory:** On **December 6, 2026**, the Ethereum Foundation published a [security warning](https://blog.ethereum.org/en/2026/12/06/bn254-security-warning) stating that **BN254 should be treated as insecure, including against classical, nonquantum attackers** (no specific exploit or bit-security figure is given in the advisory). This repository retains BN254 strictly for experimental reproducibility with Circom/SnarkJS, `circomlib` Poseidon constants, and EIP-196/197 precompiles. Production systems must migrate to a secure proof system and curve (such as BLS12-381 where EIP-2537 is supported) and re-benchmark.
> 2. **Non-production setup:** `build/ptau/pot16_final.ptau` (capacity $2^{16}$) and deterministic single-contributor `LocalPhase2` zkeys are strictly for reproducible benchmarking, not multi-party trusted-setup security.
> 3. **Scope:** Smart-contract gas receipts come from a **local Hardhat EVM** (`chainId 31337`), not a live public Ethereum network. Protocol adapters implement **canonical-envelope JSON schemas** tested on localhost loopback, not full native SDK transports or autonomous LLM agents.

---

## 1. What This Prototype Implements

1. **Commitment-bound quantized MLP circuits (`circuits/`):**
   - Parameterized BN254 Groth16 / Circom `2.2.3` (`--O2`) circuits for fixed-point ($s=8$, $S=256$) quantized multilayer perceptrons using round-half-to-even quantization (`numpy.rint`), exact floored Euclidean rescaling, bounded 24-bit ReLU (`BoundedReLU24`, $B=2^{24}$), `PackSigned16` output bounds (`[-32768, 32767]`), and offset 16-bit packing ($+32768$, 8 values per field element) inside domain-separated chained Poseidon commitments ($\mathrm{Com}_1, \mathrm{Com}_2, \mathrm{Com}_3$).
   - Fixed 5-element public statement: `[c_theta, c_x, c_y, task_id, nonce]` with canonical field range checks ($0 \le \tau, \nu < p$) and quadratic constraints retaining $\mathrm{IC}_4, \mathrm{IC}_5$.
   - Consumer-side output-opening verification (`scripts/verify_output_opening.mjs`).
2. **Accountable smart contracts (`contracts/`):**
   - [`AgentRegistry.sol`](contracts/AgentRegistry.sol): unique `agentId`, controller address, `pubKeyHash` metadata, version-immutable model commitments, revocation, `getAgentController`, `onlyVerifier` verified-task counter (`recordOutcome`), and separate `onlyAdmin` dispute path (`recordDisputedOutcome`).
   - [`InferenceVerifier.sol`](contracts/InferenceVerifier.sol): multi-circuit verification keys (`setVerifyingKey`, `onlyAdmin`), expiry checks (`expiry = 0` disables expiry), **dual EIP-191 ECDSA signatures** (low-`s` enforced, `v` normalized from `0/1` to `27/28`):
     - `requesterSig` over `computeTaskAuthDigest` (`chainId`, verifier address, `agentId`, `modelVersion`, `c_theta`, `c_x`, `task_id`, `nonce`, `expiry`).
     - `agentSig` over `computeAgentEndorsementDigest(taskAuthDigest, c_y)` checked against `registry.getAgentController(agentId)`.
   - Requester-scoped replay protection (`usedNonces[requester][agentId][nonce]`) preventing cross-requester nonce griefing.
   - Domain-separated Fiat–Shamir batched pairing verification (`batchVerify`, $N+3$ pairings instead of $4N$), capped at `MAX_BATCH_SIZE = 32` (`BatchTooLarge`), with atomic revert on any invalid proof.
   - *Reputation note:* Because requesters are unregistered and failed proofs revert, `getReputationScore` is a **verified-task counter** with an illustrative Beta–Bernoulli posterior mean ($\alpha_0 = \beta_0 = 1$), **not** Sybil-resistant reputation. Self-issuing 98 proofs to reach `R = 99` costs roughly **\$679** at our illustrative batch-10 rate (`138,532.6` gas/proof, 25 Gwei, \$2,000/ETH) and cents on an L2.
3. **Canonical-envelope interoperability gateway (`interop/`):**
   - Async FastAPI gateway ([`gateway.py`](interop/gateway.py)) with protocol-invariant `secp256k1` ECDSA envelope signing ([`envelope.py`](interop/envelope.py), covering the full compact-sorted JSON `payload`), [`CapabilityMatrix`](interop/adapters.py) downgrade refusal (`HTTP 422`), expiry/missing-field checks (`HTTP 400`), signature checks (`HTTP 401`), and `NonceReplayGuard` (`HTTP 409`).
   - Prototype JSON adapters modeled on **MCP** (`2026-07-28`), **A2A** (`1.0.0`), legacy **ACP** compatibility (`compat-0.2`, merged into A2A), and **ANP** (`1.2`).
   - Includes a benchmark-only `enable_sig_check=False` flag on `create_app(...)` used strictly by `benchmarks/bench_interop.py` for the signature-off HTTP ablation.

---

## 2. Repository Layout

| Path | Files | Nonempty LOC | Contents |
| --- | ---: | ---: | --- |
| `circuits/` | 5 | 446 | `mlp_inference.circom`, `small.circom`, `medium.circom`, `large.circom`, `small_unpacked.circom` |
| `contracts/` | 2 (+1 gen.) | 706 | `AgentRegistry.sol`, `InferenceVerifier.sol` (plus generated reference `Groth16Verifier.sol`, excluded from LOC) |
| `python_ref/`, `scripts/` | 11 | 1,316 | Fixed-point reference MLP, witness generation, `pot16` setup, ZK runner, packing ablation, output-opening check, E2E trace, Hardhat wrapper, optional Sepolia deploy script |
| `interop/` | 4 | 608 | `envelope.py`, `adapters.py`, `gateway.py`, `__init__.py` |
| `benchmarks/` | 6 | 1,288 | ZK, quantization, layer-range, interop, manifest, and vector-plotting scripts + saved CSV/JSON logs & PDF plots |
| `tests/` | 3 | 1,057 | `VerifiableInference.test.js` (8 Hardhat Mocha tests), `test_interop.py`, `test_quantized_mlp.py` (29 `pytest` tests) |
| **Total custom source** | **31** | **5,421** | Exact counts verified by `benchmarks/generate_manifest.py` |

Saved benchmark logs and outputs under `benchmarks/`:
- `zk_trials.csv`, `zk_summary.json` — $N=30$ CPU-only trials per tier
- `ablation_packing.json` — $N=30$ interleaved alternating-order packed vs. unpacked Small-tier ablation
- `quantization_eval.json` — Iris and synthetic parity, logit margins, and plaintext baselines ($N=100$/tier)
- `layer_ranges.json` — observed per-layer quantized maxima across 101 inputs per tier
- `gas_results.json` — local Hardhat EVM gas receipts and calldata breakdown (`dual EIP-191`)
- `e2e_trace.json` — end-to-end trace (`MCP -> A2A` → Groth16 → Hardhat `verifyInference` → consumer `c_y` opening)
- `interop_trials.csv`, `interop_summary.json` — 16/16 matrix, paired CIs + MDE, pooled medians, translation-only microbenchmark, sig-off HTTP ablation, and 5 concurrent throughput runs
- `artifact_manifest.json` — SHA-256 hashes of circuits, contracts, `pot16_final.ptau`, and verification keys
- `plots/fig1_arch.pdf`, `plots/fig2_zk_scaling.pdf`, `plots/fig3_gas_interop.pdf` — manuscript vector figures

---

## 3. Verified `v1.1.0` Benchmark Summary

All numbers below come directly from the saved JSON/CSV logs in `benchmarks/` (test host: Windows 11 `10.0.26300.0`, `HP Optimized (Modern Standby)`, Intel Core Ultra 5 125H, 16 GB RAM / 15.5 GB usable, CPU-only proving).

### A. BN254 Groth16 Scaling (`zk_summary.json`, $N=30$ trials/tier, 0 failures)

| Tier | Architecture | Params | R1CS | Wit. med. | Prove med. | Total med. (IQR / p95) | Verify med. (IQR) | Peak RSS |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Small | `4->8->4->2` | 86 | 3,352 | 86.5 ms | 171.1 ms | **259.4 ms** (15.8 / 306.7 ms) | 9.77 ms (1.24 ms) | 624.1 MB |
| Medium | `8->16->16->4` | 484 | 13,552 | 196.1 ms | 697.9 ms | **899.7 ms** (87.5 / 948.3 ms) | 17.29 ms (2.86 ms) | 1,183.2 MB |
| Large | `16->32->32->8` | 1,864 | 46,057 | 378.8 ms | 2,289.4 ms | **2,669.3 ms** (131.0 / 2,831.4 ms) | 15.68 ms (1.38 ms) | 1,908.2 MB |

- Proof sizes (constant across tiers): `128 B` compressed (not used by EIP-197 calldata), `856–859 B` SnarkJS JSON, **`416 B`** inner uncompressed ABI (`256 B` proof + `160 B` for 5 public signals), `420 B` with `Groth16Verifier.verifyProof` selector, and **`900 B`** full `InferenceVerifier.verifyInference` wrapper tx data.
- Linear scaling estimate (from Large): `24.7` R1CS constraints/param, `~41.4 KB` peak RSS/constraint (~`125k` params in `128 GB` RAM; `1M` params ≈ `~1 TB` RAM without folding or GPU provers).

### B. Interleaved Packing Ablation (`ablation_packing.json`, Small tier, $N=30$ alternating)

| Variant | `c_theta` Poseidon calls | Total calls | R1CS | zkey size | Total med. (IQR) |
| --- | ---: | ---: | ---: | ---: | ---: |
| Unpacked (1 val/slot) | 6 | 8 | 6,526 | 7.97 MB | 1,057.94 ms (164.89 ms) |
| Packed (8 vals/slot) | **1** (`6x` fewer) | **3** | **3,352** (`-48.64%`) | **2.57 MB** (`3.10x` smaller) | **502.30 ms** (140.01 ms) |

- Ratio of medians: **`2.11x`**; paired median speedup: **`2.08x`** (cross-session drift vs. Table `zk_summary.json`'s `259.4 ms` reflects laptop thermal/power-plan variance).

### C. Local Hardhat EVM Gas Receipts (`gas_results.json`, `solc 0.8.20`, optimizer 200, `paris`, dual EIP-191)

| Operation | Gas | Illustr. USD *(25 Gwei, \$2,000/ETH)* | Calldata / Notes |
| --- | ---: | ---: | --- |
| `registerAgent` | 161,038 | \$8.05 | State-changing |
| `registerModel` | 101,140 | \$5.06 | State-changing |
| `verifyInference` (Small standalone) | 374,936 | \$18.75 | 900 B tx data |
| `verifyInference` (Small batch baseline) | 374,932 | \$18.75 | Batch comparison baseline |
| `verifyInference` (Medium / Large) | 374,976 / 374,952 | \$18.75 | Constant across tiers |
| `batchVerify` (`N=1`) | 378,392 | \$18.92 | 964 B tx (`-0.92%`) |
| `batchVerify` (`N=5`) | 836,577 (**167,315.4/proof**) | \$41.83 (**\$8.37/proof**) | 4,548 B tx (**`55.37%` saved**) |
| `batchVerify` (`N=10`) | 1,385,326 (**138,532.6/proof**) | \$69.27 (**\$6.93/proof**) | 9,028 B tx (**`63.05%` saved**) |
| `recordDisputedOutcome` | 32,170 | \$1.61 | `onlyAdmin` dispute path |
| `revokeAgent` | 31,132 | \$1.56 | Controller or admin |
| `Groth16Verifier.verifyProof` (`eth_call`) | 242,505 | N/A (read) | Reference baseline |
| `getReputationScore` (`eth_call`) | 25,085 | N/A (read) | Verified-task score read |

- E2E trace (`benchmarks/e2e_trace.json`): `taskId=1001`, `nonce=1`, `MCP 2026-07-28 -> A2A 1.0.0` (`HTTP 200`, canonical digest `0x40134688...21822`), Hardhat tx `0x5b040a35...158231` (block `7`, **`374,900` gas**, score `50 -> 66`), consumer `c_y` opening **`matchesEventCy: true`**, decoded output `[-0.546875, 0.0625]`.

### D. Quantization Parity, Logit Margins & Layer Ranges (`quantization_eval.json`, `layer_ranges.json`)

- **Iris** (binary Setosa vs. non-Setosa, linearly separable check, 45 test samples): `100%` accuracy and `100%` agreement, mean/max abs error `0.005855 / 0.015905`, mean/min logit margin **`10.16 / 5.75`**.
- **Synthetic tiers** (`100` inputs/tier, `Uniform(-1.5, 1.5)`, seed `2026`, He-normal weights seed `42`): `100%` argmax agreement across all tiers — Small err `0.004573 / 0.009538` (margin `0.313 / 0.0013`), Medium err `0.010012 / 0.020026` (margin `0.581 / 0.0046`), Large err `0.015992 / 0.041698` (margin `0.573 / 0.0004`).
- **Observed layer maxima** (`101` inputs/tier): max hidden `|z| = 1,531` vs. $2^{24} = 16{,}777{,}216$ (`>99.99%` headroom); max output `1,227` vs. `32,767` (`96.26%` headroom).

### E. Protocol Interoperability (`interop_summary.json`, solo idle CPU)

- **Conformance matrix:** **16/16** directed self-authored canonical-envelope checks passed (12 cross-protocol + 4 identity paths), rejecting `422` downgrades, `400` missing fields/expiry, `401` tampering, and `409` replays.
- **Full-HTTP paired latency (`N=100`/pair, ECDSA on):** medians of the four route medians **`12.896 ms`** (direct) / **`13.575 ms`** (gateway); **true pooled medians** (400 trials) **`12.972 ms`** / **`13.530 ms`**. All four paired 95% bootstrap CIs span zero, with 80% minimum detectable effect (MDE) **`1.01–1.20 ms`**.
- **Pure in-process translation microbenchmark (`N=1,000`/pair, no HTTP or ECDSA):** **`20.6 µs`** (`mcp->a2a`), **`21.9 µs`** (`a2a->anp`), **`20.9 µs`** (`acp->a2a`), **`20.4 µs`** (`anp->mcp`).
- **Signature-off HTTP ablation (`N=100`/pair):** latency drops to **`2.99–3.24 ms`** (paired deltas `-0.011, +0.115, +0.112, +0.170 ms`), confirming pure-Python `secp256k1` recovery accounts for `~10 ms` per request.
- **Concurrent throughput** (5 runs, `200` req/run, concurrency `16`, single-worker FastAPI): median **`53.64 req/s`** (IQR `2.77`, `p50 276.56 ms`, `p95 421.12 ms`, `0` failures).

---

## 4. Reproducing Everything Locally

### Prerequisites
- **Node.js** (tested on `v26.15.1`), **npm**, and **Circom `2.2.3`** on `PATH` (or in `tools/circom.exe` on Windows).
- **Python `3.10+`** with virtual environment (`python -m venv .venv`).

### Step-by-Step Commands

```bash
# 1. Install dependencies (activate your Python venv first)
npm install
pip install -r requirements.txt

# 2. Generate witness seeds and compile all circuits (--O2)
python scripts/generate_witness_inputs.py --tier all
npm run compile:small
npm run compile:medium
npm run compile:large

# 3. Setup keys (from build/ptau/pot16_final.ptau) and verify output openings
node scripts/setup_tiers.mjs --tier all
node scripts/run_tier_zk.mjs --tier all --prove
node scripts/verify_output_opening.mjs

# 4. Run contract tests (8 Hardhat Mocha tests, regenerates gas_results.json) and E2E trace
node scripts/hh.mjs test
node scripts/hh.mjs run scripts/demo_e2e_trace.js

# 5. Run Python tests (29 pytest tests)
pytest tests -v

# 6. Run benchmarks, regenerate vector plots, and refresh SHA-256 manifest
node benchmarks/bench_zk.mjs
node scripts/bench_ablation_packing.mjs
python benchmarks/bench_quantization.py
python benchmarks/measure_layer_ranges.py
python benchmarks/bench_interop.py
python benchmarks/plot_benchmarks.py
python benchmarks/generate_manifest.py
```

Key SHA-256 prefixes (full digests in [`benchmarks/artifact_manifest.json`](benchmarks/artifact_manifest.json)):
- `build/ptau/pot16_final.ptau`: `c7984c50a222c1b8`
- `build/small/verification_key.json`: `da35c099f7365f29`
- `build/medium/verification_key.json`: `c55f865e1885d6b5`
- `build/large/verification_key.json`: `b6889c5c68bf2414`
- `build/small_unpacked/verification_key.json`: `5f664d2fcaead738`

*(Optional testnet script [`scripts/deploy_sepolia.js`](scripts/deploy_sepolia.js) requires `.env` credentials; no public-testnet broadcast receipts are claimed in the manuscript.)*

---

## 5. Known Limitations & Future Work

- Live **BLS12-381** migration and re-benchmarking (note: EIP-2537's `BLS12_PAIRING_CHECK` costs $32{,}600k + 37{,}700$ gas vs. EIP-197 BN254's $34{,}000k + 45{,}000$, i.e., `168,100` vs. `181,000` gas for `k=4` and `461,500` vs. `487,000` gas for `k=13` on pairing alone, partly offset by `+128 B` proof calldata and differing `G1ADD`/`G1MSM` pricing).
- Head-to-head comparison against Halo2/EZKL backends.
- Immutable verification-key hashing (`circuitId -> vk`), explicit $\mathbb{G}_2$ subgroup checks, and gateway-to-`TaskAuth` `envelopeDigest` binding.
- Static analysis (e.g., Slither) and formal contract verification; `onlyAdmin` replaced with multisig/DAO dispute governance.
- Registered/staked requester reputation with time decay and distinct-requester weighting.
- Full native MCP/A2A/ANP SDK transports, wide-area multi-node evaluation, live L2/testnet deployment, multi-party setup ceremonies, and recursive proof aggregation.

For the historical pre-`v1.1.0` peer-review action log, see [`REVIEW_RESPONSE.md`](REVIEW_RESPONSE.md).

---

## Citation

If you use this repository or benchmark logs, please cite the accompanying *IEEE Access* submission (*"Verifiable Multi-Agent Artificial Intelligence Systems Using Blockchain and Zero-Knowledge Proofs"*, Karlekar *et al.*, `verifiable-mas-zkp` release `v1.1.0`, commit `9dd0870`).
