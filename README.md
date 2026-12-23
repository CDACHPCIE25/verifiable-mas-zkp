# Verifiable Multi-Agent AI Systems (`verifiable-mas-zkp`)

This repository contains the reproducible companion implementation for the IEEE Access manuscript:
**"Verifiable Multi-Agent Artificial Intelligence Systems Using Blockchain and Zero-Knowledge Proofs"** ([access.tex](../ACCESS_latex_template_20260513/access.tex) / [access.pdf](../ACCESS_latex_template_20260513/access.pdf)).

It replaces the legacy folder placeholder (`poc` / `verifiable-mas-prototype`) so all circuits, contracts, gateway adapters, tests, and measured benchmarks live in a clean, GitHub-ready repository structure.

---

## 1. Plain-English Overview (For Beginners)

What are we actually building? Imagine three simple pieces working together:

1. **The AI Computation (Python + Circom ZK Circuit):**
   An agent runs a small neural network (`MLP`) on private inputs using private model weights. Instead of revealing the weights or inputs, it creates a cryptographic proof (**Groth16 zkSNARK**) showing:
   *"I ran this exact neural network math on the exact weights committed as `c_theta` and the exact inputs committed as `c_x`, and got the output committed as `c_y`."*
2. **The Ledger & Governance (Solidity Smart Contracts):**
   Smart contracts on a local Ethereum test blockchain (and optionally Sepolia testnet) register agents and model commitments, verify the Groth16 proof on-chain, block replayed proofs via single-use nonces, and update an agent's reputation score.
3. **The Protocol Gateway (Python Interop Layer):**
   Different AI agent ecosystems speak different message formats (`MCP`, `A2A`, legacy `ACP`, `ANP`). A gateway translates between them using a common canonical envelope and **rejects** any translation that would silently drop required security metadata (nonce, commitments, signature, proof reference).

---

## 2. Due Diligence Audit Summary (`begin.txt` vs `access.tex`)

Before writing code, we audited [begin.txt](./begin.txt) against [access.tex](../ACCESS_latex_template_20260513/access.tex) and checked the actual laptop environment:

### A. Locked Architectural Decisions (Resolving Part 1 vs Part 2 of `begin.txt`)

`begin.txt` had two conflicting recommendations pasted together. We resolved them as follows:

| Decision | Choice | Why |
| --- | --- | --- |
| **Elliptic Curve** | **BN254 (`bn128`)** | `circomlib` Poseidon constants and `Num2Bits` target BN254 natively, and Ethereum EIP-196/197 `ecPairing` precompiles work on all EVMs (Hardhat, Anvil, Sepolia). *Paper note:* we will document BN254's ~100-bit pairing security honestly in Section X-D rather than claiming 128-bit security. |
| **Build Pacing** | **Phased (Small -> Full)** | Prove `Small (4->8->4->2)` end-to-end first, then expand the same parameterized template to `Medium (8->16->16->4)` and `Large (16->32->32->8)`, then add Solidity contracts, Interop Gateway, and benchmarks. |
| **Smart Contract Suite** | **Hardhat + Solidity 0.8.20** | Matches `begin.txt` Part 2 and pairs directly with `snarkjs` in one Node.js workflow (Foundry binaries in `~/.foundry/bin` remain usable too). |

### B. Technical Traps Identified & Fixed Early

1. **Poseidon `nInputs <= 16` limit:** `circomlib`'s `Poseidon` template accepts at most 16 inputs per call. Packing 8 parameters per field element gives 11 field elements for `Small`, **61** for `Medium`, and **233** for `Large`. Our circuit uses a deterministic **chained Poseidon absorber** so the same template scales across all three tiers.
2. **Signed 16-bit packing soundness:** In a prime field $\mathbb{F}_p$, `-1` is $p - 1$ (a ~254-bit number), not `0xFFFF`. Packing raw negative numbers corrupts adjacent 16-bit slots. Our design offsets every value by $+32768$ (`[-32768, 32767] -> [0, 65535]`) and enforces `Num2Bits(16)` before packing 8 slots into 128 bits.
3. **Floored vs truncated division in rescaling:** The circuit checks $a_i = z_i \cdot 2^8 + \mathrm{rem}_i$ with $0 \le \mathrm{rem}_i < 256$. For negative sums (e.g., `-1 = (-1)*256 + 255`), this is **floored division** (`a // 256` in Python), *not* truncation toward zero (`int(a / 256)`). Python and Circom must both use floored division, and output neurons must also have a signed range check (`Num2Bits`) to block modular wraparound.
4. **Public input mismatch (`access.tex` Eq. 5 vs Alg. 1):** Eq. (5) lists 9 public signals `(c_theta, c_x, c_y, id_A, v_m, v_C, tau, nu, t_exp)`, while Alg. 1 and `begin.txt` list 5 `[c_theta, c_x, c_y, task_id, nonce]`. Keeping 5 public signals reduces on-chain verifier gas while checking `id_A, v_m, v_C, t_exp` in `InferenceVerifier.sol` (we will align Eq. 5 in `access.tex` during the manuscript update), and `task_id` / `nonce` are quadratically constrained in Circom so the compiler never strips them.
5. **Batch verification gas (`batchVerify`):** Simply looping `verifyProof` 10 times does not achieve ~65% amortization. Genuine amortization uses Fiat–Shamir random linear combination in Solidity (`N + 3` pairings in one `ecPairing` call instead of `4N`), measuring real Hardhat gas receipts (`64.30%` savings at `N=10` with EIP-191 TaskAuth).
6. **Repository & Manuscript:** Companion repository URL: `https://github.com/CDACHPCIE25/verifiable-mas-zkp` (release tag `v1.0.0`). See [REVIEW_RESPONSE.md](REVIEW_RESPONSE.md) for the complete technical audit trail.

---

## 3. Environment Status on This Laptop

Observed hardware/OS: **Windows 11 (AMD64)**, **Intel64 Family 6 Model 170 Stepping 4** (**18 logical processors**), **16 GB RAM (15.5 GB usable per screenshot)**, CPU-only proving (Intel integrated GPU and Intel AI Boost NPU do not accelerate SnarkJS).

| Tool | Status | Notes |
| --- | --- | --- |
| `Python 3.10.11` | Installed | Has `numpy`, `pandas`, `matplotlib`, `scikit-learn`, `tensorflow`, `pydantic`, `httpx`. Install `pytest`, `fastapi`, `uvicorn`, `eth-account`, `web3` later for Phase 4–5. |
| `rustc` / `cargo 1.98.1` | Installed | Ready if compiling Rust tools; prebuilt `circom.exe` is faster. |
| `git 2.52.0` / `pdflatex` | Installed | Ready for version control and manuscript recompilation. |
| `Foundry` (`~/.foundry/bin`) | Present | `forge.exe`, `anvil.exe`, `cast.exe` exist in user home directory. |
| `Node.js` (`v26.15.1` / `npm.cmd 11.21.3`) | Installed | Use `npm.cmd` in Windows PowerShell if `npm.ps1` is blocked by execution policy. |
| `circom` (`2.2.3`) | Installed (`tools/circom.exe`) | Prebuilt Windows binary stored locally in gitignored `tools/`; external GitHub users should install `circom` on `PATH`. |
| `snarkjs` + `circomlib` + `circomlibjs` | Installed (`node_modules/`) | Local project dependencies installed via `npm.cmd install`. |

---

## 4. Phased Build Roadmap inside `verifiable-mas-zkp/`

- **Phase 1 (Complete):**
  - Directory layout (`circuits/`, `contracts/`, `interop/`, `benchmarks/`, `tests/`, `scripts/`).
  - Exact fixed-point Python reference (`python_ref/quantized_mlp.py`) + 6/6 passing unit tests (`tests/test_quantized_mlp.py`).
  - Parameterized Circom 2.x circuit (`circuits/mlp_inference.circom` + `circuits/small.circom`).
- **Phase 2 (Complete — Verified on this laptop):**
  - Initial `small.circom` (`5,592` constraints at `--O1`) verified end-to-end; enabling `--O2` reduced all three tiers cleanly under `pot16`.
- **Phase 3 (Complete — All 3 Tiers Verified on this laptop):**
  - `Small` (`4->8->4->2`, `86` params): `3,352` constraints (`--O2`), `12.63 s` setup, `606.98 ms` prove, `16.57 ms` verify, `854` B proof JSON, 4/4 negative checks rejected.
  - `Medium` (`8->16->16->4`, `484` params): `13,552` constraints (`--O2`), `27.06 s` setup, `804.80 ms` prove, `31.75 ms` verify, `855` B proof JSON, 4/4 negative checks rejected.
  - `Large` (`16->32->32->8`, `1,864` params): `46,057` constraints (`--O2`), `43.05 s` setup, `2,121.61 ms` prove, `18.62 ms` verify, `853` B proof JSON, 4/4 negative checks rejected.
- **Phase 4 (Complete — Verified on Hardhat local EVM `solc 0.8.20`):**
  - Implemented [AgentRegistry.sol](contracts/AgentRegistry.sol) (agent/model registration, revocation, Beta–Bernoulli reputation) and [InferenceVerifier.sol](contracts/InferenceVerifier.sol) (multi-circuit Groth16 verifier with nonce replay protection, expiry, and Fiat–Shamir `batchVerify`), alongside reference [Groth16Verifier.sol](contracts/Groth16Verifier.sol) and optional [deploy_sepolia.js](scripts/deploy_sepolia.js).
  - Hardhat Mocha suite ([VerifiableInference.test.js](tests/contracts/VerifiableInference.test.js)): **4/4 passing** (`770 ms`), measuring real gas in [gas_results.json](benchmarks/gas_results.json): `verifyInference` `354,568–354,580` gas (constant across Small/Medium/Large), `batchVerify(5)` `753,123` gas (`57.52%` savings), `batchVerify(10)` `1,221,069` gas (`122,106.9` gas/proof, `65.56%` savings).
- **Phase 5 (Complete — Verified with `pytest`):**
  - Implemented canonical [MessageEnvelope](interop/envelope.py) (`ECDSA secp256k1` signing over protocol-invariant canonical JSON), four adapters (`MCP 2026-07-28`, `A2A 1.0.0`, `ACP compat-0.2`, `ANP 1.2`) + `CapabilityMatrix` ([adapters.py](interop/adapters.py)), and async FastAPI gateway ([gateway.py](interop/gateway.py)).
  - Verified all **16 pairwise translations**, signature survival across translations, `CapabilityMatrix` unsafe downgrade rejection (`422`), missing security metadata (`400`), signature tampering (`401`), expiry (`400`), and replay nonce rejection (`409`) in [test_interop.py](tests/test_interop.py) (**29/29** total `pytest` tests passing).
- **Phase 6 (Initial Benchmarks & Plots — Superseded by Phase 7 below):**
  - Initial repeated trials (`N=30/30/10`), gas receipts (pre-TaskAuth), and vector plots synced into `access.tex`.
- **Phase 7 (Complete — Peer-Review Hardening, Ablation & Expanded Verification):**
  - See [REVIEW_RESPONSE.md](REVIEW_RESPONSE.md) for the complete item-by-item response log covering both peer reviews.
  - Hardened [AgentRegistry.sol](contracts/AgentRegistry.sol) with `recordDisputedOutcome` (`onlyAdmin`) for failure counter `f_i`, and [InferenceVerifier.sol](contracts/InferenceVerifier.sol) with EIP-191 requester task authorization (`computeTaskAuthDigest`, low-`s` canonicalization) and domain-separated Fiat–Shamir `batchSeed`. Hardhat suite ([VerifiableInference.test.js](tests/contracts/VerifiableInference.test.js)): **6/6 passing** (invalid proofs tested at every batch index `0..4`, mixed VK, duplicate intra-batch nonce, reordered batch, cross-agent theft, `c_x'` swap, and malleable signature). Updated gas receipts in [gas_results.json](benchmarks/gas_results.json): `verifyInference` `365,752–365,776` gas, `batchVerify(5)` `795,824` (`56.48%` savings), `batchVerify(10)` `1,305,585` (`130,558.5/proof`, **`64.30%` savings**), full calldata breakdown (`416 B` inner ABI, `420 B` with selector, `740 B` wrapper tx data).
  - Added consumer output-opening check ([verify_output_opening.mjs](scripts/verify_output_opening.mjs), passed all 3 tiers) and Small-tier packing ablation ([small_unpacked.circom](circuits/small_unpacked.circom), [bench_ablation_packing.mjs](scripts/bench_ablation_packing.mjs) -> [ablation_packing.json](benchmarks/ablation_packing.json): `6x` fewer `c_theta` Poseidon calls, **`48.64%` fewer R1CS constraints**, `3.10x` smaller zkey, `1.80x` prove speedup).
  - Re-ran benchmarks: `bench_zk.mjs` at **`N=30` for all 3 tiers** (`Small 259.4 ms`, `Medium 899.7 ms`, `Large 2,669.3 ms`, `0` failures); `bench_quantization.py` with plaintext `float32`/fixed-point baselines (`N=100`/tier); `bench_interop.py` with `16/16` matrix, paired 95% bootstrap CIs (all 4 span zero), and 5 concurrent throughput runs (**`108.24 req/s` median**, IQR `0.25`, `p50 144.27 ms`, `p95 161.00 ms`, `0` failures).
  - Generated SHA-256 manifest ([artifact_manifest.json](benchmarks/artifact_manifest.json): **29 custom files, 4,755 non-empty LOC**), crisp vector [fig1_arch.pdf](benchmarks/plots/fig1_arch.pdf), [fig2_zk_scaling.pdf](benchmarks/plots/fig2_zk_scaling.pdf), and [fig3_gas_interop.pdf](benchmarks/plots/fig3_gas_interop.pdf), expanded [access.tex](../ACCESS_latex_template_20260513/access.tex) to **33 verified sequentially ordered references**, and recompiled `access.pdf`.
- **Phase 8 (Complete — Round-2 Review Hardening & C-DAC Author Finalization):**
  - Updated authorship to **Puneet Bakshi** (Scientist F, corresponding author), **Prabhat Karlekar** (Project Engineer), **Pradyumna Munjewar** (Project Engineer), and **Rishi Tirpude** (Knowledge Associate) at C-DAC, Pune; renamed plots to `fig1_arch.pdf` / `fig2_zk_scaling.pdf`.
- **Phase 9 (Complete — Dec. 2026 BN254 Advisory, Layer Ranges, `N=10` Batch Tests & E2E Trace):**
  - **Security notice:** Added explicit citation and disclosure of the **December 6, 2026 Ethereum Foundation BN254 security warning** (Drake & Sanso); BN254 is used strictly for experimental reproducibility, not production security.
  - Added measured per-layer quantized maxima ([layer_ranges.json](benchmarks/layer_ranges.json) via [measure_layer_ranges.py](benchmarks/measure_layer_ranges.py)), real end-to-end integrated trace ([e2e_trace.json](benchmarks/e2e_trace.json) via [demo_e2e_trace.js](scripts/demo_e2e_trace.js)), and expanded Hardhat tests to **7/7 passing** (testing invalid proofs at **every position `0..9` in `N=10`**, consumed nonce, bad sig, and expired item) — **36 total automated tests** (`7` Hardhat + `29` pytest) plus 12 negative tampering checks.
  - Updated [artifact_manifest.json](benchmarks/artifact_manifest.json) (**31 custom files, 5,119 non-empty LOC**), regenerated `fig1_arch.pdf` with generous margins, expanded [access.tex](../ACCESS_latex_template_20260513/access.tex) to **34 sequentially ordered verified references**, and recompiled `access.pdf`.

---

## 5. Quick Start Commands (Run Inside `verifiable-mas-zkp/`)

1. **Test the Python fixed-point reference across all 3 tiers:**
   ```powershell
   python -m unittest discover -s tests -v
   ```
2. **Generate witness seeds & compile all circuits (`--O2`):**
   ```powershell
   python scripts\generate_witness_inputs.py --tier all
   tools\circom.exe circuits\small.circom --O2 --r1cs --wasm --sym -o build\small -l node_modules
   tools\circom.exe circuits\medium.circom --O2 --r1cs --wasm --sym -o build\medium -l node_modules
   tools\circom.exe circuits\large.circom --O2 --r1cs --wasm --sym -o build\large -l node_modules
   ```
3. **Run Groth16 setup (from `build/ptau/pot16_final.ptau`) and prove/verify all tiers:**
   ```powershell
   node scripts\setup_tiers.mjs --tier all
   node scripts\run_tier_zk.mjs --tier all --prove
   ```
