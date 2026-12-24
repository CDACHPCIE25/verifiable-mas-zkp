# Peer-Review Response & Action Log (`verifiable-mas-zkp` / `Verifiable_MAS_ZKP.tex`)

> **Note:** Sections 1–5 below preserve the historical `v1.0.0` (`963a654`) audit trail. See **Section 6** at the bottom and [`README.md`](README.md) for the current **`v1.1.0` (`9dd0870`)** public release, updated authorship (**Prabhat Karlekar**, **Puneet Bakshi**, **Pradyumna Munjewar**, **Rishi Tirpude**, **Vinodh Kumar M**), and refreshed benchmarks.

This document tracks every technical, empirical, layout, citation, and editorial issue raised across the internal/independent reviews, with exact status and supporting artifact paths.

Legend: **Fixed in Code** | **Measured** | **Updated in Paper** | **Requires Human Author Action**

---

## 1. Evidence & Artifact Provenance

| Review Item | Status | Evidence / Notes |
| --- | --- | --- |
| Prototype source & LOC audit | **Fixed in Code / Measured** | `benchmarks/artifact_manifest.json` lists **29 custom source files, 4,755 non-empty LOC** (excluding dependencies, build outputs, and generated `Groth16Verifier.sol`) with SHA-256 hashes. |
| Circom / SnarkJS / `pot16` setup hashes | **Measured** | SHA-256 recorded for `mlp_inference.circom`, `small.circom`, `medium.circom`, `large.circom`, `small_unpacked.circom`, `pot16_final.ptau`, and all 4 `verification_key.json` files. |
| Public GitHub URL, release tag, commit hash | **Requires Human Author Action** | Placeholder left in `artifact_manifest.json`, Section VIII-B, and Appendix A; push repo publicly and paste URL/commit before upload. |

---

## 2. High-Priority Cryptographic & Contract Fixes

| Review Item | Status | Evidence / Notes |
| --- | --- | --- |
| Requester input-commitment (`c_x`) authorization & anti-front-running / agent-ID binding (`id_A`) | **Fixed in Code / Tested / Updated in Paper** | Added `requester` + `requesterSig` and domain-separated `computeTaskAuthDigest(...)` (binding `chainId`, `address(this)`, `agentId`, `modelVersion`, `c_theta`, `c_x`, `taskId`, `nonce`, `expiry`) with EIP-191 low-`s` canonical check in `contracts/InferenceVerifier.sol`. Tested against cross-agent proof theft, `c_x'` swap, forged signer, and high-`s` malleability in `tests/contracts/VerifiableInference.test.js`. |
| Consumer output commitment opening (`c_y`) | **Fixed in Code / Tested / Updated in Paper** | Added `scripts/verify_output_opening.mjs`; verified honest `c_y` opening matches `public.json` across `small`, `medium`, `large`, and rejects tampered `y`, `rho_y`, and domain tag. Documented in Algorithm 1 & Section V-B. |
| Privacy boundary (verifier/ledger vs. prover vs. network observers) | **Updated in Paper** | Explicitly separated in Section V-B (`\label{subsec:privacy-boundary}`). |
| Reputation `f_i` contradiction (revert rollback vs. Beta–Bernoulli) | **Fixed in Code / Tested / Updated in Paper** | Added `onlyAdmin` `recordDisputedOutcome(bytes32 agentId, bool success)` in `contracts/AgentRegistry.sol`. Tested `50 -> 66 -> 50`, failed `verifyInference` leaving `failures == 0` and nonce unconsumed, and unauthorized caller reverting with `NotAdmin`. |
| `batchVerify` precision, Fiat–Shamir transcript, atomic revert & expanded tests | **Fixed in Code / Tested / Updated in Paper** | Tightened `ecMul` accounting (`6 G1 ecMuls` for `IC_0..IC_5` + `5N` scalar mults + `2(N-1)` per-proof `ecMuls` for `-r_k A_k`, `r_k C_k` + `1` for `sumR * alpha`). Added exact batch pairing equation, domain-separated `batchSeed`, same-VK rule, and atomic revert note. Tested invalid proof at **every** index `0..4`, mixed VK (`MixedCircuitBatch`), duplicate intra-batch nonce (`ReplayNonce`), and reordered valid batch `[4,3,2,1,0]`. |
| Signed encoding mismatch (16-bit vs. 24-bit vs. 25-bit) | **Updated in Paper** | Separated canonical encodings in Section V-C; clarified `PackSigned16` also enforces `[-32768, 32767]` on outputs before `c_y` commitment, making `Num2Bits(25)` defense-in-depth. |
| Wrong Circom centered-signed soundness claim | **Fixed in Code / Updated in Paper** | Updated comment in `circuits/mlp_inference.circom` and removed unsound wording from Section V-D; clearly separated untrusted `<--` witness hints from R1CS range/equality soundness constraints. |
| Layerwise accumulator overflow bounds & rounding rule | **Updated in Paper** | Derived explicit bounds in Section V-D (`Layer 1 < 2^{35} << p/2`, `Layers 2–3 < 2^{45} << p/2`) and specified `numpy.rint` round-half-to-even quantization. |
| Poseidon construction & `"8x hashing constraints"` wording | **Fixed in Code / Measured / Updated in Paper** | Documented exact `circomlib` arity (`<=16` inputs/call), tags `1,2,3`, chaining, fixed-length streams, and entropy note. Built `circuits/small_unpacked.circom` + `scripts/bench_ablation_packing.mjs` -> `benchmarks/ablation_packing.json`: `6x` fewer `c_theta` permutation calls, **48.64% fewer R1CS constraints** (`6,526 -> 3,352`), **3.10x smaller zkey**, **1.80x proving speedup**. |
| `pot16` setup clarity & BLS12-381 `~126-bit` nuance | **Updated in Paper** | Clarified `pot16` (`2^16`), `LocalPhase2` non-production disclaimer, VK SHA-256 prefixes, and refined BLS12-381 to **~126-bit** citing IRTF CFRG Internet-Draft `draft-irtf-cfrg-pairing-friendly-curves`. |

---

## 3. Evaluation & Empirical Clarifications

| Review Item | Status | Evidence / Notes |
| --- | --- | --- |
| Large-tier sample size (`N=10 -> N=30`) & per-trial sum wording | **Measured / Updated in Paper** | Re-ran `benchmarks/bench_zk.mjs` at `N=30` for **all three tiers** (`0` failures): Small `259.4 ms (IQR 15.8)`, Medium `899.7 ms (IQR 87.5)`, Large `2,669.3 ms (IQR 131.0)`. Explicitly noted `totalProveMs` median is over per-trial sums. |
| Missing plaintext baselines & packing ablation (Sec. IX-E) | **Measured / Updated in Paper** | Added `float32` + fixed-point baselines (`N=100`/tier) in `benchmarks/quantization_eval.json` and packing ablation in `benchmarks/ablation_packing.json` (Table `tab:ablation`); removed stale proposal wording. |
| RQ2 mismatch (varying public-input count) | **Updated in Paper** | Narrowed RQ2 to circuit size and batch size `N` with fixed 5-signal public statements. |
| Iris sanity check & synthetic distributions | **Measured / Updated in Paper** | Documented Setosa linear separability, 70/30 stratified split, seed `42`, `StandardScaler`, `MLPClassifier` hyperparameters, `[-w_out,+w_out]` head, and `Uniform(-1.5, 1.5)` synthetic inputs. |
| Negative tests vs. formal soundness | **Updated in Paper** | Renamed to "12 constructed negative proof and tampering tests" (not formal soundness proof). |
| Local Hardhat EVM gas vs. public chain & calldata breakdown | **Measured / Updated in Paper** | Qualified all gas results as **local Hardhat EVM** (with EIP-191 TaskAuth): `365,756` Small, `130,558.5/proof` at `N=10` (**64.30% reduction**). Separated read-only `eth_call` (`Groth16Verifier.verifyProof`, `242,505`). Added exact byte breakdown: `256 B` proof + `160 B` 5 signals = `416 B` inner ABI, `420 B` with selector, `740 B` full `verifyInference` wrapper tx data, `128 B` compressed (not used by EIP-197 calldata). |
| Protocol conformance (`16/16`), paired bootstrap CI, multi-run throughput | **Measured / Updated in Paper** | `benchmarks/interop_summary.json` exports full `4x4` matrix (12 cross + 4 identity, `16/16` passed), paired differences + 95% bootstrap CIs (all 4 span zero!), and 5 independent concurrent runs (`108.24 req/s` median, IQR `0.25`, `p50 144.27 ms`, `p95 161.00 ms`, `0` failures). Qualified gateway as canonical-envelope prototype (not full native SDK conformance). |

---

## 4. Layout, Citations, and Editorial Fixes

| Review Item | Status | Evidence / Notes |
| --- | --- | --- |
| Abstract undefined acronyms & word count | **Updated in Paper** | Expanded MLP, R1CS, MCP, A2A, ACP, ANP, EVM; described BN254; qualified local Hardhat EVM; kept concise (<250 words). |
| Table 1 missing symbols & Algorithm arg order / prose refs | **Updated in Paper** | Added `s, S, B, r_i, q_i, \rho_*, t_exp, N, s_i, f_i, R_i, \alpha_0, \beta_0`; standardized `\Prove(pk, x_pub, w)`; referenced Algorithms 1–4 in prose; noted omitted hats. |
| p. 6 prime `p` overflow, p. 9 `Alg. 4` overflow, Table 3 wrap, Table 4 `API` header | **Updated in Paper** | Wrapped `p` in `split`, shortened `Alg. 4` labels (`AuthParse`, `CheckCompat`, etc.), widened Table 3 col 1 (`0.55\columnwidth`), renamed `API` -> `Protocol`, fixed `acknowledgement` -> `acknowledgment`. |
| Vector Fig. 1 (`fig1_arch.pdf`) & Fig. 3(b) legend clipping | **Fixed in Code / Verified** | Regenerated vector `fig1_arch.pdf` (renamed neutrally; Matplotlib math `$c_x$`, `$(y, \rho_y)$`, `$(\theta, x)$`, `ACP (legacy compat.)`, `TaskAuth EIP-191`, `recordDisputedOutcome`), `fig2_zk_scaling.pdf` (`N=30`), and `fig3_gas_interop.pdf` (Panel (a) labeled local Hardhat EVM; Panel (b) legend cleanly above plot, caption notes difference of medians vs. Table paired medians). |
| Expanded references (`13 -> 33`), sequential order & DOIs | **Updated in Paper** | Fixed Pinocchio (`parno2013pinocchio` `10.1109/SP.2013.47`) vs. TinyRAM/libsnark (`bensasson2014`); fixed `DeCoAgent` & `Mrabet` titles; added `Circom` DOI (`10.1109/TDSC.2022.3232813`), verified `vCNN` (`10.1109/TDSC.2023.3348760`), added 2026 IEEE TNSE (`qi2026tnse`, `10.1109/TNSE.2026.3659486`), updated `draft-irtf-cfrg-pairing-friendly-curves-16` (Nov. 2026), added `Accessed: Dec. 23, 2026.` on all `[Online]` items, added `tab:related_mas`, and strictly reordered `[1]..[33]` by first appearance. |
| Canonical `tau`/`nu`, 24-bit quotient domain, `Com_d`, `batchVerify` Algorithm | **Updated in Paper** | Specified `0 <= tau, nu < p` (128-bit recommended); separated mod-`p` non-wraparound from restricted pre-activation domain (`|w|,|x|,|b| <= 16,000` sufficient for Layer 1); defined `Com_d` binding vs. hiding; added `Algorithm` (`alg:batch`) with full-array `batchSeed` transcript & immutable-VK caveat; removed "anti-front-running" claim and separated requester auth from agent-key execution proof. |
| Numerical & prose precision checks | **Updated in Paper** | Fixed "four" -> "three" encodings; reconciled `365,744` batch baseline in Table `tab:gas`; corrected overhead ratios (`1.09e4–1.13e4x` vs. fixed-point; `4.0e4–3.71e5x` vs. `float32`); distinguished witness+prove total in Abstract & Table `tab:ablation`; replaced "zero overhead" with "no statistically significant paired median difference detected"; used "16/16 canonical-envelope functional translation checks"; added `Intel Core Ultra 5 125H`, `10.0.26300.0`, power plan, 5 per-run throughput values, Iris calibration caveat, `12` negative checks separate from `35` automated tests, and `onlyAdmin`/Sybil governance rows in `tab:attacks`. |
| Authorship, biographies, placeholders, stale JPEGs | **Updated in Paper** | Updated to **Puneet Bakshi** (Scientist F, sole corresponding author), **Prabhat Karlekar**, **Pradyumna Munjewar**, **Rishi Tirpude** (all C-DAC, Pune) with verified ORCIDs, compact bios grouped cleanly via `\vfill\newpage`, zero placeholders, clean `pytest tests -v` in Appendix A, specific AI-use + Grammarly + HPC I&E Group acknowledgment (`Sections I–XII and Appendix A`), and stale JPEGs/PNGs removed from `ACCESS_latex_template_20260513/`. |

---

## 5. Phase 9 Additions (Dec. 2026 BN254 Advisory & Round-3 Audit)

| Review Item | Status | Evidence / Notes |
| --- | --- | --- |
| Dec. 6, 2026 Ethereum Foundation BN254 security advisory | **Updated in Paper** | Cited Drake & Sanso (Ethereum Foundation Blog, Dec. 6, 2026) in Abstract, Sec. III-B, Sec. X-C, and Conclusion; BN254 explicitly framed as experimental reproducibility only, not production security. Noted EIP-2537 Final on Ethereum Mainnet (Pectra, May 2025) while target L2s/chains require individual verification. |
| Per-layer actual quantized range measurements | **Measured / Updated in Paper** | Added `benchmarks/measure_layer_ranges.py` -> `benchmarks/layer_ranges.json` and Table `tab:layer_ranges` (9 layers across 3 tiers, 101 inputs each; max `|z| <= 1,531` vs. `2^24 = 16,777,216`). |
| Real end-to-end integrated trace (MCP -> A2A -> Groth16 -> Hardhat -> Consumer opening) | **Fixed in Code / Measured / Updated in Paper** | Added `scripts/demo_e2e_trace.js` -> `benchmarks/e2e_trace.json` (`taskId=1001`, `nonce=1`, identical canonical digest `0x1097ba99...`, tx `0xf566987f...`, `365,744` gas, rep `50 -> 66`, output opening `true`). |
| `N=10` invalid-proof tests at every index `0..9` + batch edge cases | **Fixed in Code / Verified / Updated in Paper** | Added 7th Hardhat test in `tests/contracts/VerifiableInference.test.js` (**7/7 passing** = **36 automated tests** total + 12 negative tampering checks + 3-tier opening checks). |
| Concrete `access_3.pdf` fixes (Alg. 4 jump, Eq. 19 overflow, `>= R` vs `>= p`, `fig1_arch.pdf` margin, bio column split) | **Fixed in Code / Updated in Paper** | Replaced hardcoded step jump with `\If{N=1}...\Else...\EndIf`, split Eq. (19)–(20) into `align`, changed `>= R` to `>= p`, widened `fig1_arch.pdf` padding, added `\vfill\newpage` before bios, tightened `No` -> `Not reported` in related-work tables, noted `payload` already signed in `canonical_signing_dict`, noted modulo bias / `onlyAdmin` VK caveats, and fixed `Sections I–XII`. |
| Authorship transition & public GitHub push | **Requires Human Author Action** | Confirm internally with former collaborators, verify `CDACHPCIE25/verifiable-mas-zkp` is created public, and run `git push -u origin main --tags`. |
| Consolidated AI disclosure & factual Appendix A | **Updated in Paper** | Replaced repetitive drafting lines with one transparent disclosure in Acknowledgment; rewrote Appendix A as factual Artifact Manifest. |
| `VOLUME 11, 2023` footer | **Template default** | Hard-coded inside `ieeeaccess.cls`; IEEE production replaces volume/year/DOI upon acceptance. |
| Institutional support confirmation, author degrees/ORCIDs/photos, optional Sepolia deploy | **Completed / Deferred** | C-DAC, Pune HPC I&E Group affiliation confirmed; optional Sepolia deploy deferred. |

---

## 6. Release `v1.1.0` (`9dd0870`) — Peer-Review Hardening & Final Submission State

| Item | Status | Evidence / Notes |
| --- | --- | --- |
| Agent-controller output endorsement (`agentSig`) | **Fixed in Code / Tested** | Added `getAgentController` in `contracts/AgentRegistry.sol` and `computeAgentEndorsementDigest(taskAuthDigest, cY)` (`InvalidAgentEndorsement`) in `contracts/InferenceVerifier.sol`. |
| Requester-scoped nonces & `MAX_BATCH_SIZE` | **Fixed in Code / Tested** | Namespaced `usedNonces[requester][agentId][nonce]` (prevents cross-requester nonce griefing) and enforced `MAX_BATCH_SIZE = 32` (`BatchTooLarge`). |
| Expanded tests & randomized invariant check | **Verified** | **37 automated tests** (`8/8` Hardhat Mocha incl. wrong-agent/wrong-`c_y` endorsement, nonce isolation, `BatchTooLarge`, and 25-step seeded randomized invariant check + `29/29` `pytest`) + `12` negative tampering checks + 3-tier opening checks. |
| Updated gas receipts & E2E trace (`dual EIP-191`) | **Measured** | `verifyInference` `374,932–374,976` gas (`900 B` wrapper tx); `batchVerify(5)` `836,577` (`55.37%` saved); `batchVerify(10)` `1,385,326` (`138,532.6/proof`, **`63.05%` saved**); E2E trace tx `0x5b040a35...158231` (**`374,900` gas**, `matchesEventCy: true`). |
| Interleaved packing ablation & logit margins | **Measured** | `scripts/bench_ablation_packing.mjs` interleaved alternating order: `502.30 ms` vs. `1,057.94 ms` (**`2.11x`** ratio / **`2.08x`** paired; `-48.64%` R1CS, `3.10x` zkey, `6x` `c_theta` calls). `benchmarks/bench_quantization.py` added logit margins (Iris `10.16 / 5.75`; synthetic min `0.0013 / 0.0046 / 0.0004`). |
| Interop microbenchmark, sig-off ablation & MDE | **Measured** | Pure translation **`20.4–21.9 µs`** (`N=1,000`/pair); sig-off HTTP **`2.99–3.24 ms`**; full-HTTP pooled medians **`12.972 / 13.530 ms`** (MDE `1.01–1.20 ms`); throughput **`53.64 req/s`** (`0` failures). |
| Reputation reframed as verified-task counter | **Updated in Paper / README** | Explicitly noted self-issuance cost (~`\$679` for `R=99` at batch-10 gas; cents on an L2); staked/decaying requester reputation parked in future work. |
| Bibliography & manuscript polish (`Verifiable_MAS_ZKP.tex`) | **Updated in Paper** | **38 sequential references** (`[eip2537]` authors fixed to Vlasov, Olson, Stokes, Sanso; pages added for `zkCNN`, `Mystique`, `Nova`, `Beta`; added `ZKML`, `zkLLM`, `ERC-8004`, `DAO-Agent`); neutral Tables 1–2; analytical EIP-2537 pairing-gas note; Enago IEEE-style edits (`nonzero`, `noninteractive`, `nonempty`, `submillisecond`, `multilayer`, etc.); **16 pages**, `0` body overflows. |
| Final 5-author list & public release | **Completed** | **Prabhat Karlekar** *(Corresponding Author, `kprabhat@cdac.in`)*, **Puneet Bakshi**, **Pradyumna Munjewar**, **Rishi Tirpude**, and **Vinodh Kumar M** — HPC I&E Group, C-DAC, Pune. Code/logs pushed live to GitHub (`v1.1.0`, commit `9dd0870`). |
