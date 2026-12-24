/**
 * Packing ablation benchmark on Small tier (4->8->4->2, 86 parameters):
 * Compares 8-value packed Poseidon (circuits/small.circom) vs unpacked Poseidon
 * (circuits/small_unpacked.circom, identical Num2Bits(16) range checks, 1 element/slot).
 */

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { buildPoseidon } from "circomlibjs";
import * as snarkjs from "snarkjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, "..");
const PTAU_PATH = path.join(REPO_ROOT, "build", "ptau", "pot16_final.ptau");
const TRIALS = 30;

function quantile(sorted, q) {
  const pos = (sorted.length - 1) * q;
  const base = Math.floor(pos);
  const rest = pos - base;
  return sorted[base + 1] !== undefined
    ? sorted[base] + rest * (sorted[base + 1] - sorted[base])
    : sorted[base];
}

function summarize(values) {
  const sorted = [...values].sort((a, b) => a - b);
  return {
    n: sorted.length,
    median: Number(quantile(sorted, 0.5).toFixed(3)),
    iqr: Number((quantile(sorted, 0.75) - quantile(sorted, 0.25)).toFixed(3)),
    p95: Number(quantile(sorted, 0.95).toFixed(3)),
  };
}

function poseidonCommitStream(poseidon, tag, elems, rho) {
  const F = poseidon.F;
  const stream = [BigInt(tag), ...elems.map((v) => BigInt(v)), BigInt(rho)];
  if (stream.length <= 16) {
    return F.toString(poseidon(stream));
  }
  let state = poseidon(stream.slice(0, 16));
  for (let offset = 16; offset < stream.length; offset += 15) {
    const chunk = stream.slice(offset, Math.min(offset + 15, stream.length));
    state = poseidon([state, ...chunk]);
  }
  return F.toString(state);
}

function countPoseidonCalls(numElems) {
  const m = numElems + 2; // [tag, ...elems, rho]
  if (m <= 16) return 1;
  return 1 + Math.ceil((m - 16) / 15);
}

async function benchInterleaved(packedCfg, unpackedCfg) {
  const packedInfo = await snarkjs.r1cs.info(packedCfg.r1csPath);
  const unpackedInfo = await snarkjs.r1cs.info(unpackedCfg.r1csPath);
  const packedVkey = JSON.parse(fs.readFileSync(packedCfg.vkeyPath, "utf8"));
  const unpackedVkey = JSON.parse(fs.readFileSync(unpackedCfg.vkeyPath, "utf8"));

  async function runOne(cfg, vkey, taskId, nonce) {
    const trialInput = { ...cfg.input, task_id: String(taskId), nonce: String(nonce) };
    const wtns = { type: "mem" };
    const t0 = performance.now();
    await snarkjs.wtns.calculate(trialInput, cfg.wasmPath, wtns);
    const { proof, publicSignals } = await snarkjs.groth16.prove(cfg.zkeyPath, wtns);
    const t1 = performance.now();
    const ok = await snarkjs.groth16.verify(vkey, publicSignals, proof);
    const t2 = performance.now();
    if (!ok) throw new Error(`Verification failed for ${cfg.label} trial ${nonce}`);
    return { total: t1 - t0, verify: t2 - t1 };
  }

  // Two warm-ups per variant
  for (let w = 0; w < 2; w++) {
    await runOne(packedCfg, packedVkey, 19000 + w, w + 1);
    await runOne(unpackedCfg, unpackedVkey, 19500 + w, w + 1);
  }

  const pTotal = [], pVerify = [], uTotal = [], uVerify = [], ratios = [];
  for (let i = 1; i <= TRIALS; i++) {
    let pr, ur;
    if (i % 2 === 1) {
      pr = await runOne(packedCfg, packedVkey, 20000 + i, i);
      ur = await runOne(unpackedCfg, unpackedVkey, 30000 + i, i);
    } else {
      ur = await runOne(unpackedCfg, unpackedVkey, 30000 + i, i);
      pr = await runOne(packedCfg, packedVkey, 20000 + i, i);
    }
    pTotal.push(pr.total);
    pVerify.push(pr.verify);
    uTotal.push(ur.total);
    uVerify.push(ur.verify);
    ratios.push(ur.total / pr.total);
  }

  return {
    packedRes: {
      variant: packedCfg.label,
      constraints: packedInfo.nConstraints,
      vars: packedInfo.nVars,
      zkeyBytes: fs.statSync(packedCfg.zkeyPath).size,
      totalProveMs: summarize(pTotal),
      verifyMs: summarize(pVerify),
    },
    unpackedRes: {
      variant: unpackedCfg.label,
      constraints: unpackedInfo.nConstraints,
      vars: unpackedInfo.nVars,
      zkeyBytes: fs.statSync(unpackedCfg.zkeyPath).size,
      totalProveMs: summarize(uTotal),
      verifyMs: summarize(uVerify),
    },
    pairedSpeedupMedian: Number(quantile([...ratios].sort((a, b) => a - b), 0.5).toFixed(2)),
  };
}

async function main() {
  const poseidon = await buildPoseidon();

  const smallDir = path.join(REPO_ROOT, "build", "small");
  const unpDir = path.join(REPO_ROOT, "build", "small_unpacked");
  const seed = JSON.parse(fs.readFileSync(path.join(smallDir, "witness_seed.json"), "utf8"));
  const packedInput = JSON.parse(fs.readFileSync(path.join(smallDir, "input.json"), "utf8"));

  // Build unpacked zkey from pot16_final.ptau
  const unpR1cs = path.join(unpDir, "small_unpacked.r1cs");
  const unpWasm = path.join(unpDir, "small_unpacked_js", "small_unpacked.wasm");
  const unpZkey0 = path.join(unpDir, "small_unpacked_0000.zkey");
  const unpZkey = path.join(unpDir, "small_unpacked_final.zkey");
  const unpVkey = path.join(unpDir, "verification_key.json");

  await snarkjs.zKey.newZKey(unpR1cs, PTAU_PATH, unpZkey0);
  await snarkjs.zKey.contribute(
    unpZkey0,
    unpZkey,
    "LocalPhase2",
    "verifiable-mas-zkp-small-unpacked-seed"
  );
  const vkeyObj = await snarkjs.zKey.exportVerificationKey(unpZkey);
  fs.writeFileSync(unpVkey, JSON.stringify(vkeyObj, null, 2));

  // Unpacked commitments over shifted (+32768) 16-bit elements
  const sigs = seed.circuit_signals;
  const flatTheta = [];
  for (const row of sigs.w1) for (const v of row) flatTheta.push(BigInt(v) + 32768n);
  for (const v of sigs.b1) flatTheta.push(BigInt(v) + 32768n);
  for (const row of sigs.w2) for (const v of row) flatTheta.push(BigInt(v) + 32768n);
  for (const v of sigs.b2) flatTheta.push(BigInt(v) + 32768n);
  for (const row of sigs.w3) for (const v of row) flatTheta.push(BigInt(v) + 32768n);
  for (const v of sigs.b3) flatTheta.push(BigInt(v) + 32768n);

  const flatX = sigs.x.map((v) => BigInt(v) + 32768n);
  const ySigned = seed.y_raw_signed ?? seed.expected_output_signed;
  let flatY;
  if (ySigned) {
    flatY = ySigned.map((v) => BigInt(v) + 32768n);
  } else {
    // Unpack small y (2 outputs packed into 1 element)
    const yp = BigInt(seed.y_packed[0]);
    flatY = [yp & 65535n, (yp >> 16n) & 65535n];
  }

  const unpInput = {
    ...sigs,
    c_theta: poseidonCommitStream(poseidon, seed.tags.model, flatTheta, sigs.rho_theta),
    c_x: poseidonCommitStream(poseidon, seed.tags.input, flatX, sigs.rho_x),
    c_y: poseidonCommitStream(poseidon, seed.tags.output, flatY, sigs.rho_y),
  };

  const { packedRes, unpackedRes, pairedSpeedupMedian } = await benchInterleaved(
    {
      label: "packed_8_per_elem",
      r1csPath: path.join(smallDir, "small.r1cs"),
      wasmPath: path.join(smallDir, "small_js", "small.wasm"),
      zkeyPath: path.join(smallDir, "small_final.zkey"),
      vkeyPath: path.join(smallDir, "verification_key.json"),
      input: packedInput,
    },
    {
      label: "unpacked_1_per_elem",
      r1csPath: unpR1cs,
      wasmPath: unpWasm,
      zkeyPath: unpZkey,
      vkeyPath: unpVkey,
      input: unpInput,
    }
  );

  const packedCalls = {
    theta: countPoseidonCalls(seed.theta_packed.length),
    x: countPoseidonCalls(seed.x_packed.length),
    y: countPoseidonCalls(seed.y_packed.length),
  };
  const unpackedCalls = {
    theta: countPoseidonCalls(flatTheta.length),
    x: countPoseidonCalls(flatX.length),
    y: countPoseidonCalls(flatY.length),
  };

  const out = {
    tier: "small",
    schedule: "interleaved_alternating_order",
    dims: [4, 8, 4, 2],
    params: flatTheta.length,
    trialsPerVariant: TRIALS,
    poseidonPermutationCalls: {
      packed: { ...packedCalls, total: packedCalls.theta + packedCalls.x + packedCalls.y },
      unpacked: { ...unpackedCalls, total: unpackedCalls.theta + unpackedCalls.x + unpackedCalls.y },
      thetaCallReductionFactor: Number((unpackedCalls.theta / packedCalls.theta).toFixed(2)),
    },
    packed: packedRes,
    unpacked: unpackedRes,
    constraintReductionAbsolute: unpackedRes.constraints - packedRes.constraints,
    constraintReductionPct: Number(
      ((1 - packedRes.constraints / unpackedRes.constraints) * 100).toFixed(2)
    ),
    proveSpeedupFactor: Number(
      (unpackedRes.totalProveMs.median / packedRes.totalProveMs.median).toFixed(2)
    ),
    pairedSpeedupMedian,
  };

  const outPath = path.join(REPO_ROOT, "benchmarks", "ablation_packing.json");
  fs.writeFileSync(outPath, JSON.stringify(out, null, 2));
  console.log(JSON.stringify(out, null, 2));
}

main()
  .catch((err) => {
    console.error(err);
    process.exitCode = 1;
  })
  .finally(async () => {
    if (globalThis.curve_bn128?.terminate) {
      await globalThis.curve_bn128.terminate();
    }
    process.exit(process.exitCode ?? 0);
  });
