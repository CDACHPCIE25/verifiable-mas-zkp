/**
 * Parameterized Groth16 runner & soundness verifier for small, medium, and large tiers.
 *
 * Usage:
 *   node scripts/run_tier_zk.mjs --tier medium
 *   node scripts/run_tier_zk.mjs --tier medium --prove
 *   node scripts/run_tier_zk.mjs --tier all --prove
 */

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { buildPoseidon } from "circomlibjs";
import * as snarkjs from "snarkjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, "..");
const VALID_TIERS = ["small", "medium", "large"];

function parseArgs(argv) {
  let tier = "small";
  const prove = argv.includes("--prove");
  const idx = argv.indexOf("--tier");
  if (idx !== -1 && idx + 1 < argv.length) {
    tier = argv[idx + 1];
  }
  if (tier !== "all" && !VALID_TIERS.includes(tier)) {
    throw new Error(`Invalid --tier ${tier}. Expected one of: ${VALID_TIERS.join(", ")}, all`);
  }
  return { tiers: tier === "all" ? VALID_TIERS : [tier], prove };
}

function poseidonCommitPacked(poseidon, tag, packedElems, rho) {
  const F = poseidon.F;
  const stream = [BigInt(tag), ...packedElems.map((v) => BigInt(v)), BigInt(rho)];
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

async function runTier(poseidon, tier, prove) {
  const buildDir = path.join(REPO_ROOT, "build", tier);
  const seedPath = path.join(buildDir, "witness_seed.json");
  if (!fs.existsSync(seedPath)) {
    throw new Error(
      `Missing ${seedPath}. Run: python scripts/generate_witness_inputs.py --tier ${tier}`
    );
  }

  const seed = JSON.parse(fs.readFileSync(seedPath, "utf8"));
  const c_theta = poseidonCommitPacked(
    poseidon,
    seed.tags.model,
    seed.theta_packed,
    seed.circuit_signals.rho_theta
  );
  const c_x = poseidonCommitPacked(
    poseidon,
    seed.tags.input,
    seed.x_packed,
    seed.circuit_signals.rho_x
  );
  const c_y = poseidonCommitPacked(
    poseidon,
    seed.tags.output,
    seed.y_packed,
    seed.circuit_signals.rho_y
  );

  const circuitInput = { c_theta, c_x, c_y, ...seed.circuit_signals };
  const inputPath = path.join(buildDir, "input.json");
  fs.writeFileSync(inputPath, JSON.stringify(circuitInput, null, 2));

  if (!prove) {
    return { tier, dims: seed.dims, inputPath, c_theta, c_x, c_y };
  }

  const wasmPath = path.join(buildDir, `${tier}_js`, `${tier}.wasm`);
  const zkeyPath = path.join(buildDir, `${tier}_final.zkey`);
  const vkeyPath = path.join(buildDir, "verification_key.json");
  if (!fs.existsSync(wasmPath) || !fs.existsSync(zkeyPath) || !fs.existsSync(vkeyPath)) {
    throw new Error(`Missing compiled wasm/zkey/verification_key in ${buildDir}`);
  }

  const t0 = performance.now();
  const { proof, publicSignals } = await snarkjs.groth16.fullProve(
    circuitInput,
    wasmPath,
    zkeyPath
  );
  const proveMs = performance.now() - t0;

  const proofPath = path.join(buildDir, "proof.json");
  const publicPath = path.join(buildDir, "public.json");
  const proofJson = JSON.stringify(proof, null, 2);
  const publicJson = JSON.stringify(publicSignals, null, 2);
  fs.writeFileSync(proofPath, proofJson);
  fs.writeFileSync(publicPath, publicJson);

  const vkey = JSON.parse(fs.readFileSync(vkeyPath, "utf8"));
  const t1 = performance.now();
  const validProofAccepted = await snarkjs.groth16.verify(vkey, publicSignals, proof);
  const verifyMs = performance.now() - t1;

  // Negative 1: tamper public commitment c_y
  const tamperedSignals = [...publicSignals];
  tamperedSignals[2] = (BigInt(tamperedSignals[2]) + 1n).toString();
  const tamperedSignalRejected = !(await snarkjs.groth16.verify(
    vkey,
    tamperedSignals,
    proof
  ));

  // Negative 2: tamper proof point pi_a[0]
  const tamperedProof = structuredClone(proof);
  tamperedProof.pi_a[0] = (BigInt(tamperedProof.pi_a[0]) + 1n).toString();
  const tamperedProofRejected = !(await snarkjs.groth16.verify(
    vkey,
    publicSignals,
    tamperedProof
  ));

  // Negative 3: tamper weight against honest c_theta
  let tamperedWeightRejected = false;
  try {
    const badWeightInput = structuredClone(circuitInput);
    badWeightInput.w1[0][0] = (BigInt(badWeightInput.w1[0][0]) + 1n).toString();
    await snarkjs.groth16.fullProve(badWeightInput, wasmPath, zkeyPath);
  } catch {
    tamperedWeightRejected = true;
  }

  // Negative 4: tamper input x against honest c_x
  let tamperedInputRejected = false;
  try {
    const badXInput = structuredClone(circuitInput);
    badXInput.x[0] = (BigInt(badXInput.x[0]) + 1n).toString();
    await snarkjs.groth16.fullProve(badXInput, wasmPath, zkeyPath);
  } catch {
    tamperedInputRejected = true;
  }

  const calldataStr = await snarkjs.groth16.exportSolidityCallData(proof, publicSignals);

  const ok =
    validProofAccepted &&
    tamperedSignalRejected &&
    tamperedProofRejected &&
    tamperedWeightRejected &&
    tamperedInputRejected;
  if (!ok) {
    process.exitCode = 1;
  }

  return {
    tier,
    dims: seed.dims,
    params: seed.theta_raw_count,
    proveMs: Number(proveMs.toFixed(2)),
    verifyMs: Number(verifyMs.toFixed(2)),
    proofJsonBytes: Buffer.byteLength(proofJson, "utf8"),
    publicJsonBytes: Buffer.byteLength(publicJson, "utf8"),
    solidityCalldataChars: calldataStr.length,
    validProofAccepted,
    negativeTests: {
      tamperedSignalRejected,
      tamperedProofRejected,
      tamperedWeightRejected,
      tamperedInputRejected,
    },
  };
}

async function main() {
  const { tiers, prove } = parseArgs(process.argv.slice(2));
  const poseidon = await buildPoseidon();
  const results = [];
  for (const tier of tiers) {
    results.push(await runTier(poseidon, tier, prove));
  }
  console.log(JSON.stringify(results.length === 1 ? results[0] : results, null, 2));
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
