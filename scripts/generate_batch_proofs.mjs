/**
 * Generate N=10 distinct valid Small-tier Groth16 proofs (nonces 1..10)
 * saved to build/small/batch_proofs.json for authentic on-chain batchVerify testing.
 */
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { buildPoseidon } from "circomlibjs";
import * as snarkjs from "snarkjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, "..");
const SMALL_BUILD = path.join(REPO_ROOT, "build", "small");

function poseidonCommitPacked(poseidon, tag, packedElems, rho) {
  const F = poseidon.F;
  const stream = [BigInt(tag), ...packedElems.map((v) => BigInt(v)), BigInt(rho)];
  return F.toString(poseidon(stream));
}

async function main() {
  const seed = JSON.parse(
    fs.readFileSync(path.join(SMALL_BUILD, "witness_seed.json"), "utf8")
  );
  const wasmPath = path.join(SMALL_BUILD, "small_js", "small.wasm");
  const zkeyPath = path.join(SMALL_BUILD, "small_final.zkey");
  const poseidon = await buildPoseidon();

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

  const proofs = [];
  for (let i = 1; i <= 10; i++) {
    const inp = {
      c_theta,
      c_x,
      c_y,
      ...seed.circuit_signals,
      task_id: String(2000 + i),
      nonce: String(i),
    };
    const { proof, publicSignals } = await snarkjs.groth16.fullProve(
      inp,
      wasmPath,
      zkeyPath
    );
    const calldataRaw = await snarkjs.groth16.exportSolidityCallData(proof, publicSignals);
    const [pA, pB, pC, pubSignals] = JSON.parse(`[${calldataRaw}]`);
    proofs.push({ pA, pB, pC, pubSignals });
  }

  const outPath = path.join(SMALL_BUILD, "batch_proofs.json");
  fs.writeFileSync(outPath, JSON.stringify({ c_theta, proofs }, null, 2));
  console.log(`Generated ${proofs.length} distinct Groth16 proofs at ${outPath}`);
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
