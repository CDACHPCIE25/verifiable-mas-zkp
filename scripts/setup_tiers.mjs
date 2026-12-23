/**
 * Run Groth16 circuit-specific setup (zkey new + contribute + verification_key export)
 * from build/ptau/pot16_final.ptau and cleanly terminate worker threads.
 */

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import * as snarkjs from "snarkjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, "..");
const PTAU_PATH = path.join(REPO_ROOT, "build", "ptau", "pot16_final.ptau");
const VALID_TIERS = ["small", "medium", "large"];

function parseTiers(argv) {
  let tier = "all";
  const idx = argv.indexOf("--tier");
  if (idx !== -1 && idx + 1 < argv.length) {
    tier = argv[idx + 1];
  }
  if (tier !== "all" && !VALID_TIERS.includes(tier)) {
    throw new Error(`Invalid --tier ${tier}`);
  }
  return tier === "all" ? VALID_TIERS : [tier];
}

async function setupTier(tier) {
  const buildDir = path.join(REPO_ROOT, "build", tier);
  const r1csPath = path.join(buildDir, `${tier}.r1cs`);
  const zkey0 = path.join(buildDir, `${tier}_0000.zkey`);
  const zkeyFinal = path.join(buildDir, `${tier}_final.zkey`);
  const vkeyPath = path.join(buildDir, "verification_key.json");

  if (!fs.existsSync(r1csPath)) {
    throw new Error(`Missing R1CS: ${r1csPath}`);
  }

  const t0 = performance.now();
  await snarkjs.zKey.newZKey(r1csPath, PTAU_PATH, zkey0);
  await snarkjs.zKey.contribute(
    zkey0,
    zkeyFinal,
    "LocalPhase2",
    `verifiable-mas-zkp-${tier}-seed`
  );
  const vkey = await snarkjs.zKey.exportVerificationKey(zkeyFinal);
  fs.writeFileSync(vkeyPath, JSON.stringify(vkey, null, 2));
  const setupMs = performance.now() - t0;

  return {
    tier,
    setupMs: Number(setupMs.toFixed(2)),
    zkeyBytes: fs.statSync(zkeyFinal).size,
    vkeyBytes: fs.statSync(vkeyPath).size,
  };
}

async function main() {
  if (!fs.existsSync(PTAU_PATH)) {
    throw new Error(`Missing Powers of Tau file: ${PTAU_PATH}`);
  }
  const tiers = parseTiers(process.argv.slice(2));
  const summary = [];
  for (const tier of tiers) {
    const res = await setupTier(tier);
    console.log("KEY_READY:", JSON.stringify(res));
    summary.push(res);
  }
  console.log("ALL_KEYS_READY:", JSON.stringify(summary));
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
