/**
 * Consumer-side output commitment opening verification.
 * Demonstrates that given (y_quantized, rho_y) and public signal c_y from a verified
 * Groth16 proof, the consumer independently checks Poseidon(TAG_Y=3, pack(y_signed), rho_y) == c_y
 * and rejects tampered outputs or wrong opening randomness.
 */

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { buildPoseidon } from "circomlibjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, "..");

function packSigned16(vals) {
  const packed = [];
  for (let g = 0; g < vals.length; g += 8) {
    let acc = 0n;
    let shift = 1n;
    for (let slot = 0; slot < 8; slot++) {
      const idx = g + slot;
      if (idx < vals.length) {
        const v = BigInt(vals[idx]);
        if (v < -32768n || v > 32767n) {
          throw new Error(`Value out of signed 16-bit range: ${v}`);
        }
        acc += (v + 32768n) * shift;
      }
      shift *= 65536n;
    }
    packed.push(acc);
  }
  return packed;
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

async function main() {
  const poseidon = await buildPoseidon();
  const report = {};
  let allPassed = true;

  for (const tier of ["small", "medium", "large"]) {
    const buildDir = path.join(REPO_ROOT, "build", tier);
    const seed = JSON.parse(fs.readFileSync(path.join(buildDir, "witness_seed.json"), "utf8"));
    const pub = JSON.parse(fs.readFileSync(path.join(buildDir, "public.json"), "utf8"));
    const committedCy = String(pub[2]);
    const ySigned = seed.y_raw_signed ?? seed.expected_output_signed;
    const rhoY = BigInt(seed.circuit_signals.rho_y);
    const tagY = Number(seed.tags.output);

    const packedHonest = ySigned ? packSigned16(ySigned) : seed.y_packed.map(BigInt);
    const recomputedCy = poseidonCommitPacked(poseidon, tagY, packedHonest, rhoY);
    const honestMatch = recomputedCy === committedCy;

    // Tamper first packed element (+1) or first signed output (+1)
    const tamperedPacked = [...packedHonest];
    tamperedPacked[0] = tamperedPacked[0] + 1n;
    const tamperedYRejected =
      poseidonCommitPacked(poseidon, tagY, tamperedPacked, rhoY) !== committedCy;

    // Tamper opening randomness rho_y (+1)
    const tamperedRhoRejected =
      poseidonCommitPacked(poseidon, tagY, packedHonest, rhoY + 1n) !== committedCy;

    // Wrong domain tag (tag 2 instead of tag 3)
    const wrongTagRejected =
      poseidonCommitPacked(poseidon, 2, packedHonest, rhoY) !== committedCy;

    const ok = honestMatch && tamperedYRejected && tamperedRhoRejected && wrongTagRejected;
    if (!ok) allPassed = false;
    report[tier] = {
      committedCyPrefix: committedCy.slice(0, 16),
      honestMatch,
      tamperedYRejected,
      tamperedRhoRejected,
      wrongTagRejected,
    };
  }

  console.log(JSON.stringify(report, null, 2));
  if (!allPassed) process.exitCode = 1;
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
