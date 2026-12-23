/**
 * Automated ZK proving & verification benchmark suite.
 * Runs warm-up + N=30 trials across Small, Medium, and Large tiers by default.
 * Records witness time, proving time, total time, verify time, proof/calldata sizes,
 * peak RSS memory, and exact median / IQR / p95 / mean / std statistics.
 */

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import * as snarkjs from "snarkjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, "..");
const BENCH_DIR = path.join(REPO_ROOT, "benchmarks");

function parseCounts(argv) {
  const counts = { small: 30, medium: 30, large: 30 };
  for (const tier of ["small", "medium", "large"]) {
    const idx = argv.indexOf(`--${tier}`);
    if (idx !== -1 && idx + 1 < argv.length) {
      counts[tier] = Number(argv[idx + 1]);
    }
  }
  return counts;
}

function quantile(sorted, q) {
  if (sorted.length === 0) return 0;
  const pos = (sorted.length - 1) * q;
  const base = Math.floor(pos);
  const rest = pos - base;
  if (sorted[base + 1] !== undefined) {
    return sorted[base] + rest * (sorted[base + 1] - sorted[base]);
  }
  return sorted[base];
}

function summarize(values) {
  const sorted = [...values].sort((a, b) => a - b);
  const n = sorted.length;
  const mean = values.reduce((a, b) => a + b, 0) / n;
  const variance =
    n > 1 ? values.reduce((acc, v) => acc + (v - mean) ** 2, 0) / (n - 1) : 0;
  const p25 = quantile(sorted, 0.25);
  const median = quantile(sorted, 0.5);
  const p75 = quantile(sorted, 0.75);
  const p95 = quantile(sorted, 0.95);
  return {
    n,
    median: Number(median.toFixed(3)),
    iqr: Number((p75 - p25).toFixed(3)),
    p25: Number(p25.toFixed(3)),
    p75: Number(p75.toFixed(3)),
    p95: Number(p95.toFixed(3)),
    mean: Number(mean.toFixed(3)),
    std: Number(Math.sqrt(variance).toFixed(3)),
    min: Number(sorted[0].toFixed(3)),
    max: Number(sorted[n - 1].toFixed(3)),
  };
}

async function benchTier(tier, trials) {
  const buildDir = path.join(REPO_ROOT, "build", tier);
  const r1csPath = path.join(buildDir, `${tier}.r1cs`);
  const wasmPath = path.join(buildDir, `${tier}_js`, `${tier}.wasm`);
  const zkeyPath = path.join(buildDir, `${tier}_final.zkey`);
  const vkeyPath = path.join(buildDir, "verification_key.json");
  const inputPath = path.join(buildDir, "input.json");

  const r1csInfo = await snarkjs.r1cs.info(r1csPath);
  const baseInput = JSON.parse(fs.readFileSync(inputPath, "utf8"));
  const vkey = JSON.parse(fs.readFileSync(vkeyPath, "utf8"));
  const zkeyBytes = fs.statSync(zkeyPath).size;
  const vkeyBytes = fs.statSync(vkeyPath).size;
  const wasmBytes = fs.statSync(wasmPath).size;

  // Warm-up trial (excluded from timed statistics)
  {
    const wtns = { type: "mem" };
    await snarkjs.wtns.calculate(baseInput, wasmPath, wtns);
    const { proof, publicSignals } = await snarkjs.groth16.prove(zkeyPath, wtns);
    const ok = await snarkjs.groth16.verify(vkey, publicSignals, proof);
    if (!ok) throw new Error(`Warmup verification failed for ${tier}`);
  }

  const rows = [];
  let failures = 0;
  let proofJsonBytes = 0;
  let evmCalldataBytes = 0;

  for (let i = 1; i <= trials; i++) {
    const trialInput = {
      ...baseInput,
      task_id: String(10000 + i),
      nonce: String(i),
    };
    const wtns = { type: "mem" };

    const t0 = performance.now();
    await snarkjs.wtns.calculate(trialInput, wasmPath, wtns);
    const t1 = performance.now();
    const { proof, publicSignals } = await snarkjs.groth16.prove(zkeyPath, wtns);
    const t2 = performance.now();
    const ok = await snarkjs.groth16.verify(vkey, publicSignals, proof);
    const t3 = performance.now();

    if (!ok) failures += 1;

    if (i === 1) {
      proofJsonBytes = Buffer.byteLength(JSON.stringify(proof, null, 2), "utf8");
      // 8 uint256 proof coordinates (256 bytes) + 5 uint256 public signals (160 bytes) = 416 bytes ABI words
      const rawCalldata = await snarkjs.groth16.exportSolidityCallData(proof, publicSignals);
      const parsed = JSON.parse(`[${rawCalldata}]`);
      const wordCount = 2 + 4 + 2 + parsed[3].length;
      evmCalldataBytes = wordCount * 32;
    }

    const witnessMs = t1 - t0;
    const proveMs = t2 - t1;
    const totalProveMs = t2 - t0;
    const verifyMs = t3 - t2;
    const rssMb = process.memoryUsage().rss / (1024 * 1024);

    rows.push({
      tier,
      trial: i,
      witnessMs: Number(witnessMs.toFixed(3)),
      proveMs: Number(proveMs.toFixed(3)),
      totalProveMs: Number(totalProveMs.toFixed(3)),
      verifyMs: Number(verifyMs.toFixed(3)),
      rssMb: Number(rssMb.toFixed(2)),
      verified: ok,
    });
  }

  const maxRssMb = process.resourceUsage().maxRSS / 1024.0;
  const summary = {
    tier,
    trials,
    failures,
    constraints: r1csInfo.nConstraints,
    vars: r1csInfo.nVars,
    privateInputs: r1csInfo.nPrvInputs,
    publicInputs: r1csInfo.nPubInputs,
    zkeyBytes,
    vkeyBytes,
    wasmBytes,
    proofJsonBytes,
    compressedBn254Bytes: 128,
    evmCalldataBytes,
    peakProcessRssMb: Number(maxRssMb.toFixed(2)),
    witnessMs: summarize(rows.map((r) => r.witnessMs)),
    proveMs: summarize(rows.map((r) => r.proveMs)),
    totalProveMs: summarize(rows.map((r) => r.totalProveMs)),
    verifyMs: summarize(rows.map((r) => r.verifyMs)),
  };

  return { summary, rows };
}

async function main() {
  const counts = parseCounts(process.argv.slice(2));
  const allRows = [];
  const summaries = {};

  for (const tier of ["small", "medium", "large"]) {
    console.log(`Benchmarking ${tier} (warmup + N=${counts[tier]} trials)...`);
    const { summary, rows } = await benchTier(tier, counts[tier]);
    summaries[tier] = summary;
    allRows.push(...rows);
    console.log(
      `  ${tier}: constraints=${summary.constraints}, proveMedian=${summary.totalProveMs.median}ms (IQR=${summary.totalProveMs.iqr}ms), verifyMedian=${summary.verifyMs.median}ms`
    );
  }

  const csvHeader = "tier,trial,witness_ms,prove_ms,total_prove_ms,verify_ms,rss_mb,verified\n";
  const csvBody = allRows
    .map(
      (r) =>
        `${r.tier},${r.trial},${r.witnessMs},${r.proveMs},${r.totalProveMs},${r.verifyMs},${r.rssMb},${r.verified}`
    )
    .join("\n");
  fs.writeFileSync(path.join(BENCH_DIR, "zk_trials.csv"), csvHeader + csvBody + "\n");

  const outJson = {
    nodeVersion: process.version,
    platform: process.platform,
    arch: process.arch,
    curve: "bn128",
    provingSystem: "groth16",
    summaries,
  };
  fs.writeFileSync(path.join(BENCH_DIR, "zk_summary.json"), JSON.stringify(outJson, null, 2));
  console.log("Wrote benchmarks/zk_trials.csv and benchmarks/zk_summary.json");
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
