/**
 * Cross-platform Hardhat launcher that keeps Hardhat's config/compiler cache
 * inside the local workspace (.hardhat-cache/) so builds and tests work cleanly
 * in restricted environments without touching AppData.
 */
import fs from "node:fs";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, "..");
const CACHE_ROAMING = path.join(REPO_ROOT, ".hardhat-cache", "roaming");
const CACHE_LOCAL = path.join(REPO_ROOT, ".hardhat-cache", "local");
fs.mkdirSync(CACHE_ROAMING, { recursive: true });
fs.mkdirSync(CACHE_LOCAL, { recursive: true });

const env = {
  ...process.env,
  APPDATA: CACHE_ROAMING,
  LOCALAPPDATA: CACHE_LOCAL,
  HARDHAT_DISABLE_TELEMETRY_PROMPT: "true",
};

const hhCli = path.join(REPO_ROOT, "node_modules", "hardhat", "internal", "cli", "cli.js");
const res = spawnSync(process.execPath, [hhCli, ...process.argv.slice(2)], {
  cwd: REPO_ROOT,
  env,
  stdio: "inherit",
});
process.exit(res.status ?? 1);
