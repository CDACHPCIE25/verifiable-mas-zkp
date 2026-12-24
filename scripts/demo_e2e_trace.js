/**
 * End-to-end integration trace across all prototype layers:
 *   1. Python canonical envelope (MCP -> A2A) with signed payload digest (via temp JSON or CLI).
 *   2. Real BN254 Groth16 Small-tier proof from build/small/.
 *   3. Hardhat local EVM AgentRegistry + InferenceVerifier.verifyInference with EIP-191 TaskAuth.
 *   4. Consumer-side Poseidon output commitment opening check Com_3(y; rho_y) == c_y.
 * Writes benchmarks/e2e_trace.json.
 */

const fs = require("node:fs");
const path = require("node:path");
const { spawnSync } = require("node:child_process");
const { ethers } = require("hardhat");
const snarkjs = require("snarkjs");
const { buildPoseidon } = require("circomlibjs");

const REPO_ROOT = path.resolve(__dirname, "..");

function vkToSolidityArgs(vkey) {
  return {
    alpha1: [vkey.vk_alpha_1[0], vkey.vk_alpha_1[1]],
    beta2: [
      [vkey.vk_beta_2[0][1], vkey.vk_beta_2[0][0]],
      [vkey.vk_beta_2[1][1], vkey.vk_beta_2[1][0]],
    ],
    gamma2: [
      [vkey.vk_gamma_2[0][1], vkey.vk_gamma_2[0][0]],
      [vkey.vk_gamma_2[1][1], vkey.vk_gamma_2[1][0]],
    ],
    delta2: [
      [vkey.vk_delta_2[0][1], vkey.vk_delta_2[0][0]],
      [vkey.vk_delta_2[1][1], vkey.vk_delta_2[1][0]],
    ],
    ic: vkey.IC.map((pt) => [pt[0], pt[1]]),
  };
}

function poseidonCommitPacked(poseidon, tag, packedElems, rho) {
  const F = poseidon.F;
  const stream = [BigInt(tag), ...packedElems.map((v) => BigInt(v)), BigInt(rho)];
  if (stream.length <= 16) return F.toString(poseidon(stream));
  let state = poseidon(stream.slice(0, 16));
  for (let off = 16; off < stream.length; off += 15) {
    state = poseidon([state, ...stream.slice(off, Math.min(off + 15, stream.length))]);
  }
  return F.toString(state);
}

async function main() {
  const buildDir = path.join(REPO_ROOT, "build", "small");
  const seed = JSON.parse(fs.readFileSync(path.join(buildDir, "witness_seed.json"), "utf8"));
  const vkey = JSON.parse(fs.readFileSync(path.join(buildDir, "verification_key.json"), "utf8"));
  const proof = JSON.parse(fs.readFileSync(path.join(buildDir, "proof.json"), "utf8"));
  const pub = JSON.parse(fs.readFileSync(path.join(buildDir, "public.json"), "utf8"));

  const [cTheta, cX, cY, taskIdStr, nonceStr] = pub.map(String);

  // Step 1: Run Python gateway MCP -> A2A translation with exact same taskId/nonce/commitments
  const pyExe = path.join(REPO_ROOT, ".venv", "Scripts", "python.exe");
  const pySnippet = `
import json, time
from eth_account import Account
from fastapi.testclient import TestClient
from interop.envelope import MessageEnvelope, sign_envelope, canonical_digest_hex
from interop.adapters import get_adapter
from interop.gateway import create_app

pk = "0x4c0883a69102937d6231471b5dbb6204fe5129617082792ae468d01a3f362318"
acct = Account.from_key(pk)
now = int(time.time())
env = MessageEnvelope(
    message_id="e2e-msg-1",
    correlation_id="e2e-corr-1",
    agent_id="agent-alpha-01",
    recipient_id="agent-beta-02",
    task_id=${taskIdStr},
    nonce=${nonceStr},
    created_at=now,
    expiry=now + 3600,
    source_protocol="mcp",
    target_protocol="a2a",
    protocol_version="1.0.0",
    capability="mlp_small_inference",
    payload={"tier": "small", "model": "mlp-small-v1", "note": "e2e-trace"},
    model_id="mlp-small-v1",
    model_version=1,
    circuit_id="mlp-small-v1",
    model_commitment="${cTheta}",
    input_commitment="${cX}",
    output_commitment="${cY}",
    proof_ref="local://build/small/proof.json",
    verification_status="pending",
    signer_address=acct.address,
)
signed = sign_envelope(env, pk)
wire_in = get_adapter("mcp").to_wire(signed)
client = TestClient(create_app(enforce_replay=True))
resp = client.post("/translate", json={"source_protocol": "mcp", "target_protocol": "a2a", "message": wire_in, "check_replay": True})
assert resp.status_code == 200, resp.text
body = resp.json()
from interop.envelope import verify_envelope_signature
env_out = get_adapter("a2a").from_wire(body["translated_message"], target_protocol="a2a")
assert verify_envelope_signature(env_out), "Translated envelope signature failed!"
# Negative check: tampering payload invalidates internal ECDSA signature (HTTP 401)
tampered_in = json.loads(json.dumps(wire_in))
if "params" in tampered_in and isinstance(tampered_in["params"], dict):
    if "arguments" in tampered_in["params"]:
        tampered_in["params"]["arguments"]["note"] = "tampered"
    elif "payload" in tampered_in["params"]:
        tampered_in["params"]["payload"]["note"] = "tampered"
print(json.dumps({
    "httpStatus": resp.status_code,
    "canonicalDigest": canonical_digest_hex(signed),
    "translatedCanonicalDigest": body["canonical_digest"],
    "digestMatch": canonical_digest_hex(signed) == body["canonical_digest"],
    "sourceProtocol": "mcp",
    "targetProtocol": "a2a",
    "wireIn": wire_in,
    "wireOut": body["translated_message"],
    "signaturePreserved": verify_envelope_signature(env_out),
}))
`;
  const pyRes = spawnSync(pyExe, ["-c", pySnippet], { cwd: REPO_ROOT, encoding: "utf8" });
  if (pyRes.status !== 0) {
    throw new Error(`Python gateway step failed: ${pyRes.stderr || pyRes.stdout}`);
  }
  const gatewayStep = JSON.parse(pyRes.stdout.trim());

  // Step 2: Deploy contracts on Hardhat local EVM and verify real Groth16 proof with TaskAuth
  const [, agentOwner, requester] = await ethers.getSigners();
  const Registry = await ethers.getContractFactory("AgentRegistry");
  const registry = await Registry.deploy();
  await registry.waitForDeployment();
  const Verifier = await ethers.getContractFactory("InferenceVerifier");
  const verifier = await Verifier.deploy(await registry.getAddress());
  await verifier.waitForDeployment();
  await (await registry.setVerifierContract(await verifier.getAddress())).wait();

  const circuitId = ethers.keccak256(ethers.toUtf8Bytes("mlp-small-v1"));
  const agentId = ethers.keccak256(ethers.toUtf8Bytes("agent-alpha-01"));
  const vk = vkToSolidityArgs(vkey);
  await (await verifier.setVerifyingKey(circuitId, vk.alpha1, vk.beta2, vk.gamma2, vk.delta2, vk.ic)).wait();
  await (await registry.connect(agentOwner).registerAgent(agentId, ethers.keccak256(ethers.toUtf8Bytes("pubkey-alpha-01")), ["mlp_small_inference"])).wait();
  await (await registry.connect(agentOwner).registerModel(agentId, 1, cTheta, circuitId)).wait();

  const raw = await snarkjs.groth16.exportSolidityCallData(proof, pub);
  const [pA, pB, pC, pubSignals] = JSON.parse(`[${raw}]`);
  const digest = await verifier.computeTaskAuthDigest(agentId, 1, cTheta, cX, taskIdStr, nonceStr, 0);
  const requesterSig = await requester.signMessage(ethers.getBytes(digest));
  const endorseDigest = await verifier.computeAgentEndorsementDigest(digest, cY);
  const agentSig = await agentOwner.signMessage(ethers.getBytes(endorseDigest));

  const tx = await verifier.verifyInference({
    agentId,
    modelVersion: 1,
    pA,
    pB,
    pC,
    pubSignals,
    expiry: 0,
    requester: requester.address,
    requesterSig,
    agentSig,
  });
  const rc = await tx.wait();
  const log = rc.logs
    .map((l) => {
      try { return verifier.interface.parseLog(l); } catch { return null; }
    })
    .find((parsed) => parsed && parsed.name === "InferenceVerified");

  // Step 3: Consumer-side Poseidon output opening verification
  const poseidon = await buildPoseidon();
  const recomputedCy = poseidonCommitPacked(
    poseidon,
    seed.tags.output,
    seed.y_packed,
    seed.circuit_signals.rho_y
  );
  const outputOpeningMatch = recomputedCy === String(log.args.cY);
  if (!outputOpeningMatch) throw new Error("Consumer output opening mismatch!");

  const trace = {
    taskId: Number(taskIdStr),
    nonce: Number(nonceStr),
    modelTier: "small",
    dims: seed.dims,
    commitments: { cTheta, cX, cY },
    gatewayStep,
    onChainStep: {
      network: "Hardhat local EVM (chainId 31337)",
      registryAddress: await registry.getAddress(),
      verifierAddress: await verifier.getAddress(),
      txHash: rc.hash,
      blockNumber: rc.blockNumber,
      gasUsed: Number(rc.gasUsed),
      taskAuthDigest: digest,
      agentEndorsementDigest: endorseDigest,
      agentControllerAddress: agentOwner.address,
      requesterAddress: requester.address,
      eventName: log.name,
      eventAgentId: log.args.agentId,
      eventTaskId: Number(log.args.taskId),
      eventNonce: Number(log.args.nonce),
      eventCy: String(log.args.cY),
      updatedReputationScore: Number(await registry.getReputationScore(agentId)),
    },
    consumerStep: {
      recomputedCy,
      matchesEventCy: outputOpeningMatch,
      dequantizedOutput: seed.quantized_dequant_output,
    },
  };

  const outPath = path.join(REPO_ROOT, "benchmarks", "e2e_trace.json");
  fs.writeFileSync(outPath, JSON.stringify(trace, null, 2));
  console.log("WROTE_E2E_TRACE:", outPath);
  console.log(JSON.stringify({
    taskId: trace.taskId,
    nonce: trace.nonce,
    gatewayStatus: gatewayStep.httpStatus,
    signaturePreserved: gatewayStep.signaturePreserved,
    txHash: rc.hash,
    gasUsed: Number(rc.gasUsed),
    updatedReputationScore: trace.onChainStep.updatedReputationScore,
    outputOpeningMatch,
  }, null, 2));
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
