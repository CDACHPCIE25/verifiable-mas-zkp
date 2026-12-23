/**
 * Optional Sepolia testnet deployment script.
 * Driven strictly by .env (SEPOLIA_RPC_URL, SEPOLIA_PRIVATE_KEY); never hardcodes keys.
 *
 * Usage:
 *   node scripts/hh.mjs run scripts/deploy_sepolia.js --network sepolia
 */
const fs = require("node:fs");
const path = require("node:path");
const { ethers } = require("hardhat");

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

async function main() {
  const [deployer] = await ethers.getSigners();
  const network = await ethers.provider.getNetwork();
  console.log("Deploying with:", deployer.address, "chainId:", network.chainId.toString());

  const Registry = await ethers.getContractFactory("AgentRegistry");
  const registry = await Registry.deploy();
  await registry.waitForDeployment();
  const registryAddr = await registry.getAddress();

  const Verifier = await ethers.getContractFactory("InferenceVerifier");
  const verifier = await Verifier.deploy(registryAddr);
  await verifier.waitForDeployment();
  const verifierAddr = await verifier.getAddress();

  await (await registry.setVerifierContract(verifierAddr)).wait();

  const tiers = [
    ["small", "mlp-small-v1"],
    ["medium", "mlp-medium-v1"],
    ["large", "mlp-large-v1"],
  ];

  const vkeysRegistered = {};
  for (const [tier, label] of tiers) {
    const vkPath = path.join(__dirname, "..", "build", tier, "verification_key.json");
    if (!fs.existsSync(vkPath)) continue;
    const vkey = JSON.parse(fs.readFileSync(vkPath, "utf8"));
    const vk = vkToSolidityArgs(vkey);
    const circuitId = ethers.keccak256(ethers.toUtf8Bytes(label));
    const tx = await verifier.setVerifyingKey(
      circuitId,
      vk.alpha1,
      vk.beta2,
      vk.gamma2,
      vk.delta2,
      vk.ic
    );
    const rc = await tx.wait();
    vkeysRegistered[label] = { circuitId, txHash: rc.hash };
  }

  console.log(
    JSON.stringify(
      {
        chainId: network.chainId.toString(),
        deployer: deployer.address,
        agentRegistry: registryAddr,
        inferenceVerifier: verifierAddr,
        vkeysRegistered,
      },
      null,
      2
    )
  );
}

main().catch((err) => {
  console.error(err);
  process.exitCode = 1;
});
