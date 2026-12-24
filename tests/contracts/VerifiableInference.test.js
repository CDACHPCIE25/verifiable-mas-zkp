const fs = require("node:fs");
const path = require("node:path");
const { expect } = require("chai");
const { ethers } = require("hardhat");
const snarkjs = require("snarkjs");

const REPO_ROOT = path.resolve(__dirname, "..", "..");
const TASK_AUTH_DOMAIN = ethers.keccak256(
  ethers.toUtf8Bytes("VerifiableMAS-TaskAuth-v1")
);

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

async function loadTierProof(tier) {
  const buildDir = path.join(REPO_ROOT, "build", tier);
  const vkey = JSON.parse(
    fs.readFileSync(path.join(buildDir, "verification_key.json"), "utf8")
  );
  const proof = JSON.parse(fs.readFileSync(path.join(buildDir, "proof.json"), "utf8"));
  const pub = JSON.parse(fs.readFileSync(path.join(buildDir, "public.json"), "utf8"));
  const raw = await snarkjs.groth16.exportSolidityCallData(proof, pub);
  const [pA, pB, pC, pubSignals] = JSON.parse(`[${raw}]`);
  return { vkey, pA, pB, pC, pubSignals, rawAbiHexBytes: (raw.replace(/["\[\],\s]/g, "").length) / 2 };
}

function innerAbiBytes(pA, pB, pC, pubSignals) {
  const coder = ethers.AbiCoder.defaultAbiCoder();
  const encoded = coder.encode(
    ["uint256[2]", "uint256[2][2]", "uint256[2]", "uint256[5]"],
    [pA, pB, pC, pubSignals]
  );
  return (encoded.length - 2) / 2;
}

async function signTaskAuth(verifierContract, signer, agentId, modelVersion, pubSignals, expiry = 0) {
  const digest = await verifierContract.computeTaskAuthDigest(
    agentId,
    modelVersion,
    pubSignals[0],
    pubSignals[1],
    pubSignals[3],
    pubSignals[4],
    expiry
  );
  return signer.signMessage(ethers.getBytes(digest));
}

async function signAgentEndorsement(verifierContract, agentSigner, taskAuthDigest, cY) {
  const endorseDigest = await verifierContract.computeAgentEndorsementDigest(taskAuthDigest, cY);
  return agentSigner.signMessage(ethers.getBytes(endorseDigest));
}

async function buildSignedProof(
  verifierContract,
  requesterSigner,
  agentSigner,
  agentId,
  modelVersion,
  data,
  expiry = 0
) {
  const digest = await verifierContract.computeTaskAuthDigest(
    agentId,
    modelVersion,
    data.pubSignals[0],
    data.pubSignals[1],
    data.pubSignals[3],
    data.pubSignals[4],
    expiry
  );
  const requesterSig = await requesterSigner.signMessage(ethers.getBytes(digest));
  const agentSig = await signAgentEndorsement(
    verifierContract,
    agentSigner,
    digest,
    data.pubSignals[2]
  );
  return {
    agentId,
    modelVersion,
    pA: data.pA,
    pB: data.pB,
    pC: data.pC,
    pubSignals: data.pubSignals,
    expiry,
    requester: requesterSigner.address,
    requesterSig,
    agentSig,
  };
}

describe("AgentRegistry & InferenceVerifier (Real BN254 Groth16 + TaskAuth)", function () {
  this.timeout(90000);

  const gasReport = {
    compiler: "solc 0.8.20 (optimizer: 200 runs, evmVersion: paris)",
    network: "Hardhat local EVM (chainId 31337)",
    taskAuthDomain: TASK_AUTH_DOMAIN,
    calldataBreakdown: {},
    operations: {},
    batchComparison: {},
  };

  let registry;
  let verifier;
  let refVerifier;
  let admin;
  let agentOwner;
  let requester;
  let attacker;

  const AGENT_ID = ethers.keccak256(ethers.toUtf8Bytes("agent-alpha-01"));
  const AGENT_B_ID = ethers.keccak256(ethers.toUtf8Bytes("agent-beta-02"));
  const PUBKEY_HASH = ethers.keccak256(ethers.toUtf8Bytes("pubkey-alpha-01"));
  const PUBKEY_B_HASH = ethers.keccak256(ethers.toUtf8Bytes("pubkey-beta-02"));
  const SMALL_CIRCUIT_ID = ethers.keccak256(ethers.toUtf8Bytes("mlp-small-v1"));
  const MEDIUM_CIRCUIT_ID = ethers.keccak256(ethers.toUtf8Bytes("mlp-medium-v1"));
  const LARGE_CIRCUIT_ID = ethers.keccak256(ethers.toUtf8Bytes("mlp-large-v1"));

  let smallData;
  let mediumData;
  let largeData;
  let batchProofs;

  before(async function () {
    [admin, agentOwner, requester, attacker] = await ethers.getSigners();
    smallData = await loadTierProof("small");
    mediumData = await loadTierProof("medium");
    largeData = await loadTierProof("large");
    batchProofs = JSON.parse(
      fs.readFileSync(
        path.join(REPO_ROOT, "build", "small", "batch_proofs.json"),
        "utf8"
      )
    );
  });

  after(async function () {
    const outPath = path.join(REPO_ROOT, "benchmarks", "gas_results.json");
    fs.writeFileSync(outPath, JSON.stringify(gasReport, null, 2));
    if (globalThis.curve_bn128?.terminate) {
      await globalThis.curve_bn128.terminate();
    }
  });

  beforeEach(async function () {
    const Registry = await ethers.getContractFactory("AgentRegistry");
    registry = await Registry.deploy();
    await registry.waitForDeployment();

    const Verifier = await ethers.getContractFactory("InferenceVerifier");
    verifier = await Verifier.deploy(await registry.getAddress());
    await verifier.waitForDeployment();

    const RefVerifier = await ethers.getContractFactory("Groth16Verifier");
    refVerifier = await RefVerifier.deploy();
    await refVerifier.waitForDeployment();

    await (await registry.setVerifierContract(await verifier.getAddress())).wait();

    for (const [cid, data] of [
      [SMALL_CIRCUIT_ID, smallData],
      [MEDIUM_CIRCUIT_ID, mediumData],
      [LARGE_CIRCUIT_ID, largeData],
    ]) {
      const vk = vkToSolidityArgs(data.vkey);
      await (
        await verifier.setVerifyingKey(
          cid,
          vk.alpha1,
          vk.beta2,
          vk.gamma2,
          vk.delta2,
          vk.ic
        )
      ).wait();
    }
  });

  async function registerDefaultAgentAndModels() {
    const regTx = await registry
      .connect(agentOwner)
      .registerAgent(AGENT_ID, PUBKEY_HASH, ["inference", "classification"]);
    const regRc = await regTx.wait();

    const modTx = await registry
      .connect(agentOwner)
      .registerModel(AGENT_ID, 1, smallData.pubSignals[0], SMALL_CIRCUIT_ID);
    const modRc = await modTx.wait();

    await (
      await registry
        .connect(agentOwner)
        .registerModel(AGENT_ID, 2, mediumData.pubSignals[0], MEDIUM_CIRCUIT_ID)
    ).wait();

    await (
      await registry
        .connect(agentOwner)
        .registerModel(AGENT_ID, 3, largeData.pubSignals[0], LARGE_CIRCUIT_ID)
    ).wait();

    return { regGas: Number(regRc.gasUsed), modGas: Number(modRc.gasUsed) };
  }

  it("matches SnarkJS baseline Groth16Verifier and verifies Small proof with requesterSig", async function () {
    const { regGas, modGas } = await registerDefaultAgentAndModels();
    gasReport.operations.registerAgent = regGas;
    gasReport.operations.registerModel = modGas;

    // Initial Laplace prior (1,1) => 100 * 1 / 2 = 50
    expect(await registry.getReputationScore(AGENT_ID)).to.equal(50n);

    // Baseline Solidity-exported Groth16Verifier view call (eth_call)
    expect(
      await refVerifier.verifyProof(
        smallData.pA,
        smallData.pB,
        smallData.pC,
        smallData.pubSignals
      )
    ).to.equal(true);
    gasReport.operations.groth16VerifyProofEstimateGas = Number(
      await refVerifier.verifyProof.estimateGas(
        smallData.pA,
        smallData.pB,
        smallData.pC,
        smallData.pubSignals
      )
    );
    gasReport.operations.readReputationEstimateGas = Number(
      await registry.getReputationScore.estimateGas(AGENT_ID)
    );

    const proofPayload = await buildSignedProof(
      verifier,
      requester,
      agentOwner,
      AGENT_ID,
      1,
      smallData,
      0
    );

    // Measure exact ABI calldata breakdown
    const refData = refVerifier.interface.encodeFunctionData("verifyProof", [
      smallData.pA,
      smallData.pB,
      smallData.pC,
      smallData.pubSignals,
    ]);
    const wrapData = verifier.interface.encodeFunctionData("verifyInference", [
      proofPayload,
    ]);
    gasReport.calldataBreakdown = {
      innerProofOnlyBytes: 256,
      innerFivePublicSignalsBytes: 160,
      innerProofPlusSignalsBytes: innerAbiBytes(
        smallData.pA,
        smallData.pB,
        smallData.pC,
        smallData.pubSignals
      ),
      groth16VerifyProofWithSelectorBytes: (refData.length - 2) / 2,
      verifyInferenceWrapperTotalTxDataBytes: (wrapData.length - 2) / 2,
    };

    const tx = await verifier.connect(attacker).verifyInference(proofPayload);
    const rc = await tx.wait();
    gasReport.operations.verifyInference_small = Number(rc.gasUsed);
    await expect(tx)
      .to.emit(verifier, "InferenceVerified")
      .withArgs(
        AGENT_ID,
        1,
        SMALL_CIRCUIT_ID,
        requester.address,
        BigInt(smallData.pubSignals[3]),
        BigInt(smallData.pubSignals[4]),
        BigInt(smallData.pubSignals[0]),
        BigInt(smallData.pubSignals[1]),
        BigInt(smallData.pubSignals[2]),
        (ts) => ts > 0n
      );
  });

  it("verifies Small, Medium, Large independently and updates Beta-Bernoulli reputation including disputed failures", async function () {
    await registerDefaultAgentAndModels();

    const agent2 = ethers.keccak256(ethers.toUtf8Bytes("agent-medium"));
    const agent3 = ethers.keccak256(ethers.toUtf8Bytes("agent-large"));
    await (await registry.registerAgent(agent2, PUBKEY_HASH, ["inference"])).wait();
    await (
      await registry.registerModel(
        agent2,
        1,
        mediumData.pubSignals[0],
        MEDIUM_CIRCUIT_ID
      )
    ).wait();
    await (await registry.registerAgent(agent3, PUBKEY_HASH, ["inference"])).wait();
    await (
      await registry.registerModel(agent3, 1, largeData.pubSignals[0], LARGE_CIRCUIT_ID)
    ).wait();

    const pSmall = await buildSignedProof(verifier, requester, agentOwner, AGENT_ID, 1, smallData, 0);
    const pMed = await buildSignedProof(verifier, requester, admin, agent2, 1, mediumData, 0);
    const pLarge = await buildSignedProof(verifier, requester, admin, agent3, 1, largeData, 0);

    const rcSmall = await (await verifier.verifyInference(pSmall)).wait();
    const rcMed = await (await verifier.verifyInference(pMed)).wait();
    const rcLarge = await (await verifier.verifyInference(pLarge)).wait();

    gasReport.operations.verifyInference_small = Number(rcSmall.gasUsed);
    gasReport.operations.verifyInference_medium = Number(rcMed.gasUsed);
    gasReport.operations.verifyInference_large = Number(rcLarge.gasUsed);

    // 1 success with alpha0=1, beta0=1 => 100 * 2 / 3 = 66
    expect(await registry.getReputationScore(AGENT_ID)).to.equal(66n);

    // Unauthorized caller cannot record disputed failure (prevents griefing)
    await expect(
      registry.connect(attacker).recordDisputedOutcome(AGENT_ID, false)
    ).to.be.revertedWithCustomError(registry, "NotAdmin");

    // Admin/dispute-oracle records verified failure => (1+1)/(1+1+1+1) = 50
    const disputeTx = await registry.connect(admin).recordDisputedOutcome(AGENT_ID, false);
    const disputeRc = await disputeTx.wait();
    gasReport.operations.recordDisputedOutcome = Number(disputeRc.gasUsed);
    expect(await registry.getReputationScore(AGENT_ID)).to.equal(50n);
    const rec = await registry.getAgent(AGENT_ID);
    expect(rec.successes).to.equal(1n);
    expect(rec.failures).to.equal(1n);
  });

  it("enforces requester task authorization against input substitution and cross-agent proof theft", async function () {
    await registerDefaultAgentAndModels();

    // Register Agent B with identical model commitment c_theta
    await (
      await registry.connect(attacker).registerAgent(AGENT_B_ID, PUBKEY_B_HASH, ["inference"])
    ).wait();
    await (
      await registry
        .connect(attacker)
        .registerModel(AGENT_B_ID, 1, smallData.pubSignals[0], SMALL_CIRCUIT_ID)
    ).wait();

    const validForAlpha = await buildSignedProof(
      verifier,
      requester,
      agentOwner,
      AGENT_ID,
      1,
      smallData,
      0
    );

    // 1. Cross-agent replay / front-running: Agent B steals Agent A's proof & requesterSig
    await expect(
      verifier.connect(attacker).verifyInference({
        ...validForAlpha,
        agentId: AGENT_B_ID,
      })
    ).to.be.revertedWithCustomError(verifier, "InvalidRequesterAuthorization");

    // 2. Input commitment substitution: requester signed c_x, prover swaps c_x'
    const swappedCxPub = [...smallData.pubSignals];
    swappedCxPub[1] = (BigInt(swappedCxPub[1]) + 1n).toString();
    await expect(
      verifier.verifyInference({
        ...validForAlpha,
        pubSignals: swappedCxPub,
      })
    ).to.be.revertedWithCustomError(verifier, "InvalidRequesterAuthorization");

    // 3. Wrong signer (attacker signs on behalf of requester)
    const forgedSig = await signTaskAuth(
      verifier,
      attacker,
      AGENT_ID,
      1,
      smallData.pubSignals,
      0
    );
    await expect(
      verifier.verifyInference({
        ...validForAlpha,
        requesterSig: forgedSig,
      })
    ).to.be.revertedWithCustomError(verifier, "InvalidRequesterAuthorization");

    // 4. High-s malleable signature rejected
    const rawSig = ethers.Signature.from(validForAlpha.requesterSig);
    const secpN = BigInt("0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141");
    const highS = ethers.toBeHex(secpN - BigInt(rawSig.s), 32);
    const malleableSig = ethers.concat([
      rawSig.r,
      highS,
      ethers.toBeHex(rawSig.v === 27 ? 28 : 27, 1),
    ]);
    await expect(
      verifier.verifyInference({
        ...validForAlpha,
        requesterSig: malleableSig,
      })
    ).to.be.revertedWithCustomError(verifier, "InvalidRequesterAuthorization");

    // Original authorized proof still succeeds cleanly
    await (await verifier.verifyInference(validForAlpha)).wait();
  });

  it("rejects tampered proofs, tampered public outputs, replays, unregistered models, revoked agents, and expired tasks", async function () {
    await registerDefaultAgentAndModels();

    const validSigned = await buildSignedProof(
      verifier,
      requester,
      agentOwner,
      AGENT_ID,
      1,
      smallData,
      0
    );

    // 1. Tampered proof pA[0]
    await expect(
      verifier.verifyInference({
        ...validSigned,
        pA: [(BigInt(smallData.pA[0]) + 1n).toString(), smallData.pA[1]],
      })
    ).to.be.revertedWithCustomError(verifier, "InvalidProof");

    // 2. Tampered public output commitment c_y (even with agent re-endorsing tampered c_y, pairing check rejects)
    const badPub = [...smallData.pubSignals];
    badPub[2] = (BigInt(badPub[2]) + 1n).toString();
    const badCyEndorse = await signAgentEndorsement(
      verifier,
      agentOwner,
      await verifier.computeTaskAuthDigest(AGENT_ID, 1, badPub[0], badPub[1], badPub[3], badPub[4], 0),
      badPub[2]
    );
    await expect(
      verifier.verifyInference({
        ...validSigned,
        pubSignals: badPub,
        agentSig: badCyEndorse,
      })
    ).to.be.revertedWithCustomError(verifier, "InvalidProof");
    expect(await verifier.usedNonces(requester.address, AGENT_ID, smallData.pubSignals[4])).to.equal(false);
    expect((await registry.getAgent(AGENT_ID)).failures).to.equal(0n);

    // 3. Unregistered model version
    await expect(
      verifier.verifyInference({
        ...validSigned,
        modelVersion: 99,
      })
    ).to.be.revertedWithCustomError(verifier, "UnregisteredOrInactiveModel");

    // 4. Model commitment mismatch
    const wrongModelPub = [...smallData.pubSignals];
    wrongModelPub[0] = (BigInt(wrongModelPub[0]) + 1n).toString();
    await expect(
      verifier.verifyInference({
        ...validSigned,
        pubSignals: wrongModelPub,
      })
    ).to.be.revertedWithCustomError(verifier, "ModelCommitmentMismatch");

    // 5. Expired task
    const expiredSigned = await buildSignedProof(
      verifier,
      requester,
      agentOwner,
      AGENT_ID,
      1,
      smallData,
      1
    );
    await expect(verifier.verifyInference(expiredSigned)).to.be.revertedWithCustomError(
      verifier,
      "ExpiredTask"
    );

    // 6. Valid proof succeeds, then replay with same nonce fails
    await (await verifier.verifyInference(validSigned)).wait();
    await expect(verifier.verifyInference(validSigned)).to.be.revertedWithCustomError(
      verifier,
      "ReplayNonce"
    );

    // 7. Revoked agent rejected even with unused nonce
    const revokeRc = await (
      await registry.connect(agentOwner).revokeAgent(AGENT_ID)
    ).wait();
    gasReport.operations.revokeAgent = Number(revokeRc.gasUsed);

    const unusedSigned = await buildSignedProof(
      verifier,
      requester,
      agentOwner,
      AGENT_ID,
      1,
      batchProofs.proofs[1], // nonce = 2
      0
    );
    await expect(verifier.verifyInference(unusedSigned)).to.be.revertedWithCustomError(
      verifier,
      "InactiveAgent"
    );
  });

  it("rejects invalid proofs at every batch position (0..4), mixed VKs, and duplicate nonces; accepts reordered valid batch", async function () {
    await registerDefaultAgentAndModels();

    const makeSignedBatch = async (agentId, version, proofsSlice) => {
      const out = [];
      for (const p of proofsSlice) {
        out.push(await buildSignedProof(verifier, requester, admin, agentId, version, p, 0));
      }
      return out;
    };

    // 1. Tampered c_y at EVERY batch index k = 0, 1, 2, 3, 4
    for (let badIdx = 0; badIdx < 5; badIdx++) {
      const agentK = ethers.keccak256(ethers.toUtf8Bytes(`agent-bad-pos-${badIdx}`));
      await (await registry.registerAgent(agentK, PUBKEY_HASH, ["inference"])).wait();
      await (
        await registry.registerModel(agentK, 1, batchProofs.c_theta, SMALL_CIRCUIT_ID)
      ).wait();

      const items = await makeSignedBatch(agentK, 1, batchProofs.proofs.slice(0, 5));
      items[badIdx].pubSignals = [...items[badIdx].pubSignals];
      items[badIdx].pubSignals[2] = (
        BigInt(items[badIdx].pubSignals[2]) + 1n
      ).toString();
      items[badIdx].agentSig = await signAgentEndorsement(
        verifier,
        admin,
        await verifier.computeTaskAuthDigest(
          agentK, 1, items[badIdx].pubSignals[0], items[badIdx].pubSignals[1], items[badIdx].pubSignals[3], items[badIdx].pubSignals[4], 0
        ),
        items[badIdx].pubSignals[2]
      );
      await expect(verifier.batchVerify(items)).to.be.revertedWithCustomError(
        verifier,
        "InvalidProof"
      );
      // Atomic rollback check: none of the nonces in the reverted batch were consumed
      expect(await verifier.usedNonces(requester.address, agentK, items[0].pubSignals[4])).to.equal(false);
    }

    // 2. Mixed verification-key batch (Small + Medium) rejected (distinct agents so nonce doesn't collide)
    const medBatchAgent = ethers.keccak256(ethers.toUtf8Bytes("agent-mixed-med"));
    await (await registry.registerAgent(medBatchAgent, PUBKEY_HASH, ["inference"])).wait();
    await (
      await registry.registerModel(
        medBatchAgent,
        1,
        mediumData.pubSignals[0],
        MEDIUM_CIRCUIT_ID
      )
    ).wait();
    const mixedSmall = await buildSignedProof(verifier, requester, agentOwner, AGENT_ID, 1, smallData, 0);
    const mixedMed = await buildSignedProof(verifier, requester, admin, medBatchAgent, 1, mediumData, 0);
    await expect(verifier.batchVerify([mixedSmall, mixedMed])).to.be.revertedWithCustomError(
      verifier,
      "MixedCircuitBatch"
    );

    // 3. Duplicate nonce inside same batch rejected
    const dupAgent = ethers.keccak256(ethers.toUtf8Bytes("agent-dup-nonce"));
    await (await registry.registerAgent(dupAgent, PUBKEY_HASH, ["inference"])).wait();
    await (
      await registry.registerModel(dupAgent, 1, batchProofs.c_theta, SMALL_CIRCUIT_ID)
    ).wait();
    const dupItem = await buildSignedProof(
      verifier,
      requester,
      admin,
      dupAgent,
      1,
      batchProofs.proofs[0],
      0
    );
    await expect(verifier.batchVerify([dupItem, dupItem])).to.be.revertedWithCustomError(
      verifier,
      "ReplayNonce"
    );

    // 4. Reordered valid batch [4,3,2,1,0] succeeds
    const reordAgent = ethers.keccak256(ethers.toUtf8Bytes("agent-reordered"));
    await (await registry.registerAgent(reordAgent, PUBKEY_HASH, ["inference"])).wait();
    await (
      await registry.registerModel(reordAgent, 1, batchProofs.c_theta, SMALL_CIRCUIT_ID)
    ).wait();
    const reordered = await makeSignedBatch(
      reordAgent,
      1,
      batchProofs.proofs.slice(0, 5).reverse()
    );
    await expect(verifier.batchVerify(reordered))
      .to.emit(verifier, "BatchInferenceVerified")
      .withArgs(SMALL_CIRCUIT_ID, 5, (ts) => ts > 0n);
  });

  it("measures real batchVerify gas for N = 1, 5, 10 with requesterSig enabled", async function () {
    await registerDefaultAgentAndModels();

    // Single baseline using fresh proof[0]
    const singleItem = await buildSignedProof(
      verifier,
      requester,
      agentOwner,
      AGENT_ID,
      1,
      batchProofs.proofs[0],
      0
    );
    const singleGas = Number(
      (await (await verifier.verifyInference(singleItem)).wait()).gasUsed
    );
    gasReport.operations.verifyInference_single_baseline = singleGas;

    for (const count of [1, 5, 10]) {
      const batchAgent = ethers.keccak256(ethers.toUtf8Bytes(`agent-batch-${count}`));
      await (await registry.registerAgent(batchAgent, PUBKEY_HASH, ["inference"])).wait();
      await (
        await registry.registerModel(
          batchAgent,
          1,
          batchProofs.c_theta,
          SMALL_CIRCUIT_ID
        )
      ).wait();

      const items = [];
      for (const p of batchProofs.proofs.slice(0, count)) {
        items.push(await buildSignedProof(verifier, requester, admin, batchAgent, 1, p, 0));
      }

      const tx = await verifier.batchVerify(items);
      const rc = await tx.wait();
      const batchCalldataBytes =
        (verifier.interface.encodeFunctionData("batchVerify", [items]).length - 2) / 2;
      await expect(tx)
        .to.emit(verifier, "BatchInferenceVerified")
        .withArgs(SMALL_CIRCUIT_ID, count, (ts) => ts > 0n);

      const batchGas = Number(rc.gasUsed);
      const separateTotal = count * singleGas;
      const savingsPct = Number(((1 - batchGas / separateTotal) * 100).toFixed(2));
      gasReport.batchComparison[`N_${count}`] = {
        count,
        batchTotalGas: batchGas,
        batchGasPerProof: Number((batchGas / count).toFixed(1)),
        separateSingleTotalGas: separateTotal,
        savingsPct,
        batchCalldataBytes,
      };
    }
  });

  it("rejects invalid proofs at every position (0..9) in N=10 batches plus consumed nonce, bad sig, and expired item", async function () {
    const makeSignedBatch = async (agentId, version, proofsSlice, expiry = 0, signer = requester) => {
      const out = [];
      for (const p of proofsSlice) {
        out.push(await buildSignedProof(verifier, signer, admin, agentId, version, p, expiry));
      }
      return out;
    };

    // 1. Tampered c_y at EVERY position k = 0..9 in an N=10 batch
    for (let badIdx = 0; badIdx < 10; badIdx++) {
      const agentK = ethers.keccak256(ethers.toUtf8Bytes(`agent-n10-bad-${badIdx}`));
      await (await registry.registerAgent(agentK, PUBKEY_HASH, ["inference"])).wait();
      await (
        await registry.registerModel(agentK, 1, batchProofs.c_theta, SMALL_CIRCUIT_ID)
      ).wait();

      const items = await makeSignedBatch(agentK, 1, batchProofs.proofs.slice(0, 10));
      items[badIdx].pubSignals = [...items[badIdx].pubSignals];
      items[badIdx].pubSignals[2] = (
        BigInt(items[badIdx].pubSignals[2]) + 1n
      ).toString();
      items[badIdx].agentSig = await signAgentEndorsement(
        verifier,
        admin,
        await verifier.computeTaskAuthDigest(
          agentK, 1, items[badIdx].pubSignals[0], items[badIdx].pubSignals[1], items[badIdx].pubSignals[3], items[badIdx].pubSignals[4], 0
        ),
        items[badIdx].pubSignals[2]
      );
      await expect(verifier.batchVerify(items)).to.be.revertedWithCustomError(
        verifier,
        "InvalidProof"
      );
      expect(await verifier.usedNonces(requester.address, agentK, items[0].pubSignals[4])).to.equal(false);
    }

    // 2. Previously consumed nonce inside a batch
    const usedAgent = ethers.keccak256(ethers.toUtf8Bytes("agent-n10-consumed"));
    await (await registry.registerAgent(usedAgent, PUBKEY_HASH, ["inference"])).wait();
    await (
      await registry.registerModel(usedAgent, 1, batchProofs.c_theta, SMALL_CIRCUIT_ID)
    ).wait();
    const first = await buildSignedProof(verifier, requester, admin, usedAgent, 1, batchProofs.proofs[0], 0);
    await (await verifier.verifyInference(first)).wait();
    const withUsed = await makeSignedBatch(usedAgent, 1, batchProofs.proofs.slice(0, 3));
    await expect(verifier.batchVerify(withUsed)).to.be.revertedWithCustomError(
      verifier,
      "ReplayNonce"
    );

    // 3. Invalid requester signature on one element in a batch
    const badSigAgent = ethers.keccak256(ethers.toUtf8Bytes("agent-n10-badsig"));
    await (await registry.registerAgent(badSigAgent, PUBKEY_HASH, ["inference"])).wait();
    await (
      await registry.registerModel(badSigAgent, 1, batchProofs.c_theta, SMALL_CIRCUIT_ID)
    ).wait();
    const badSigBatch = await makeSignedBatch(badSigAgent, 1, batchProofs.proofs.slice(0, 3));
    badSigBatch[2].requesterSig = await signTaskAuth(
      verifier,
      attacker,
      badSigAgent,
      1,
      batchProofs.proofs[2].pubSignals,
      0
    );
    await expect(verifier.batchVerify(badSigBatch)).to.be.revertedWithCustomError(
      verifier,
      "InvalidRequesterAuthorization"
    );

    // 4. Expired item inside a batch
    const expAgent = ethers.keccak256(ethers.toUtf8Bytes("agent-n10-expired"));
    await (await registry.registerAgent(expAgent, PUBKEY_HASH, ["inference"])).wait();
    await (
      await registry.registerModel(expAgent, 1, batchProofs.c_theta, SMALL_CIRCUIT_ID)
    ).wait();
    const expBatch = await makeSignedBatch(expAgent, 1, batchProofs.proofs.slice(0, 3));
    expBatch[1] = await buildSignedProof(verifier, requester, admin, expAgent, 1, batchProofs.proofs[1], 1);
    await expect(verifier.batchVerify(expBatch)).to.be.revertedWithCustomError(
      verifier,
      "ExpiredTask"
    );
  });

  it("enforces agent endorsement over (d_auth, c_y), requester-scoped nonces, MAX_BATCH_SIZE, and randomized state invariants", async function () {
    await registerDefaultAgentAndModels();
    const valid = await buildSignedProof(verifier, requester, agentOwner, AGENT_ID, 1, batchProofs.proofs[0], 0);

    // 1. Wrong agent key signing endorsement rejected
    const wrongAgentSig = await signAgentEndorsement(
      verifier,
      attacker,
      await verifier.computeTaskAuthDigest(
        AGENT_ID, 1, valid.pubSignals[0], valid.pubSignals[1], valid.pubSignals[3], valid.pubSignals[4], 0
      ),
      valid.pubSignals[2]
    );
    await expect(
      verifier.verifyInference({ ...valid, agentSig: wrongAgentSig })
    ).to.be.revertedWithCustomError(verifier, "InvalidAgentEndorsement");

    // 2. Valid agent key signing a different c_y rejected
    const wrongCySig = await signAgentEndorsement(
      verifier,
      agentOwner,
      await verifier.computeTaskAuthDigest(
        AGENT_ID, 1, valid.pubSignals[0], valid.pubSignals[1], valid.pubSignals[3], valid.pubSignals[4], 0
      ),
      (BigInt(valid.pubSignals[2]) + 1n).toString()
    );
    await expect(
      verifier.verifyInference({ ...valid, agentSig: wrongCySig })
    ).to.be.revertedWithCustomError(verifier, "InvalidAgentEndorsement");

    // 3. Cross-requester nonce isolation: attacker using same (agentId, nonce) succeeds independently
    await (await verifier.verifyInference(valid)).wait();
    const otherRequesterProof = await buildSignedProof(
      verifier,
      attacker,
      agentOwner,
      AGENT_ID,
      1,
      batchProofs.proofs[0],
      0
    );
    await (await verifier.verifyInference(otherRequesterProof)).wait();
    expect((await registry.getAgent(AGENT_ID)).successes).to.equal(2n);

    // 4. MAX_BATCH_SIZE cap enforced
    const oversized = Array.from({ length: 33 }, () => valid);
    await expect(verifier.batchVerify(oversized)).to.be.revertedWithCustomError(
      verifier,
      "BatchTooLarge"
    );

    // 5. Randomized invariant fuzz (25 seeded actions over valid/invalid/replay proofs)
    let seed = 1337;
    const nextRand = () => {
      seed = (seed * 1664525 + 1013904223) >>> 0;
      return seed;
    };
    const invAgent = ethers.keccak256(ethers.toUtf8Bytes("agent-invariant"));
    await (await registry.connect(agentOwner).registerAgent(invAgent, PUBKEY_HASH, ["inference"])).wait();
    await (await registry.connect(agentOwner).registerModel(invAgent, 1, batchProofs.c_theta, SMALL_CIRCUIT_ID)).wait();
    let expectedSuccesses = 0n;
    const usedSet = new Set();
    for (let step = 0; step < 25; step++) {
      const idx = nextRand() % 10;
      const mode = nextRand() % 4; // 0,1 = valid; 2 = bad agentSig; 3 = bad proof
      const item = await buildSignedProof(verifier, requester, agentOwner, invAgent, 1, batchProofs.proofs[idx], 0);
      const key = `${requester.address}:${idx}`;
      if (mode === 2) {
        item.agentSig = wrongAgentSig;
        await expect(verifier.verifyInference(item)).to.be.revertedWithCustomError(verifier, "InvalidAgentEndorsement");
      } else if (mode === 3) {
        item.pA = [(BigInt(item.pA[0]) + 1n).toString(), item.pA[1]];
        await expect(verifier.verifyInference(item)).to.be.reverted;
      } else if (usedSet.has(key)) {
        await expect(verifier.verifyInference(item)).to.be.revertedWithCustomError(verifier, "ReplayNonce");
      } else {
        await (await verifier.verifyInference(item)).wait();
        usedSet.add(key);
        expectedSuccesses += 1n;
      }
      const rec = await registry.getAgent(invAgent);
      expect(rec.successes).to.equal(expectedSuccesses);
      expect(rec.failures).to.equal(0n);
      const score = await registry.getReputationScore(invAgent);
      expect(score).to.be.gte(0n);
      expect(score).to.be.lte(100n);
    }
  });
});
