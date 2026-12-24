// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import {AgentRegistry} from "./AgentRegistry.sol";

/**
 * @title InferenceVerifier
 * @notice On-chain Groth16 BN254 verifier with multi-circuit verification keys,
 *         requester-signed task & input-commitment authorization, agent/model binding,
 *         replay nonce consumption, expiry enforcement, reputation updates, and
 *         Fiat-Shamir randomized batch pairing verification.
 */
contract InferenceVerifier {
    // BN254 scalar field modulus r and base field modulus q
    uint256 internal constant R =
        21888242871839275222246405745257275088548364400416034343698204186575808495617;
    uint256 internal constant Q =
        21888242871839275222246405745257275088696311157297823662689037894645226208583;
    // secp256k1 half-order for ECDSA low-s malleability protection
    uint256 internal constant SECP256K1_HALF_N =
        0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0;
    bytes32 internal constant TASK_AUTH_DOMAIN =
        keccak256("VerifiableMAS-TaskAuth-v1");
    bytes32 internal constant AGENT_ENDORSE_DOMAIN =
        keccak256("VerifiableMAS-AgentEndorse-v1");
    uint256 public constant MAX_BATCH_SIZE = 32;

    struct VerifyingKey {
        uint256[2] alpha1;
        uint256[2][2] beta2;
        uint256[2][2] gamma2;
        uint256[2][2] delta2;
        uint256[2][6] ic; // 6 G1 points for 5 public signals: [c_theta, c_x, c_y, task_id, nonce]
        bool exists;
    }

    struct InferenceProof {
        bytes32 agentId;
        uint256 modelVersion;
        uint256[2] pA;
        uint256[2][2] pB;
        uint256[2] pC;
        uint256[5] pubSignals; // [c_theta, c_x, c_y, task_id, nonce]
        uint256 expiry;        // 0 = no expiry; otherwise block.timestamp <= expiry
        address requester;     // Task initiator authorizing (agentId, modelVersion, c_theta, c_x, task_id, nonce, expiry)
        bytes requesterSig;    // 65-byte EIP-191 ECDSA signature by requester
        bytes agentSig;        // 65-byte EIP-191 ECDSA endorsement by agent controller over (taskAuthDigest, c_y)
    }

    struct BatchAccum {
        uint256 sumR;
        uint256[5] pubAcc;
        uint256 cSumX;
        uint256 cSumY;
    }

    address public admin;
    AgentRegistry public immutable registry;

    mapping(bytes32 => VerifyingKey) private _verifyingKeys;
    // Namespaced per (requester, agentId, nonce) to prevent cross-requester nonce griefing
    mapping(address => mapping(bytes32 => mapping(uint256 => bool))) public usedNonces;

    event VerifyingKeySet(bytes32 indexed circuitId);
    event InferenceVerified(
        bytes32 indexed agentId,
        uint256 indexed modelVersion,
        bytes32 indexed circuitId,
        address requester,
        uint256 taskId,
        uint256 nonce,
        uint256 cTheta,
        uint256 cX,
        uint256 cY,
        uint256 timestamp
    );
    event BatchInferenceVerified(bytes32 indexed circuitId, uint256 count, uint256 timestamp);

    error NotAdmin();
    error EmptyBatch();
    error BatchTooLarge();
    error VerifyingKeyNotFound();
    error MixedCircuitBatch();
    error InactiveAgent();
    error UnregisteredOrInactiveModel();
    error ModelCommitmentMismatch();
    error ExpiredTask();
    error ReplayNonce();
    error InvalidRequesterAuthorization();
    error InvalidAgentEndorsement();
    error InvalidProof();

    modifier onlyAdmin() {
        if (msg.sender != admin) revert NotAdmin();
        _;
    }

    constructor(address registryAddress) {
        admin = msg.sender;
        registry = AgentRegistry(registryAddress);
    }

    function setVerifyingKey(
        bytes32 circuitId,
        uint256[2] calldata alpha1,
        uint256[2][2] calldata beta2,
        uint256[2][2] calldata gamma2,
        uint256[2][2] calldata delta2,
        uint256[2][6] calldata ic
    ) external onlyAdmin {
        _verifyingKeys[circuitId] = VerifyingKey({
            alpha1: alpha1,
            beta2: beta2,
            gamma2: gamma2,
            delta2: delta2,
            ic: ic,
            exists: true
        });
        emit VerifyingKeySet(circuitId);
    }

    function hasVerifyingKey(bytes32 circuitId) external view returns (bool) {
        return _verifyingKeys[circuitId].exists;
    }

    /**
     * @notice Compute the domain-separated task authorization digest signed by the requester.
     *         Binds chainId, verifier address, agentId, modelVersion, c_theta, c_x, task_id, nonce, and expiry.
     */
    function computeTaskAuthDigest(
        bytes32 agentId,
        uint256 modelVersion,
        uint256 cTheta,
        uint256 cX,
        uint256 taskId,
        uint256 nonce,
        uint256 expiry
    ) public view returns (bytes32) {
        return keccak256(
            abi.encode(
                TASK_AUTH_DOMAIN,
                block.chainid,
                address(this),
                agentId,
                modelVersion,
                cTheta,
                cX,
                taskId,
                nonce,
                expiry
            )
        );
    }

    /**
     * @notice Compute the domain-separated endorsement digest signed by the registered
     *         agent's controller key, binding agent identity to (taskAuthDigest, c_y).
     */
    function computeAgentEndorsementDigest(
        bytes32 taskAuthDigest,
        uint256 cY
    ) public pure returns (bytes32) {
        return keccak256(abi.encode(AGENT_ENDORSE_DOMAIN, taskAuthDigest, cY));
    }

    /**
     * @notice Verify a single inference proof, enforce requester authorization,
     *         registry/model/nonce/expiry checks, increment verified successes, and emit event.
     *         Reverts atomically on InvalidProof (rolling back nonce and state updates);
     *         disputed failure attribution uses AgentRegistry.recordDisputedOutcome.
     */
    function verifyInference(InferenceProof calldata proof) external returns (bool) {
        bytes32 circuitId = _validateAndConsume(proof);
        VerifyingKey storage vk = _verifyingKeys[circuitId];
        if (!vk.exists) revert VerifyingKeyNotFound();

        if (!_verifySinglePairing(vk, proof.pA, proof.pB, proof.pC, proof.pubSignals)) {
            revert InvalidProof();
        }

        registry.recordOutcome(proof.agentId, true);
        _emitVerified(proof, circuitId);
        return true;
    }

    /**
     * @notice Verify a batch of N proofs sharing the same circuitId using a single
     *         Fiat-Shamir randomized ecPairing call (N + 3 pairings instead of 4N).
     *         Atomically reverts if any proof in the batch is invalid.
     */
    function batchVerify(InferenceProof[] calldata proofs) external returns (bool) {
        uint256 n = proofs.length;
        if (n == 0) revert EmptyBatch();
        if (n > MAX_BATCH_SIZE) revert BatchTooLarge();

        bytes32 batchCircuitId = _validateAndConsume(proofs[0]);
        VerifyingKey storage vk = _verifyingKeys[batchCircuitId];
        if (!vk.exists) revert VerifyingKeyNotFound();

        for (uint256 k = 1; k < n; k++) {
            bytes32 cid = _validateAndConsume(proofs[k]);
            if (cid != batchCircuitId) revert MixedCircuitBatch();
        }

        bool valid;
        if (n == 1) {
            valid = _verifySinglePairing(
                vk,
                proofs[0].pA,
                proofs[0].pB,
                proofs[0].pC,
                proofs[0].pubSignals
            );
        } else {
            valid = _verifyBatchPairing(batchCircuitId, vk, proofs);
        }

        if (!valid) revert InvalidProof();

        for (uint256 k = 0; k < n; k++) {
            registry.recordOutcome(proofs[k].agentId, true);
            _emitVerified(proofs[k], batchCircuitId);
        }
        emit BatchInferenceVerified(batchCircuitId, n, block.timestamp);
        return true;
    }

    function _emitVerified(InferenceProof calldata p, bytes32 circuitId) internal {
        emit InferenceVerified(
            p.agentId,
            p.modelVersion,
            circuitId,
            p.requester,
            p.pubSignals[3],
            p.pubSignals[4],
            p.pubSignals[0],
            p.pubSignals[1],
            p.pubSignals[2],
            block.timestamp
        );
    }

    function _validateAndConsume(InferenceProof calldata proof) internal returns (bytes32) {
        if (!registry.isAgentActive(proof.agentId)) revert InactiveAgent();

        (uint256 modelCommitment, bytes32 circuitId, , bool active, bool exists) =
            registry.getModel(proof.agentId, proof.modelVersion);
        if (!exists || !active) revert UnregisteredOrInactiveModel();
        if (modelCommitment != proof.pubSignals[0]) revert ModelCommitmentMismatch();
        if (proof.expiry != 0 && block.timestamp > proof.expiry) revert ExpiredTask();

        // Enforce requester authorization over (chainId, verifier, agentId, modelVersion, c_theta, c_x, task_id, nonce, expiry)
        bytes32 digest = computeTaskAuthDigest(
            proof.agentId,
            proof.modelVersion,
            proof.pubSignals[0],
            proof.pubSignals[1],
            proof.pubSignals[3],
            proof.pubSignals[4],
            proof.expiry
        );
        if (!_verifyEip191(digest, proof.requester, proof.requesterSig)) {
            revert InvalidRequesterAuthorization();
        }

        // Enforce agent-controller endorsement binding the registered agent key to (taskAuthDigest, c_y)
        address agentController = registry.getAgentController(proof.agentId);
        bytes32 endorseDigest = computeAgentEndorsementDigest(digest, proof.pubSignals[2]);
        if (!_verifyEip191(endorseDigest, agentController, proof.agentSig)) {
            revert InvalidAgentEndorsement();
        }

        uint256 nonce = proof.pubSignals[4];
        if (usedNonces[proof.requester][proof.agentId][nonce]) revert ReplayNonce();
        usedNonces[proof.requester][proof.agentId][nonce] = true;

        return circuitId;
    }

    function _verifyEip191(
        bytes32 digest,
        address expectedSigner,
        bytes calldata sig
    ) internal pure returns (bool) {
        if (expectedSigner == address(0) || sig.length != 65) return false;
        bytes32 r;
        bytes32 s;
        uint8 v;
        assembly {
            r := calldataload(sig.offset)
            s := calldataload(add(sig.offset, 32))
            v := byte(0, calldataload(add(sig.offset, 64)))
        }
        if (v < 27) v += 27;
        if (v != 27 && v != 28) return false;
        if (uint256(s) > SECP256K1_HALF_N) return false;

        bytes32 ethSigned = keccak256(
            abi.encodePacked("\x19Ethereum Signed Message:\n32", digest)
        );
        address recovered = ecrecover(ethSigned, v, r, s);
        return recovered != address(0) && recovered == expectedSigner;
    }

    function _verifySinglePairing(
        VerifyingKey storage vk,
        uint256[2] calldata pA,
        uint256[2][2] calldata pB,
        uint256[2] calldata pC,
        uint256[5] calldata pubSignals
    ) internal view returns (bool) {
        if (pA[0] >= Q || pA[1] >= Q || pC[0] >= Q || pC[1] >= Q) {
            return false;
        }
        for (uint256 j = 0; j < 5; j++) {
            if (pubSignals[j] >= R) return false;
        }

        uint256 vkX0 = vk.ic[0][0];
        uint256 vkX1 = vk.ic[0][1];
        for (uint256 j = 0; j < 5; j++) {
            (bool okMul, uint256 mx, uint256 my) =
                _ecMul(vk.ic[j + 1][0], vk.ic[j + 1][1], pubSignals[j]);
            if (!okMul) return false;
            (bool okAdd, uint256 sx, uint256 sy) = _ecAdd(vkX0, vkX1, mx, my);
            if (!okAdd) return false;
            vkX0 = sx;
            vkX1 = sy;
        }

        (uint256 negAx, uint256 negAy) = _negateG1(pA[0], pA[1]);

        uint256[] memory pairs = new uint256[](24);
        _writePair(pairs, 0, negAx, negAy, pB);
        _writePairMemG2(pairs, 1, vk.alpha1[0], vk.alpha1[1], vk.beta2);
        _writePairMemG2(pairs, 2, vkX0, vkX1, vk.gamma2);
        _writePairMemG2(pairs, 3, pC[0], pC[1], vk.delta2);

        return _ecPairing(pairs);
    }

    function _verifyBatchPairing(
        bytes32 circuitId,
        VerifyingKey storage vk,
        InferenceProof[] calldata proofs
    ) internal view returns (bool) {
        uint256 n = proofs.length;

        for (uint256 k = 0; k < n; k++) {
            InferenceProof calldata p = proofs[k];
            if (p.pA[0] >= Q || p.pA[1] >= Q || p.pC[0] >= Q || p.pC[1] >= Q) {
                return false;
            }
            for (uint256 j = 0; j < 5; j++) {
                if (p.pubSignals[j] >= R) return false;
            }
        }

        // Domain-separated Fiat-Shamir challenge seed binding circuitId, vk, and all batch proofs/inputs
        bytes32 batchSeed = keccak256(
            abi.encode("VerifiableMAS-BatchGroth16-v1", block.chainid, address(this), circuitId, vk.alpha1, vk.delta2, proofs)
        );
        uint256[] memory pairs = new uint256[](6 * (n + 3));

        BatchAccum memory acc;
        acc.sumR = 1;
        for (uint256 j = 0; j < 5; j++) {
            acc.pubAcc[j] = proofs[0].pubSignals[j];
        }
        acc.cSumX = proofs[0].pC[0];
        acc.cSumY = proofs[0].pC[1];

        (uint256 negAx0, uint256 negAy0) = _negateG1(proofs[0].pA[0], proofs[0].pA[1]);
        _writePair(pairs, 0, negAx0, negAy0, proofs[0].pB);

        for (uint256 k = 1; k < n; k++) {
            uint256 rK = (uint256(keccak256(abi.encodePacked(batchSeed, k))) % (R - 1)) + 1;
            if (!_accumulateBatchItem(acc, proofs[k], pairs, k, rK)) {
                return false;
            }
        }

        if (acc.sumR == 0) return false;
        if (!_appendBatchTailPairs(vk, acc, pairs, n)) {
            return false;
        }
        return _ecPairing(pairs);
    }

    function _accumulateBatchItem(
        BatchAccum memory acc,
        InferenceProof calldata p,
        uint256[] memory pairs,
        uint256 k,
        uint256 rK
    ) internal view returns (bool) {
        acc.sumR = addmod(acc.sumR, rK, R);
        for (uint256 j = 0; j < 5; j++) {
            acc.pubAcc[j] = addmod(acc.pubAcc[j], mulmod(rK, p.pubSignals[j], R), R);
        }

        {
            (uint256 negAx, uint256 negAy) = _negateG1(p.pA[0], p.pA[1]);
            (bool okA, uint256 scaledAx, uint256 scaledAy) = _ecMul(negAx, negAy, rK);
            if (!okA) return false;
            _writePair(pairs, k, scaledAx, scaledAy, p.pB);
        }

        {
            (bool okC, uint256 scaledCx, uint256 scaledCy) = _ecMul(p.pC[0], p.pC[1], rK);
            if (!okC) return false;
            (bool okAddC, uint256 sumX, uint256 sumY) =
                _ecAdd(acc.cSumX, acc.cSumY, scaledCx, scaledCy);
            if (!okAddC) return false;
            acc.cSumX = sumX;
            acc.cSumY = sumY;
        }
        return true;
    }

    function _appendBatchTailPairs(
        VerifyingKey storage vk,
        BatchAccum memory acc,
        uint256[] memory pairs,
        uint256 n
    ) internal view returns (bool) {
        {
            (bool okAlpha, uint256 alphaSumX, uint256 alphaSumY) =
                _ecMul(vk.alpha1[0], vk.alpha1[1], acc.sumR);
            if (!okAlpha) return false;
            _writePairMemG2(pairs, n, alphaSumX, alphaSumY, vk.beta2);
        }

        (bool okIc0, uint256 vkXSum0, uint256 vkXSum1) =
            _ecMul(vk.ic[0][0], vk.ic[0][1], acc.sumR);
        if (!okIc0) return false;
        for (uint256 j = 0; j < 5; j++) {
            (bool okMul, uint256 mx, uint256 my) =
                _ecMul(vk.ic[j + 1][0], vk.ic[j + 1][1], acc.pubAcc[j]);
            if (!okMul) return false;
            (bool okAddVk, uint256 sumX, uint256 sumY) = _ecAdd(vkXSum0, vkXSum1, mx, my);
            if (!okAddVk) return false;
            vkXSum0 = sumX;
            vkXSum1 = sumY;
        }
        _writePairMemG2(pairs, n + 1, vkXSum0, vkXSum1, vk.gamma2);
        _writePairMemG2(pairs, n + 2, acc.cSumX, acc.cSumY, vk.delta2);
        return true;
    }

    function _writePair(
        uint256[] memory pairs,
        uint256 index,
        uint256 g1x,
        uint256 g1y,
        uint256[2][2] calldata g2
    ) internal pure {
        uint256 off = 6 * index;
        pairs[off] = g1x;
        pairs[off + 1] = g1y;
        pairs[off + 2] = g2[0][0];
        pairs[off + 3] = g2[0][1];
        pairs[off + 4] = g2[1][0];
        pairs[off + 5] = g2[1][1];
    }

    function _writePairMemG2(
        uint256[] memory pairs,
        uint256 index,
        uint256 g1x,
        uint256 g1y,
        uint256[2][2] memory g2
    ) internal pure {
        uint256 off = 6 * index;
        pairs[off] = g1x;
        pairs[off + 1] = g1y;
        pairs[off + 2] = g2[0][0];
        pairs[off + 3] = g2[0][1];
        pairs[off + 4] = g2[1][0];
        pairs[off + 5] = g2[1][1];
    }

    function _negateG1(uint256 x, uint256 y) internal pure returns (uint256, uint256) {
        if (x == 0 && y == 0) return (0, 0);
        return (x, Q - y);
    }

    function _ecAdd(
        uint256 x1,
        uint256 y1,
        uint256 x2,
        uint256 y2
    ) internal view returns (bool ok, uint256 rx, uint256 ry) {
        assembly {
            let ptr := mload(0x40)
            mstore(ptr, x1)
            mstore(add(ptr, 32), y1)
            mstore(add(ptr, 64), x2)
            mstore(add(ptr, 96), y2)
            ok := staticcall(sub(gas(), 2000), 6, ptr, 128, ptr, 64)
            rx := mload(ptr)
            ry := mload(add(ptr, 32))
        }
    }

    function _ecMul(
        uint256 x,
        uint256 y,
        uint256 s
    ) internal view returns (bool ok, uint256 rx, uint256 ry) {
        assembly {
            let ptr := mload(0x40)
            mstore(ptr, x)
            mstore(add(ptr, 32), y)
            mstore(add(ptr, 64), s)
            ok := staticcall(sub(gas(), 2000), 7, ptr, 96, ptr, 64)
            rx := mload(ptr)
            ry := mload(add(ptr, 32))
        }
    }

    function _ecPairing(uint256[] memory pairs) internal view returns (bool) {
        bool ok;
        uint256 out;
        assembly {
            let ptr := add(pairs, 0x20)
            let byteLen := mul(mload(pairs), 32)
            let resPtr := mload(0x40)
            ok := staticcall(sub(gas(), 2000), 8, ptr, byteLen, resPtr, 32)
            out := mload(resPtr)
        }
        return ok && out == 1;
    }
}
