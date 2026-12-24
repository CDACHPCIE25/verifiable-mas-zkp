// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/**
 * @title AgentRegistry
 * @notice Decentralized identity, model-commitment registry, and Beta-Bernoulli reputation
 *         tracking for verifiable multi-agent AI systems.
 */
contract AgentRegistry {
    struct AgentRecord {
        address controller;
        bytes32 pubKeyHash;
        string[] capabilities;
        uint64 registeredAt;
        uint64 lastActivityAt;
        uint32 successes;
        uint32 failures;
        bool active;
        bool exists;
    }

    struct ModelRecord {
        uint256 modelCommitment; // Poseidon commitment c_theta in BN254 scalar field
        bytes32 circuitId;       // Registered circuit tier/version identifier
        uint64 registeredAt;
        bool active;
        bool exists;
    }

    address public admin;
    address public verifierContract;

    mapping(bytes32 => AgentRecord) private _agents;
    mapping(bytes32 => mapping(uint256 => ModelRecord)) private _models;

    event VerifierUpdated(address indexed previousVerifier, address indexed newVerifier);
    event AgentRegistered(
        bytes32 indexed agentId,
        address indexed controller,
        bytes32 pubKeyHash,
        uint256 timestamp
    );
    event AgentStatusChanged(bytes32 indexed agentId, bool active, uint256 timestamp);
    event ModelRegistered(
        bytes32 indexed agentId,
        uint256 indexed version,
        uint256 modelCommitment,
        bytes32 indexed circuitId,
        uint256 timestamp
    );
    event ReputationUpdated(
        bytes32 indexed agentId,
        bool success,
        uint32 successes,
        uint32 failures
    );

    error NotAdmin();
    error NotControllerOrAdmin();
    error NotVerifier();
    error AgentAlreadyExists();
    error AgentNotFound();
    error AgentInactive();
    error InvalidKeyHash();
    error InvalidModelCommitment();
    error ModelAlreadyRegistered();
    error InvalidPrior();

    modifier onlyAdmin() {
        if (msg.sender != admin) revert NotAdmin();
        _;
    }

    modifier onlyControllerOrAdmin(bytes32 agentId) {
        AgentRecord storage agent = _agents[agentId];
        if (!agent.exists) revert AgentNotFound();
        if (msg.sender != agent.controller && msg.sender != admin) {
            revert NotControllerOrAdmin();
        }
        _;
    }

    modifier onlyVerifier() {
        if (msg.sender != verifierContract) revert NotVerifier();
        _;
    }

    constructor() {
        admin = msg.sender;
    }

    function setVerifierContract(address newVerifier) external onlyAdmin {
        address prev = verifierContract;
        verifierContract = newVerifier;
        emit VerifierUpdated(prev, newVerifier);
    }

    function registerAgent(
        bytes32 agentId,
        bytes32 pubKeyHash,
        string[] calldata capabilities
    ) external {
        if (_agents[agentId].exists) revert AgentAlreadyExists();
        if (pubKeyHash == bytes32(0)) revert InvalidKeyHash();

        AgentRecord storage rec = _agents[agentId];
        rec.controller = msg.sender;
        rec.pubKeyHash = pubKeyHash;
        for (uint256 i = 0; i < capabilities.length; i++) {
            rec.capabilities.push(capabilities[i]);
        }
        rec.registeredAt = uint64(block.timestamp);
        rec.lastActivityAt = uint64(block.timestamp);
        rec.active = true;
        rec.exists = true;

        emit AgentRegistered(agentId, msg.sender, pubKeyHash, block.timestamp);
    }

    function registerModel(
        bytes32 agentId,
        uint256 version,
        uint256 modelCommitment,
        bytes32 circuitId
    ) external onlyControllerOrAdmin(agentId) {
        if (!_agents[agentId].active) revert AgentInactive();
        if (modelCommitment == 0) revert InvalidModelCommitment();
        if (_models[agentId][version].exists) revert ModelAlreadyRegistered();

        _models[agentId][version] = ModelRecord({
            modelCommitment: modelCommitment,
            circuitId: circuitId,
            registeredAt: uint64(block.timestamp),
            active: true,
            exists: true
        });
        _agents[agentId].lastActivityAt = uint64(block.timestamp);

        emit ModelRegistered(agentId, version, modelCommitment, circuitId, block.timestamp);
    }

    function revokeAgent(bytes32 agentId) external onlyControllerOrAdmin(agentId) {
        _agents[agentId].active = false;
        _agents[agentId].lastActivityAt = uint64(block.timestamp);
        emit AgentStatusChanged(agentId, false, block.timestamp);
    }

    function reactivateAgent(bytes32 agentId) external onlyAdmin {
        if (!_agents[agentId].exists) revert AgentNotFound();
        _agents[agentId].active = true;
        _agents[agentId].lastActivityAt = uint64(block.timestamp);
        emit AgentStatusChanged(agentId, true, block.timestamp);
    }

    function recordOutcome(bytes32 agentId, bool success) external onlyVerifier {
        _applyOutcome(agentId, success);
    }

    /**
     * @notice Governance/dispute-oracle path to attribute verified failures (or successes)
     *         without letting unauthenticated callers grief reputation via invalid proofs.
     */
    function recordDisputedOutcome(bytes32 agentId, bool success) external onlyAdmin {
        _applyOutcome(agentId, success);
    }

    function _applyOutcome(bytes32 agentId, bool success) internal {
        AgentRecord storage rec = _agents[agentId];
        if (!rec.exists) revert AgentNotFound();
        if (success) {
            rec.successes += 1;
        } else {
            rec.failures += 1;
        }
        rec.lastActivityAt = uint64(block.timestamp);
        emit ReputationUpdated(agentId, success, rec.successes, rec.failures);
    }

    /**
     * @notice Beta-Bernoulli posterior mean scaled to [0, 100]:
     *         R = 100 * (alpha0 + successes) / (alpha0 + beta0 + successes + failures)
     */
    function getReputation(
        bytes32 agentId,
        uint256 alpha0,
        uint256 beta0
    ) public view returns (uint256) {
        if (!_agents[agentId].exists) revert AgentNotFound();
        if (alpha0 == 0 || beta0 == 0) revert InvalidPrior();
        AgentRecord storage rec = _agents[agentId];
        uint256 num = 100 * (alpha0 + rec.successes);
        uint256 den = alpha0 + beta0 + rec.successes + rec.failures;
        return num / den;
    }

    function getReputationScore(bytes32 agentId) external view returns (uint256) {
        return getReputation(agentId, 1, 1);
    }

    function isAgentActive(bytes32 agentId) external view returns (bool) {
        return _agents[agentId].exists && _agents[agentId].active;
    }

    function getAgentController(bytes32 agentId) external view returns (address) {
        return _agents[agentId].controller;
    }

    function getAgent(
        bytes32 agentId
    )
        external
        view
        returns (
            address controller,
            bytes32 pubKeyHash,
            string[] memory capabilities,
            uint64 registeredAt,
            uint64 lastActivityAt,
            uint32 successes,
            uint32 failures,
            bool active,
            bool exists
        )
    {
        AgentRecord storage rec = _agents[agentId];
        return (
            rec.controller,
            rec.pubKeyHash,
            rec.capabilities,
            rec.registeredAt,
            rec.lastActivityAt,
            rec.successes,
            rec.failures,
            rec.active,
            rec.exists
        );
    }

    function getModel(
        bytes32 agentId,
        uint256 version
    )
        external
        view
        returns (
            uint256 modelCommitment,
            bytes32 circuitId,
            uint64 registeredAt,
            bool active,
            bool exists
        )
    {
        ModelRecord storage m = _models[agentId][version];
        return (m.modelCommitment, m.circuitId, m.registeredAt, m.active, m.exists);
    }
}
