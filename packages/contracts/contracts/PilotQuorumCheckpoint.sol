// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.24;

import {AccessControlDefaultAdminRules} from
    "@openzeppelin/contracts/access/extensions/AccessControlDefaultAdminRules.sol";
import {Pausable} from "@openzeppelin/contracts/utils/Pausable.sol";

/// @notice On-chain N-of-M multi-operator root checkpoint with automatic disagreement halt.
/// @dev Mirrors `src/protocol/root_quorum.py`: when independent operators attest conflicting
/// roots for the same `(tenantHash, rootScope, configEpoch, approvalRevision)`, the tenant
/// enters a halted state until `DEFAULT_ADMIN_ROLE` clears the halt or reconfigures quorum.
/// That includes a conflicting attestation that arrives after revision N was finalized: a
/// configured operator of the same config epoch that disagrees with the just-published head
/// halts the tenant instead of being rejected as stale. Thresholds must be a strict majority.
contract PilotQuorumCheckpoint is AccessControlDefaultAdminRules, Pausable {
    uint256 private constant SCALAR_FIELD =
        21888242871839275222246405745257275088548364400416034343698204186575808495617;
    uint64 private constant MAX_SAFE_INTEGER = 9007199254740991;
    uint8 public constant MAX_OPERATORS = 16;
    bytes32 public constant PAUSER_ROLE = keccak256("PAUSER_ROLE");
    uint48 public constant INITIAL_ADMIN_DELAY = 2 days;

    error InvalidScope();
    error InvalidQuorumConfig();
    error UnauthorizedOperator();
    error TenantHalted();
    error StaleRevision();
    error InvalidApproval();
    error AlreadyAttested();

    struct Checkpoint {
        bytes32 snapshotDigest;
        uint256 root;
        uint64 revision;
        uint64 validFrom;
        uint64 validUntil;
        uint64 publishedAt;
        uint64 configEpoch;
        uint8 attestationCount;
    }

    struct PendingProposal {
        bytes32 snapshotDigest;
        uint256 root;
        uint64 validFrom;
        uint64 validUntil;
        uint8 count;
        bool finalized;
    }

    struct AttestationInput {
        bytes32 tenantHash;
        bytes32 rootScope;
        bytes32 snapshotDigest;
        uint256 root;
        uint64 expectedRevision;
        uint64 approvalRevision;
        uint64 validFrom;
        uint64 validUntil;
    }

    mapping(bytes32 tenantHash => uint64) public configEpochs;
    mapping(bytes32 tenantHash => uint8) public thresholds;
    mapping(bytes32 tenantHash => bool) public halted;
    mapping(bytes32 tenantHash => mapping(uint64 epoch => mapping(address operator => bool))) public isOperator;
    mapping(bytes32 key => Checkpoint) private _heads;
    mapping(bytes32 key => uint64) private _headPredecessorRevisions;
    mapping(bytes32 proposalKey => PendingProposal) private _proposals;
    mapping(bytes32 proposalKey => mapping(address operator => bool)) public hasAttested;

    event QuorumConfigured(bytes32 indexed tenantHash, uint64 indexed epoch, uint8 threshold, address[] operators);
    event OperatorAttested(
        bytes32 indexed tenantHash,
        bytes32 indexed rootScope,
        uint64 indexed revision,
        address operator,
        bytes32 snapshotDigest,
        uint256 root,
        uint8 count
    );
    event QuorumCheckpointPublished(
        bytes32 indexed tenantHash,
        bytes32 indexed rootScope,
        bytes32 indexed snapshotDigest,
        uint256 root,
        uint64 revision,
        uint64 validFrom,
        uint64 validUntil,
        uint64 configEpoch,
        uint8 attestationCount
    );
    event QuorumDisagreementHalted(
        bytes32 indexed tenantHash,
        bytes32 indexed rootScope,
        uint64 indexed revision,
        uint256 expectedRoot,
        uint256 conflictingRoot,
        address reportingOperator
    );
    event HaltCleared(bytes32 indexed tenantHash);

    constructor(address admin) AccessControlDefaultAdminRules(INITIAL_ADMIN_DELAY, admin) {
        _grantRole(PAUSER_ROLE, admin);
    }

    function pause() external onlyRole(PAUSER_ROLE) {
        _pause();
    }

    function unpause() external onlyRole(DEFAULT_ADMIN_ROLE) {
        _unpause();
    }

    function configureQuorum(bytes32 tenantHash, address[] calldata operators, uint8 threshold)
        external
        onlyRole(DEFAULT_ADMIN_ROLE)
    {
        if (tenantHash == bytes32(0)) revert InvalidScope();
        uint256 len = operators.length;
        // Strict majority (owner decision): two disjoint operator sets can never both reach
        // the threshold for different roots of the same revision.
        if (len == 0 || len > MAX_OPERATORS || threshold > len || uint256(threshold) * 2 <= len) {
            revert InvalidQuorumConfig();
        }
        uint64 nextEpoch = configEpochs[tenantHash] + 1;
        configEpochs[tenantHash] = nextEpoch;
        thresholds[tenantHash] = threshold;
        halted[tenantHash] = false;
        for (uint256 i; i < len; ++i) {
            address op = operators[i];
            if (op == address(0) || isOperator[tenantHash][nextEpoch][op]) revert InvalidQuorumConfig();
            isOperator[tenantHash][nextEpoch][op] = true;
        }
        emit QuorumConfigured(tenantHash, nextEpoch, threshold, operators);
    }

    function clearHalt(bytes32 tenantHash) external onlyRole(DEFAULT_ADMIN_ROLE) {
        if (tenantHash == bytes32(0)) revert InvalidScope();
        halted[tenantHash] = false;
        emit HaltCleared(tenantHash);
    }

    function head(bytes32 tenantHash, bytes32 rootScope) external view returns (Checkpoint memory) {
        return _heads[keccak256(abi.encode(tenantHash, rootScope))];
    }

    function isCurrent(bytes32 tenantHash, bytes32 rootScope) external view returns (bool) {
        Checkpoint storage current = _heads[keccak256(abi.encode(tenantHash, rootScope))];
        return current.revision != 0 && !halted[tenantHash] && current.configEpoch == configEpochs[tenantHash];
    }

    function attest(AttestationInput calldata input) external whenNotPaused returns (bool published) {
        if (input.tenantHash == bytes32(0) || input.rootScope == bytes32(0)) revert InvalidScope();
        if (halted[input.tenantHash]) revert TenantHalted();
        uint64 epoch = configEpochs[input.tenantHash];
        if (!isOperator[input.tenantHash][epoch][msg.sender]) revert UnauthorizedOperator();

        bytes32 headKey = keccak256(abi.encode(input.tenantHash, input.rootScope));
        Checkpoint storage previous = _heads[headKey];
        if (previous.revision != 0 && input.approvalRevision == previous.revision && previous.configEpoch == epoch) {
            return _lateAttestation(input, previous, epoch, headKey);
        }
        if (input.expectedRevision != previous.revision || input.approvalRevision <= previous.revision) {
            revert StaleRevision();
        }
        if (
            input.snapshotDigest == bytes32(0) || input.root >= SCALAR_FIELD
                || input.approvalRevision > MAX_SAFE_INTEGER || input.validFrom > block.timestamp
                || input.validFrom < previous.validFrom || input.validUntil <= block.timestamp
                || input.validUntil > MAX_SAFE_INTEGER || input.validUntil - input.validFrom > 1 days
        ) revert InvalidApproval();

        bytes32 proposalKey = keccak256(
            abi.encode(input.tenantHash, input.rootScope, epoch, input.expectedRevision, input.approvalRevision)
        );
        if (hasAttested[proposalKey][msg.sender]) revert AlreadyAttested();
        PendingProposal storage proposal = _proposals[proposalKey];

        if (proposal.count == 0) {
            proposal.snapshotDigest = input.snapshotDigest;
            proposal.root = input.root;
            proposal.validFrom = input.validFrom;
            proposal.validUntil = input.validUntil;
        } else if (
            proposal.snapshotDigest != input.snapshotDigest || proposal.root != input.root
                || proposal.validFrom != input.validFrom || proposal.validUntil != input.validUntil
        ) {
            hasAttested[proposalKey][msg.sender] = true;
            halted[input.tenantHash] = true;
            emit QuorumDisagreementHalted(
                input.tenantHash, input.rootScope, input.approvalRevision, proposal.root, input.root, msg.sender
            );
            return false;
        }

        hasAttested[proposalKey][msg.sender] = true;
        proposal.count += 1;
        emit OperatorAttested(
            input.tenantHash,
            input.rootScope,
            input.approvalRevision,
            msg.sender,
            input.snapshotDigest,
            input.root,
            proposal.count
        );

        if (proposal.count >= thresholds[input.tenantHash]) {
            proposal.finalized = true;
            _headPredecessorRevisions[headKey] = input.expectedRevision;
            _heads[headKey] = Checkpoint(
                input.snapshotDigest,
                input.root,
                input.approvalRevision,
                input.validFrom,
                input.validUntil,
                uint64(block.timestamp),
                epoch,
                proposal.count
            );
            emit QuorumCheckpointPublished(
                input.tenantHash,
                input.rootScope,
                input.snapshotDigest,
                input.root,
                input.approvalRevision,
                input.validFrom,
                input.validUntil,
                epoch,
                proposal.count
            );
            return true;
        }
        return false;
    }

    /// @dev A configured operator attesting the revision that is already the published head of
    /// this config epoch. The late input must still be well-formed and currently valid; a matching
    /// attestation is rejected as stale (no state change), while a conflicting one records the
    /// operator's attestation for this revision and halts the tenant so a slower operator is heard
    /// once without being able to re-halt the same revision after admin recovery.
    function _lateAttestation(
        AttestationInput calldata input,
        Checkpoint storage published,
        uint64 epoch,
        bytes32 headKey
    ) private returns (bool) {
        if (input.expectedRevision != _headPredecessorRevisions[headKey]) revert StaleRevision();
        if (
            input.snapshotDigest == bytes32(0) || input.root >= SCALAR_FIELD || input.validFrom > block.timestamp
                || input.validUntil <= block.timestamp || input.validUntil > MAX_SAFE_INTEGER
                || input.validUntil - input.validFrom > 1 days
        ) revert InvalidApproval();
        bytes32 proposalKey = keccak256(
            abi.encode(input.tenantHash, input.rootScope, epoch, input.expectedRevision, input.approvalRevision)
        );
        if (hasAttested[proposalKey][msg.sender]) revert AlreadyAttested();
        if (
            published.snapshotDigest == input.snapshotDigest && published.root == input.root
                && published.validFrom == input.validFrom && published.validUntil == input.validUntil
        ) revert StaleRevision();
        hasAttested[proposalKey][msg.sender] = true;
        halted[input.tenantHash] = true;
        emit QuorumDisagreementHalted(
            input.tenantHash, input.rootScope, input.approvalRevision, published.root, input.root, msg.sender
        );
        return false;
    }
}
