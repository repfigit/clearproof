// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.24;

import {PILOT_SIGNAL_COUNT, PilotSignalConstants} from "./generated/PilotSignalConstants.sol";
import {PilotQuorumCheckpoint} from "./PilotQuorumCheckpoint.sol";
import {PilotVerifierRouter} from "./PilotVerifierRouter.sol";

import {AccessControlDefaultAdminRules} from
    "@openzeppelin/contracts/access/extensions/AccessControlDefaultAdminRules.sol";
import {Pausable} from "@openzeppelin/contracts/utils/Pausable.sol";

/// @notice Crypto-agile, quorum-backed pilot-transfer-v3 registry.
/// @dev Keeps `PilotCurrentRegistry` untouched while delegating proof verification to
/// `PilotVerifierRouter` (supporting BN254 Groth16 and curve-agnostic bytes verifiers such
/// as EIP-2537 BLS12-381) and reading current N-of-M root heads directly from
/// `PilotQuorumCheckpoint` (halting automatically on operator disagreement).
/// `MIRROR_ROLE` does not choose which quorum scopes back a tenant or which verifier
/// selector is acceptable: `DEFAULT_ADMIN_ROLE` pins each tenant's issuer and sanctions
/// root scopes and allowlists selectors, and every mirror must use exactly those.
contract PilotGovernedRegistry is AccessControlDefaultAdminRules, Pausable {
    bytes32 public constant PAUSER_ROLE = keccak256("PAUSER_ROLE");
    bytes32 public constant MIRROR_ROLE = keccak256("MIRROR_ROLE");
    uint48 public constant INITIAL_ADMIN_DELAY = 2 days;

    error InvalidDependency();
    error DependencyCodeChanged();
    error InvalidInput();
    error QuorumHalted();
    error RootNotCurrent();
    error RootMismatch();
    error DomainMismatch();
    error InvalidProofWindow();
    error ProofInvalid();
    error ReceiptAlreadyMirrored();
    error NullifierAlreadyUsed();
    error ScopesNotPinned();
    error ScopeMismatch();
    error SelectorNotAllowed();

    struct MirrorInput {
        bytes32 tenantHash;
        bytes32 issuerRootScope;
        bytes32 sanctionsRootScope;
        bytes32 receiptId;
        bytes32 selector;
    }

    struct MirroredReceipt {
        bytes32 receiptId;
        bytes32 selector;
        bytes32 issuerRootScope;
        bytes32 sanctionsRootScope;
        uint256 projectionCommitment;
        uint256 authorizationNullifier;
        uint64 evaluatedAt;
        uint64 proofExpiresAt;
        uint64 mirroredAt;
        uint64 issuerRevision;
        uint64 sanctionsRevision;
    }

    PilotVerifierRouter public immutable router;
    bytes32 public immutable routerCodeHash;
    PilotQuorumCheckpoint public immutable quorumCheckpoint;
    bytes32 public immutable quorumCodeHash;

    mapping(bytes32 key => MirroredReceipt) private _receipts;
    mapping(bytes32 tenantHash => mapping(uint256 nullifier => bool)) public usedNullifiers;
    /// @notice Admin-pinned canonical issuer-root quorum scope per tenant (zero = unpinned).
    mapping(bytes32 tenantHash => bytes32) public issuerRootScopes;
    /// @notice Admin-pinned canonical sanctions-root quorum scope per tenant (zero = unpinned).
    mapping(bytes32 tenantHash => bytes32) public sanctionsRootScopes;
    /// @notice Router selectors the admin accepts for mirroring.
    mapping(bytes32 selector => bool) public allowedSelectors;

    event TenantScopesPinned(bytes32 indexed tenantHash, bytes32 issuerRootScope, bytes32 sanctionsRootScope);
    event SelectorAllowed(bytes32 indexed selector, bool allowed);

    event GovernedReceiptMirrored(
        bytes32 indexed tenantHash,
        bytes32 indexed receiptId,
        bytes32 indexed selector,
        uint256 authorizationNullifier,
        uint64 issuerRevision,
        uint64 sanctionsRevision
    );

    constructor(address admin, address _router, address _quorumCheckpoint)
        AccessControlDefaultAdminRules(INITIAL_ADMIN_DELAY, admin)
    {
        if (
            _router == address(0) || _router.code.length == 0 || _quorumCheckpoint == address(0)
                || _quorumCheckpoint.code.length == 0
        ) {
            revert InvalidDependency();
        }
        _grantRole(PAUSER_ROLE, admin);
        _grantRole(MIRROR_ROLE, admin);
        router = PilotVerifierRouter(_router);
        routerCodeHash = _router.codehash;
        quorumCheckpoint = PilotQuorumCheckpoint(_quorumCheckpoint);
        quorumCodeHash = _quorumCheckpoint.codehash;
    }

    function pause() external onlyRole(PAUSER_ROLE) {
        _pause();
    }

    function unpause() external onlyRole(DEFAULT_ADMIN_ROLE) {
        _unpause();
    }

    /// @notice Pin the canonical quorum scopes for a tenant. Repinning replaces both scopes.
    function setTenantScopes(bytes32 tenantHash, bytes32 issuerRootScope, bytes32 sanctionsRootScope)
        external
        onlyRole(DEFAULT_ADMIN_ROLE)
    {
        if (
            tenantHash == bytes32(0) || issuerRootScope == bytes32(0) || sanctionsRootScope == bytes32(0)
                || issuerRootScope == sanctionsRootScope
        ) {
            revert InvalidInput();
        }
        issuerRootScopes[tenantHash] = issuerRootScope;
        sanctionsRootScopes[tenantHash] = sanctionsRootScope;
        emit TenantScopesPinned(tenantHash, issuerRootScope, sanctionsRootScope);
    }

    /// @notice Allow or disallow a router selector for mirroring.
    function setSelectorAllowed(bytes32 selector, bool allowed) external onlyRole(DEFAULT_ADMIN_ROLE) {
        if (selector == bytes32(0)) revert InvalidInput();
        allowedSelectors[selector] = allowed;
        emit SelectorAllowed(selector, allowed);
    }

    function receiptKey(bytes32 tenantHash, bytes32 receiptId) public pure returns (bytes32) {
        return keccak256(abi.encode(tenantHash, receiptId));
    }

    function getReceipt(bytes32 tenantHash, bytes32 receiptId) external view returns (MirroredReceipt memory) {
        return _receipts[receiptKey(tenantHash, receiptId)];
    }

    function _validateContext(MirrorInput calldata input, uint256[PILOT_SIGNAL_COUNT] calldata signals)
        internal
        view
        returns (uint64 issuerRev, uint64 sanctionsRev)
    {
        if (address(router).codehash != routerCodeHash || address(quorumCheckpoint).codehash != quorumCodeHash) {
            revert DependencyCodeChanged();
        }
        if (
            input.tenantHash == bytes32(0) || input.issuerRootScope == bytes32(0)
                || input.sanctionsRootScope == bytes32(0) || input.receiptId == bytes32(0)
                || input.selector == bytes32(0)
        ) {
            revert InvalidInput();
        }
        bytes32 pinnedIssuerScope = issuerRootScopes[input.tenantHash];
        if (pinnedIssuerScope == bytes32(0)) revert ScopesNotPinned();
        if (
            input.issuerRootScope != pinnedIssuerScope
                || input.sanctionsRootScope != sanctionsRootScopes[input.tenantHash]
        ) {
            revert ScopeMismatch();
        }
        if (!allowedSelectors[input.selector]) revert SelectorNotAllowed();
        if (signals[6] != block.chainid || signals[7] != uint256(uint160(address(this)))) {
            revert DomainMismatch();
        }
        if (
            signals[3] == 0 || signals[4] == 0 || signals[4] > block.timestamp || signals[5] <= signals[4]
                || signals[5] - signals[4] > PilotSignalConstants.PROOF_LIFETIME_SECONDS || block.timestamp >= signals[5]
        ) {
            revert InvalidProofWindow();
        }
        if (quorumCheckpoint.halted(input.tenantHash)) revert QuorumHalted();
        if (
            !quorumCheckpoint.isCurrent(input.tenantHash, input.issuerRootScope)
                || !quorumCheckpoint.isCurrent(input.tenantHash, input.sanctionsRootScope)
        ) {
            revert RootNotCurrent();
        }
        PilotQuorumCheckpoint.Checkpoint memory issuerHead =
            quorumCheckpoint.head(input.tenantHash, input.issuerRootScope);
        PilotQuorumCheckpoint.Checkpoint memory sanctionsHead =
            quorumCheckpoint.head(input.tenantHash, input.sanctionsRootScope);
        if (issuerHead.root != signals[1] || sanctionsHead.root != signals[2]) revert RootMismatch();
        // isCurrent() only covers revision, halt and epoch. Like PilotCurrentRegistry,
        // each head must also have been valid at evaluation time and must not have
        // expired, or a sanctions root nobody re-attests would stay usable forever.
        if (!_headValidAt(issuerHead, signals[4]) || !_headValidAt(sanctionsHead, signals[4])) {
            revert RootNotCurrent();
        }
        return (issuerHead.revision, sanctionsHead.revision);
    }

    function _headValidAt(PilotQuorumCheckpoint.Checkpoint memory head, uint256 evaluatedAt)
        private
        view
        returns (bool)
    {
        return head.validFrom <= evaluatedAt && block.timestamp < head.validUntil;
    }

    function _recordMirror(
        MirrorInput calldata input,
        uint256[PILOT_SIGNAL_COUNT] calldata signals,
        uint64 issuerRev,
        uint64 sanctionsRev
    ) internal {
        bytes32 rKey = receiptKey(input.tenantHash, input.receiptId);
        if (_receipts[rKey].mirroredAt != 0) revert ReceiptAlreadyMirrored();
        if (usedNullifiers[input.tenantHash][signals[3]]) revert NullifierAlreadyUsed();

        usedNullifiers[input.tenantHash][signals[3]] = true;
        _receipts[rKey] = MirroredReceipt({
            receiptId: input.receiptId,
            selector: input.selector,
            issuerRootScope: input.issuerRootScope,
            sanctionsRootScope: input.sanctionsRootScope,
            projectionCommitment: signals[0],
            authorizationNullifier: signals[3],
            evaluatedAt: uint64(signals[4]),
            proofExpiresAt: uint64(signals[5]),
            mirroredAt: uint64(block.timestamp),
            issuerRevision: issuerRev,
            sanctionsRevision: sanctionsRev
        });
        emit GovernedReceiptMirrored(
            input.tenantHash, input.receiptId, input.selector, signals[3], issuerRev, sanctionsRev
        );
    }

    /// @notice Verify a BN254 Groth16 proof through `PilotVerifierRouter` against current quorum roots and mirror receipt.
    function verifyAndMirrorBN254(
        MirrorInput calldata input,
        uint256[2] calldata a,
        uint256[2][2] calldata b,
        uint256[2] calldata c,
        uint256[PILOT_SIGNAL_COUNT] calldata signals
    ) external onlyRole(MIRROR_ROLE) whenNotPaused {
        (uint64 issuerRev, uint64 sanctionsRev) = _validateContext(input, signals);
        if (!router.verifyProof(input.selector, a, b, c, signals)) revert ProofInvalid();
        _recordMirror(input, signals, issuerRev, sanctionsRev);
    }

    /// @notice Verify a curve-agnostic bytes proof (e.g., EIP-2537 BLS12-381) through `PilotVerifierRouter` and mirror receipt.
    function verifyAndMirrorBytes(
        MirrorInput calldata input,
        bytes calldata proof,
        uint256[PILOT_SIGNAL_COUNT] calldata signals
    ) external onlyRole(MIRROR_ROLE) whenNotPaused {
        (uint64 issuerRev, uint64 sanctionsRev) = _validateContext(input, signals);
        if (!router.verifyProofBytes(input.selector, proof, signals)) revert ProofInvalid();
        _recordMirror(input, signals, issuerRev, sanctionsRev);
    }
}
