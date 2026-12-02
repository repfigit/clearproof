// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.24;

import {PILOT_SIGNAL_COUNT} from "./generated/PilotSignalConstants.sol";

import {AccessControlDefaultAdminRules} from
    "@openzeppelin/contracts/access/extensions/AccessControlDefaultAdminRules.sol";
import {Pausable} from "@openzeppelin/contracts/utils/Pausable.sol";

interface IPilotVerifier {
    function verifyProof(
        uint256[2] calldata a,
        uint256[2][2] calldata b,
        uint256[2] calldata c,
        uint256[PILOT_SIGNAL_COUNT] calldata signals
    ) external view returns (bool);

    function artifactManifestDigest() external view returns (bytes32);
}

interface IPilotBytesVerifier {
    function verifyProofBytes(bytes calldata proof, uint256[PILOT_SIGNAL_COUNT] calldata signals)
        external
        view
        returns (bool);

    function artifactManifestDigest() external view returns (bytes32);
}

/// @notice Timelocked, codehash-pinned 8-signal verifier router for pilot-transfer-v3.
/// @dev Allows migrating proof systems or curves (BN254 -> BLS12-381 / fflonk) under
/// explicit selectors without redeploying registries bound to `domain_registry`.
contract PilotVerifierRouter is AccessControlDefaultAdminRules, Pausable {
    error InvalidDelay();
    error InvalidSelector();
    error InvalidVerifier();
    error SelectorReserved();
    error VerifierNotFound();
    error VerifierNotActive();
    error VerifierDisabledError();
    error VerifierAlreadyRetiring();
    error TimelockActive();
    error VerifierCodeChanged();

    bytes32 public constant PAUSER_ROLE = keccak256("PAUSER_ROLE");
    bytes32 public constant EMERGENCY_ROLE = keccak256("EMERGENCY_ROLE");
    uint48 public constant INITIAL_ADMIN_DELAY = 2 days;
    uint256 public constant RETIREMENT_GRACE = 1 days;

    uint256 public immutable minTimelock;

    struct VerifierInfo {
        address verifier;
        bytes32 codeHash;
        bytes32 manifestDigest;
        uint64 registeredAt;
        uint64 retiredAt;
        uint64 graceEndsAt;
        uint64 disabledAt;
        bool active;
        string name;
    }

    struct PendingRegistration {
        address verifier;
        bytes32 codeHash;
        bytes32 manifestDigest;
        uint64 activateAfter;
        string name;
    }

    mapping(bytes32 => VerifierInfo) public verifiers;
    mapping(bytes32 => PendingRegistration) public pendingRegistrations;
    mapping(bytes32 => uint64) public pendingRetirements;

    event VerifierScheduled(
        bytes32 indexed selector, address indexed verifier, bytes32 manifestDigest, uint64 activateAfter, string name
    );
    event VerifierActivated(bytes32 indexed selector, address indexed verifier, bytes32 manifestDigest);
    event VerifierRetirementScheduled(bytes32 indexed selector, uint64 retireAfter);
    event VerifierRetired(bytes32 indexed selector, uint64 graceEndsAt);
    event VerifierDisabled(bytes32 indexed selector, address indexed verifier);

    constructor(address admin, uint256 _minTimelock) AccessControlDefaultAdminRules(INITIAL_ADMIN_DELAY, admin) {
        if (_minTimelock == 0) revert InvalidDelay();
        _grantRole(PAUSER_ROLE, admin);
        _grantRole(EMERGENCY_ROLE, admin);
        minTimelock = _minTimelock;
    }

    function pause() external onlyRole(PAUSER_ROLE) {
        _pause();
    }

    function unpause() external onlyRole(DEFAULT_ADMIN_ROLE) {
        _unpause();
    }

    function registerVerifier(bytes32 selector, address verifier, string calldata name)
        external
        onlyRole(DEFAULT_ADMIN_ROLE)
    {
        if (selector == bytes32(0)) revert InvalidSelector();
        if (verifier == address(0) || verifier.code.length == 0) revert InvalidVerifier();
        if (verifiers[selector].verifier != address(0) || pendingRegistrations[selector].verifier != address(0)) {
            revert SelectorReserved();
        }
        bytes32 manifestDigest = IPilotVerifier(verifier).artifactManifestDigest();
        if (manifestDigest == bytes32(0)) revert InvalidVerifier();
        uint64 activateAfter = uint64(block.timestamp + minTimelock);
        pendingRegistrations[selector] = PendingRegistration({
            verifier: verifier,
            codeHash: verifier.codehash,
            manifestDigest: manifestDigest,
            activateAfter: activateAfter,
            name: name
        });
        emit VerifierScheduled(selector, verifier, manifestDigest, activateAfter, name);
    }

    function activateVerifier(bytes32 selector) external onlyRole(DEFAULT_ADMIN_ROLE) {
        PendingRegistration storage pending = pendingRegistrations[selector];
        if (pending.verifier == address(0)) revert VerifierNotFound();
        if (block.timestamp < pending.activateAfter) revert TimelockActive();
        if (pending.verifier.codehash != pending.codeHash) revert VerifierCodeChanged();
        verifiers[selector] = VerifierInfo({
            verifier: pending.verifier,
            codeHash: pending.codeHash,
            manifestDigest: pending.manifestDigest,
            registeredAt: uint64(block.timestamp),
            retiredAt: 0,
            graceEndsAt: 0,
            disabledAt: 0,
            active: true,
            name: pending.name
        });
        address activated = pending.verifier;
        bytes32 digest = pending.manifestDigest;
        delete pendingRegistrations[selector];
        emit VerifierActivated(selector, activated, digest);
    }

    function scheduleRetirement(bytes32 selector) external onlyRole(DEFAULT_ADMIN_ROLE) {
        VerifierInfo storage info = verifiers[selector];
        if (info.verifier == address(0)) revert VerifierNotFound();
        if (!info.active) revert VerifierNotActive();
        if (pendingRetirements[selector] != 0) revert VerifierAlreadyRetiring();
        uint64 retireAfter = uint64(block.timestamp + minTimelock);
        pendingRetirements[selector] = retireAfter;
        emit VerifierRetirementScheduled(selector, retireAfter);
    }

    function completeRetirement(bytes32 selector) external onlyRole(DEFAULT_ADMIN_ROLE) {
        uint64 retireAfter = pendingRetirements[selector];
        if (retireAfter == 0) revert VerifierNotFound();
        if (block.timestamp < retireAfter) revert TimelockActive();
        VerifierInfo storage info = verifiers[selector];
        if (info.disabledAt != 0) revert VerifierDisabledError();
        info.active = false;
        info.retiredAt = uint64(block.timestamp);
        info.graceEndsAt = uint64(block.timestamp + RETIREMENT_GRACE);
        delete pendingRetirements[selector];
        emit VerifierRetired(selector, info.graceEndsAt);
    }

    /// @notice Emergency kill switch: immediately terminates acceptance including retirement grace.
    function disableVerifier(bytes32 selector) external onlyRole(EMERGENCY_ROLE) {
        VerifierInfo storage info = verifiers[selector];
        if (info.verifier == address(0)) revert VerifierNotFound();
        if (info.disabledAt != 0) revert VerifierDisabledError();
        info.active = false;
        info.disabledAt = uint64(block.timestamp);
        emit VerifierDisabled(selector, info.verifier);
    }

    function isVerifierResolvable(bytes32 selector) public view returns (bool) {
        VerifierInfo storage info = verifiers[selector];
        if (info.verifier == address(0) || info.disabledAt != 0) return false;
        if (info.active) return true;
        return block.timestamp <= info.graceEndsAt;
    }

    function getVerifier(bytes32 selector) external view returns (address) {
        return verifiers[selector].verifier;
    }

    function _resolveVerifier(bytes32 selector, uint256 evaluatedAt) internal view returns (address) {
        VerifierInfo storage info = verifiers[selector];
        if (info.verifier == address(0)) revert VerifierNotFound();
        if (!isVerifierResolvable(selector)) revert VerifierDisabledError();
        if (info.verifier.codehash != info.codeHash) revert VerifierCodeChanged();
        // Signal[4] is evaluated_at in pilot-transfer-v3: during retirement grace,
        // reject newly evaluated proofs while still verifying in-flight proofs.
        if (!info.active && evaluatedAt > info.retiredAt) revert VerifierDisabledError();
        return info.verifier;
    }

    function verifyProof(
        bytes32 selector,
        uint256[2] calldata a,
        uint256[2][2] calldata b,
        uint256[2] calldata c,
        uint256[PILOT_SIGNAL_COUNT] calldata signals
    ) external view whenNotPaused returns (bool) {
        address target = _resolveVerifier(selector, signals[4]);
        return IPilotVerifier(target).verifyProof(a, b, c, signals);
    }

    /// @notice Curve- and proof-system-agnostic verification entrypoint (e.g., EIP-2537 BLS12-381, FFLONK).
    function verifyProofBytes(
        bytes32 selector,
        bytes calldata proof,
        uint256[PILOT_SIGNAL_COUNT] calldata signals
    ) external view whenNotPaused returns (bool) {
        address target = _resolveVerifier(selector, signals[4]);
        return IPilotBytesVerifier(target).verifyProofBytes(proof, signals);
    }
}
