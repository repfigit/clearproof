// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.24;

import {PILOT_SIGNAL_COUNT} from "./generated/PilotSignalConstants.sol";
import {IPilotBytesVerifier} from "./PilotVerifierRouter.sol";

/// @notice Apache-2.0 8-signal Groth16 (BLS12-381) verifier over EIP-2537 precompiles (Pectra+).
/// @dev Implements `IPilotBytesVerifier` for curve-agnostic routing through `PilotVerifierRouter`.
/// Points use EIP-2537 encoding: Fp = 64-byte BE limb; G1 = 128 bytes (x||y);
/// G2 = 256 bytes ((x_c0, x_c1), (y_c0, y_c1)). Pre-audit development verifier.
contract PilotGroth16VerifierBLS is IPilotBytesVerifier {
    // BLS12-381 base field modulus q, split into 256-bit limbs (q = Q_HI * 2^256 + Q_LO)
    uint256 internal constant Q_HI = 34565483545414906068789196026815425751;
    uint256 internal constant Q_LO = 45442060874369865957053122457065728162598490762543039060009208264153100167851;

    /// @notice Order r of the BLS12-381 scalar field. Public signals must be strictly < r.
    uint256 public constant SNARK_SCALAR_FIELD =
        52435875175126190479447740508185965837690552500527637822603658699938581184513;

    error InvalidManifestDigest();
    error InvalidVerifyingKey();
    error InvalidProofLength();
    error PublicSignalExceedsScalarField();
    error ProofPointAtInfinity();
    error ProofPointNotCanonical();
    error PrecompileFailed();

    struct VerifyingKeyBLS {
        bytes alpha;
        bytes beta;
        bytes gamma;
        bytes delta;
        bytes[9] ic;
    }

    bytes32 public immutable artifactManifestDigest;
    bytes32 public immutable verificationKeyCommitment;

    bytes private _alpha;
    bytes private _beta;
    bytes private _gamma;
    bytes private _delta;
    bytes[9] private _ic;

    constructor(VerifyingKeyBLS memory vk, bytes32 _artifactManifestDigest) {
        if (_artifactManifestDigest == bytes32(0)) revert InvalidManifestDigest();
        if (
            vk.alpha.length != 128 || vk.beta.length != 256 || vk.gamma.length != 256 || vk.delta.length != 256
                || _isZeroMemory(vk.alpha) || _isZeroMemory(vk.beta) || _isZeroMemory(vk.gamma)
                || _isZeroMemory(vk.delta) || keccak256(vk.gamma) == keccak256(vk.delta)
        ) {
            revert InvalidVerifyingKey();
        }
        for (uint256 i = 0; i < 9; i++) {
            if (vk.ic[i].length != 128 || _isZeroMemory(vk.ic[i])) revert InvalidVerifyingKey();
            _ic[i] = vk.ic[i];
        }
        _alpha = vk.alpha;
        _beta = vk.beta;
        _gamma = vk.gamma;
        _delta = vk.delta;
        artifactManifestDigest = _artifactManifestDigest;
        verificationKeyCommitment = keccak256(abi.encode(vk));
    }

    function proofProfile() external pure returns (string memory) {
        return "pilot-transfer-v3";
    }

    function curve() external pure returns (string memory) {
        return "bls12-381";
    }

    function assurance() external pure returns (string memory) {
        return "development-unapproved";
    }

    /// @notice Verify a 512-byte EIP-2537 BLS12-381 Groth16 proof (A||B||C) for 8 pilot signals.
    function verifyProofBytes(bytes calldata proof, uint256[PILOT_SIGNAL_COUNT] calldata signals)
        external
        view
        override
        returns (bool)
    {
        if (proof.length != 512) revert InvalidProofLength();
        for (uint256 i = 0; i < PILOT_SIGNAL_COUNT; i++) {
            if (signals[i] >= SNARK_SCALAR_FIELD) revert PublicSignalExceedsScalarField();
        }
        if (_isZeroCalldata(proof[0:128]) || _isZeroCalldata(proof[128:384]) || _isZeroCalldata(proof[384:512])) {
            revert ProofPointAtInfinity();
        }
        if (!_isCanonicalFp(proof[64:128])) revert ProofPointNotCanonical();

        bytes memory vkX = _computeVkX(signals);
        bytes memory negA = _negateG1(proof[0:128]);
        return _pairingCheck(negA, proof[128:384], vkX, proof[384:512]);
    }

    function _isZeroMemory(bytes memory data) internal pure returns (bool zero) {
        assembly {
            let acc := 0
            let len := mload(data)
            let ptr := add(data, 32)
            for { let i := 0 } lt(i, len) { i := add(i, 32) } {
                acc := or(acc, mload(add(ptr, i)))
            }
            zero := iszero(acc)
        }
    }

    function _isZeroCalldata(bytes calldata data) internal pure returns (bool zero) {
        assembly {
            let acc := 0
            for { let i := 0 } lt(i, data.length) { i := add(i, 32) } {
                acc := or(acc, calldataload(add(data.offset, i)))
            }
            zero := iszero(acc)
        }
    }

    function _isCanonicalFp(bytes calldata limb) internal pure returns (bool) {
        uint256 hi = uint256(bytes32(limb[0:32]));
        uint256 lo = uint256(bytes32(limb[32:64]));
        if (hi != Q_HI) return hi < Q_HI;
        return lo < Q_LO;
    }

    function _computeVkX(uint256[PILOT_SIGNAL_COUNT] calldata signals) internal view returns (bytes memory vkX) {
        bytes memory msmInput = abi.encodePacked(_ic[0], bytes32(uint256(1)));
        for (uint256 i = 0; i < PILOT_SIGNAL_COUNT; i++) {
            msmInput = bytes.concat(msmInput, _ic[i + 1], bytes32(signals[i]));
        }
        vkX = new bytes(128);
        bool ok;
        assembly {
            ok := staticcall(gas(), 0x0c, add(msmInput, 32), mload(msmInput), add(vkX, 32), 128)
        }
        if (!ok) revert PrecompileFailed();
    }

    function _negateG1(bytes calldata point) internal pure returns (bytes memory neg) {
        neg = point[:];
        assembly {
            let dst := add(neg, 32)
            let yHi := mload(add(dst, 64))
            let yLo := mload(add(dst, 96))
            let borrow := lt(Q_LO, yLo)
            mstore(add(dst, 64), sub(sub(Q_HI, yHi), borrow))
            mstore(add(dst, 96), sub(Q_LO, yLo))
        }
    }

    function _pairingCheck(bytes memory negA, bytes calldata pB, bytes memory vkX, bytes calldata pC)
        internal
        view
        returns (bool)
    {
        bytes memory pair12 = bytes.concat(negA, pB, _alpha, _beta);
        bytes memory pair34 = bytes.concat(vkX, _gamma, pC, _delta);
        bytes memory pairingInput = bytes.concat(pair12, pair34);
        bytes memory result = new bytes(32);
        bool ok;
        assembly {
            ok := staticcall(gas(), 0x0f, add(pairingInput, 32), mload(pairingInput), add(result, 32), 32)
        }
        if (!ok) revert PrecompileFailed();
        return abi.decode(result, (uint256)) == 1;
    }
}
