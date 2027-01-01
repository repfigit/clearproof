// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.24;

import {PilotSignalConstants as P, PILOT_SIGNAL_COUNT} from "./generated/PilotSignalConstants.sol";

import {Pairing} from "./Pairing.sol";

/// @notice Fixed eight-signal Groth16 pairing for the development pilot profile.
/// @dev Key material is immutable after deployment. This does not approve that key,
/// reconstruct current statements, authenticate policy facts or consume nullifiers.
contract PilotGroth16Verifier {
    uint256 private constant Q =
        21888242871839275222246405745257275088696311157297823662689037894645226208583;
    uint256 private constant R =
        21888242871839275222246405745257275088548364400416034343698204186575808495617;

    struct VerificationKey {
        uint256[2] alpha;
        uint256[2][2] beta;
        uint256[2][2] gamma;
        uint256[2][2] delta;
        uint256[2][PILOT_SIGNAL_COUNT + 1] ic;
    }

    uint256 private immutable _alphaX;
    uint256 private immutable _alphaY;
    uint256 private immutable _betaX0;
    uint256 private immutable _betaX1;
    uint256 private immutable _betaY0;
    uint256 private immutable _betaY1;
    uint256 private immutable _gammaX0;
    uint256 private immutable _gammaX1;
    uint256 private immutable _gammaY0;
    uint256 private immutable _gammaY1;
    uint256 private immutable _deltaX0;
    uint256 private immutable _deltaX1;
    uint256 private immutable _deltaY0;
    uint256 private immutable _deltaY1;
    uint256 private immutable _ic0X;
    uint256 private immutable _ic0Y;
    uint256 private immutable _ic1X;
    uint256 private immutable _ic1Y;
    uint256 private immutable _ic2X;
    uint256 private immutable _ic2Y;
    uint256 private immutable _ic3X;
    uint256 private immutable _ic3Y;
    uint256 private immutable _ic4X;
    uint256 private immutable _ic4Y;
    uint256 private immutable _ic5X;
    uint256 private immutable _ic5Y;
    uint256 private immutable _ic6X;
    uint256 private immutable _ic6Y;
    uint256 private immutable _ic7X;
    uint256 private immutable _ic7Y;
    uint256 private immutable _ic8X;
    uint256 private immutable _ic8Y;
    bytes32 public immutable verificationKeyCommitment;
    bytes32 public immutable artifactManifestDigest;
    string public constant proofProfile = P.PROFILE;
    string public constant assurance = "development-unapproved";

    error InvalidCoordinate();
    error InvalidKey();
    error NoncanonicalSignal();

    constructor(VerificationKey memory key, bytes32 manifestDigest) {
        if (manifestDigest == bytes32(0)) revert InvalidKey();
        _validateG1(key.alpha);
        for (uint256 i; i < P.PILOT_PUBLIC_SIGNAL_COUNT + 1; ++i) _validateG1(key.ic[i]);
        _validateG2(key.beta);
        _validateG2(key.gamma);
        _validateG2(key.delta);
        if (
            key.gamma[0][0] == key.delta[0][0] && key.gamma[0][1] == key.delta[0][1]
                && key.gamma[1][0] == key.delta[1][0] && key.gamma[1][1] == key.delta[1][1]
        ) revert InvalidKey();
        _alphaX = key.alpha[0];
        _alphaY = key.alpha[1];
        _betaX0 = key.beta[0][0];
        _betaX1 = key.beta[0][1];
        _betaY0 = key.beta[1][0];
        _betaY1 = key.beta[1][1];
        _gammaX0 = key.gamma[0][0];
        _gammaX1 = key.gamma[0][1];
        _gammaY0 = key.gamma[1][0];
        _gammaY1 = key.gamma[1][1];
        _deltaX0 = key.delta[0][0];
        _deltaX1 = key.delta[0][1];
        _deltaY0 = key.delta[1][0];
        _deltaY1 = key.delta[1][1];
        _ic0X = key.ic[0][0];
        _ic0Y = key.ic[0][1];
        _ic1X = key.ic[1][0];
        _ic1Y = key.ic[1][1];
        _ic2X = key.ic[2][0];
        _ic2Y = key.ic[2][1];
        _ic3X = key.ic[3][0];
        _ic3Y = key.ic[3][1];
        _ic4X = key.ic[4][0];
        _ic4Y = key.ic[4][1];
        _ic5X = key.ic[5][0];
        _ic5Y = key.ic[5][1];
        _ic6X = key.ic[6][0];
        _ic6Y = key.ic[6][1];
        _ic7X = key.ic[7][0];
        _ic7Y = key.ic[7][1];
        _ic8X = key.ic[8][0];
        _ic8Y = key.ic[8][1];
        verificationKeyCommitment = keccak256(abi.encode(key));
        artifactManifestDigest = manifestDigest;
    }

    function _g1(uint256[2] memory p) private pure returns (Pairing.G1Point memory) {
        if (p[0] >= Q || p[1] >= Q) revert InvalidCoordinate();
        return Pairing.G1Point(p[0], p[1]);
    }

    function _g2(uint256[2][2] memory p) private pure returns (Pairing.G2Point memory) {
        for (uint256 i; i < 2; ++i) {
            for (uint256 j; j < 2; ++j) if (p[i][j] >= Q) revert InvalidCoordinate();
        }
        return Pairing.G2Point(p[0], p[1]);
    }

    function _validateG1(uint256[2] memory p) private view {
        if (p[0] == 0 && p[1] == 0) revert InvalidKey();
        Pairing.scalar_mul(_g1(p), 1); // Precompile validates curve membership.
    }

    function _validateG2(uint256[2][2] memory p) private view {
        if (p[0][0] == 0 && p[0][1] == 0 && p[1][0] == 0 && p[1][1] == 0) revert InvalidKey();
        Pairing.G1Point[] memory left = new Pairing.G1Point[](2);
        Pairing.G2Point[] memory right = new Pairing.G2Point[](2);
        left[0] = Pairing.P1();
        left[1] = Pairing.negate(Pairing.P1());
        right[0] = _g2(p);
        right[1] = right[0];
        if (!Pairing.pairing(left, right)) revert InvalidKey();
    }

    function _acc(
        Pairing.G1Point memory accumulator,
        uint256 x,
        uint256 y,
        uint256 signal
    ) private view returns (Pairing.G1Point memory) {
        if (signal >= R) revert NoncanonicalSignal();
        return Pairing.add(accumulator, Pairing.scalar_mul(Pairing.G1Point(x, y), signal));
    }

    /// @dev G2 coordinates use EVM precompile order, the reverse of snarkjs JSON pairs.
    /// Invalid encodings may revert; false means a well-encoded failed pairing.
    function verifyProof(
        uint256[2] calldata a, uint256[2][2] calldata b, uint256[2] calldata c,
        uint256[PILOT_SIGNAL_COUNT] calldata signals
    ) external view returns (bool) {
        // Check before negation so noncanonical y + Q cannot be silently reduced.
        Pairing.G1Point memory pointA = _g1(a);
        Pairing.G2Point memory pointB = _g2(b);
        Pairing.G1Point memory pointC = _g1(c);
        // Constructor validation guarantees all immutable VK coordinates are < Q and on-curve.
        Pairing.G1Point memory accumulator = Pairing.G1Point(_ic0X, _ic0Y);
        accumulator = _acc(accumulator, _ic1X, _ic1Y, signals[0]);
        accumulator = _acc(accumulator, _ic2X, _ic2Y, signals[1]);
        accumulator = _acc(accumulator, _ic3X, _ic3Y, signals[2]);
        accumulator = _acc(accumulator, _ic4X, _ic4Y, signals[3]);
        accumulator = _acc(accumulator, _ic5X, _ic5Y, signals[4]);
        accumulator = _acc(accumulator, _ic6X, _ic6Y, signals[5]);
        accumulator = _acc(accumulator, _ic7X, _ic7Y, signals[6]);
        accumulator = _acc(accumulator, _ic8X, _ic8Y, signals[7]);
        return Pairing.pairingProd4(
            Pairing.negate(pointA), pointB,
            Pairing.G1Point(_alphaX, _alphaY),
            Pairing.G2Point([_betaX0, _betaX1], [_betaY0, _betaY1]),
            accumulator,
            Pairing.G2Point([_gammaX0, _gammaX1], [_gammaY0, _gammaY1]),
            pointC,
            Pairing.G2Point([_deltaX0, _deltaX1], [_deltaY0, _deltaY1])
        );
    }
}
