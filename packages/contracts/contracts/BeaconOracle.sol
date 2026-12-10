// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IRoundOracle} from "./interfaces/IRoundOracle.sol";

/**
 * @title BeaconOracle
 * @notice Trustless on-chain clock and randomness source backed by a threshold-BLS
 *         beacon network (scheme bls12381-g1sig-rfc9380: signatures on G1, RFC 9380).
 *         One oracle serves one network: its group public key is fixed at deployment.
 *
 * Anyone may submit a beacon. It is accepted only if its BLS signature verifies
 * against the pinned group public key, using the EIP-2537 BLS12-381 precompiles
 * (Prague / Pectra). Because rounds are monotonic, a verified beacon for round N
 * proves every round <= N has been emitted, and so that time locks for those
 * rounds can be decrypted.
 *
 * On chains without EIP-2537 the oracle can be deployed with `clockFallback`,
 * in which case `isRoundReached` also accepts block.timestamp >= roundTime(round).
 */
contract BeaconOracle is IRoundOracle {
    address private constant MODEXP = address(0x05);
    address private constant G1ADD = address(0x0b);
    address private constant PAIRING = address(0x0f);
    address private constant MAP_FP_TO_G1 = address(0x10);

    // BLS12-381 base field modulus p, as a 64-byte EIP-2537 field element (hi, lo words).
    bytes32 private constant P_HI = 0x000000000000000000000000000000001a0111ea397fe69a4b1ba7b6434bacd7;
    bytes32 private constant P_LO = 0x64774b84f38512bf6730d2a0f6b0f6241eabfffeb153ffffb9feffffffffaaab;
    // (p - 1) / 2, used to decode the "sort" flag of compressed points.
    uint256 private constant HALF_HI = 0x0d0088f51cbff34d258dd3db21a5d66b;
    uint256 private constant HALF_LO = 0xb23ba5c279c2895fb39869507b587b120f55ffff58a9ffffdcff7fffffffd555;

    /// @dev -G2 generator, EIP-2537 encoded (x.c0, x.c1, y.c0, y.c1).
    bytes private constant NEG_G2 =
        hex"00000000000000000000000000000000024aa2b2f08f0a91260805272dc51051c6e47ad4fa403b02b4510b647ae3d1770bac0326a805bbefd48056c8c121bdb80000000000000000000000000000000013e02b6052719f607dacd3a088274f65596bd0d09920b61ab5da61bbdc7f5049334cf11213945d57e5ac7d055d042b7e000000000000000000000000000000000d1b3cc2c7027888be51d9ef691d77bcb679afda66c73f17f9ee3837a55024f78c71363275a75d75d86bab79f74782aa0000000000000000000000000000000013fa4d4a0ad8b1ce186ed5061789213d993923066dddaf1040bc3ff59f825c78df74f2d75467e25e0f55f8a00fa030ed";

    bytes private constant DST = "BLS_SIG_BLS12381G1_XMD:SHA-256_SSWU_RO_NUL_";

    bytes32 public immutable chainHash;
    uint64 public immutable genesisTime;
    uint64 public immutable period;
    bool public immutable clockFallback;
    /// @dev Group public key, G2, EIP-2537 encoded (256 bytes).
    bytes private _publicKey;

    uint64 public latestVerifiedRound;
    mapping(uint64 round => bytes32) public randomness;

    event BeaconVerified(uint64 indexed round, bytes32 randomness, address indexed submitter);

    error InvalidPublicKey();
    error InvalidSignatureEncoding();
    error InvalidSignature();
    error PrecompileFailed(address precompile);

    constructor(bytes32 chainHash_, uint64 genesisTime_, uint64 period_, bytes memory publicKey_, bool clockFallback_) {
        if (publicKey_.length != 256) revert InvalidPublicKey();
        chainHash = chainHash_;
        genesisTime = genesisTime_;
        period = period_;
        _publicKey = publicKey_;
        clockFallback = clockFallback_;
    }

    /// @notice Unix time at which `round` is emitted (round 1 == genesis).
    function roundTime(uint64 round) public view returns (uint256) {
        if (round == 0) return genesisTime;
        return uint256(genesisTime) + uint256(round - 1) * period;
    }

    /// @notice Round expected at the current block timestamp (0 before genesis).
    function currentRound() public view returns (uint64) {
        if (block.timestamp < genesisTime) return 0;
        return uint64((block.timestamp - genesisTime) / period + 1);
    }

    /// @inheritdoc IRoundOracle
    function isRoundReached(uint64 round) external view returns (bool) {
        if (round <= latestVerifiedRound) return true;
        return clockFallback && block.timestamp >= roundTime(round);
    }

    function publicKey() external view returns (bytes memory) {
        return _publicKey;
    }

    /**
     * @notice Submit a beacon. Permissionless; reverts unless the BLS signature is valid.
     * @param round          beacon round
     * @param sigCompressed  48-byte compressed G1 signature, exactly as published by the network
     * @param sigPoint       the same point uncompressed, EIP-2537 encoded (128 bytes)
     * @return rand          sha256(sigCompressed), the beacon's randomness
     */
    function submitBeacon(uint64 round, bytes calldata sigCompressed, bytes calldata sigPoint)
        external
        returns (bytes32 rand)
    {
        if (!verifyBeacon(round, sigCompressed, sigPoint)) revert InvalidSignature();
        rand = sha256(sigCompressed);
        if (randomness[round] == bytes32(0)) {
            randomness[round] = rand;
            emit BeaconVerified(round, rand, msg.sender);
        }
        if (round > latestVerifiedRound) latestVerifiedRound = round;
    }

    /// @notice Pure verification of a beacon (no state change).
    function verifyBeacon(uint64 round, bytes calldata sigCompressed, bytes calldata sigPoint)
        public
        view
        returns (bool)
    {
        _checkCompressedMatchesPoint(sigCompressed, sigPoint);
        bytes memory h = hashToPoint(round);
        (bool ok, bytes memory out) = PAIRING.staticcall(abi.encodePacked(sigPoint, NEG_G2, h, _publicKey));
        // The pairing precompile rejects points that are off-curve or outside the subgroup.
        if (!ok || out.length != 32) return false;
        return abi.decode(out, (uint256)) == 1;
    }

    // Hash to curve: RFC 9380, BLS12381G1_XMD:SHA-256_SSWU_RO_

    /// @notice The message the network signs for a round: sha256(uint64 round, big-endian).
    function roundMessage(uint64 round) public pure returns (bytes32) {
        return sha256(abi.encodePacked(round));
    }

    /// @notice hash_to_field(msg, 2): two field elements, EIP-2537 encoded (64 bytes each).
    function hashToField(bytes32 message) public view returns (bytes memory u0, bytes memory u1) {
        bytes memory dstPrime = abi.encodePacked(DST, uint8(DST.length));
        // expand_message_xmd with len_in_bytes = 128 (ell = 4)
        bytes32 b0 = sha256(abi.encodePacked(bytes32(0), bytes32(0), message, uint16(128), uint8(0), dstPrime));
        bytes32 b1 = sha256(abi.encodePacked(b0, uint8(1), dstPrime));
        bytes32 b2 = sha256(abi.encodePacked(b0 ^ b1, uint8(2), dstPrime));
        bytes32 b3 = sha256(abi.encodePacked(b0 ^ b2, uint8(3), dstPrime));
        bytes32 b4 = sha256(abi.encodePacked(b0 ^ b3, uint8(4), dstPrime));
        u0 = _modP(b1, b2);
        u1 = _modP(b3, b4);
    }

    /// @notice H(m) for `round` as an EIP-2537 G1 point (128 bytes).
    function hashToPoint(uint64 round) public view returns (bytes memory) {
        (bytes memory u0, bytes memory u1) = hashToField(roundMessage(round));
        bytes memory q0 = _call(MAP_FP_TO_G1, u0, 128);
        bytes memory q1 = _call(MAP_FP_TO_G1, u1, 128);
        return _call(G1ADD, abi.encodePacked(q0, q1), 128);
    }

    /// @dev 512-bit big-endian integer (hi||lo) mod p via the MODEXP precompile (exponent 1).
    function _modP(bytes32 hi, bytes32 lo) private view returns (bytes memory) {
        return _call(MODEXP, abi.encodePacked(uint256(64), uint256(1), uint256(64), hi, lo, uint8(1), P_HI, P_LO), 64);
    }

    function _call(address precompile, bytes memory input, uint256 outLen) private view returns (bytes memory out) {
        bool ok;
        (ok, out) = precompile.staticcall(input);
        if (!ok || out.length != outLen) revert PrecompileFailed(precompile);
    }

    /// @dev Ensures the uncompressed point is the same point the network published (x and sign of y).
    function _checkCompressedMatchesPoint(bytes calldata c, bytes calldata pt) private pure {
        if (c.length != 48 || pt.length != 128) revert InvalidSignatureEncoding();
        uint8 flags = uint8(c[0]);
        // compressed = 1, infinity = 0
        if (flags & 0x80 == 0 || flags & 0x40 != 0) revert InvalidSignatureEncoding();
        uint256 xHi = (uint256(bytes32(c[0:16])) >> 128) & ((uint256(1) << 125) - 1);
        uint256 xLo = uint256(bytes32(c[16:48]));
        if (uint256(bytes32(pt[0:32])) != xHi || uint256(bytes32(pt[32:64])) != xLo) {
            revert InvalidSignatureEncoding();
        }
        uint256 yHi = uint256(bytes32(pt[64:96]));
        uint256 yLo = uint256(bytes32(pt[96:128]));
        bool yIsLarger = yHi > HALF_HI || (yHi == HALF_HI && yLo > HALF_LO);
        if ((flags & 0x20 != 0) != yIsLarger) revert InvalidSignatureEncoding();
    }
}
