// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IRoundOracle} from "./interfaces/IRoundOracle.sol";
import {IChronosHook} from "./interfaces/IChronosHook.sol";

/**
 * @title ChronosRegistry
 * @notice Public registry of GMG Chronos time capsules.
 *
 *  - `seal` anchors a capsule's commitment and unlock round on-chain. The block
 *    timestamp proves the content was fixed no later than `sealedAt`.
 *  - After the beacon round is reached (per the oracle), anyone who can decrypt the
 *    capsule off-chain may `reveal` it: the registry checks
 *        keccak256(abi.encodePacked(salt, revealData)) == commitment
 *    and then calls the capsule's optional hook. There is no privileged unlocker.
 *
 * A failing hook never blocks a reveal; it is recorded and can be retried by anyone.
 */
contract ChronosRegistry {
    struct Capsule {
        address creator;
        uint64 round;
        uint64 sealedAt;
        bool revealed;
        bool hookExecuted;
        address hook;
        bytes32 commitment;
        string uri;
        bytes hookData;
    }

    IRoundOracle public immutable oracle;
    mapping(bytes32 key => Capsule) private _capsules;
    mapping(bytes32 key => bytes) private _revealData;
    uint256 public capsuleCount;

    event CapsuleSealed(
        bytes32 indexed key,
        address indexed creator,
        uint64 indexed round,
        bytes32 commitment,
        string uri,
        address hook
    );
    event CapsuleRevealed(bytes32 indexed key, address indexed revealer, bytes revealData);
    event HookExecuted(bytes32 indexed key, address indexed hook);
    event HookFailed(bytes32 indexed key, address indexed hook, bytes reason);

    error CapsuleExists(bytes32 key);
    error UnknownCapsule(bytes32 key);
    error InvalidRound();
    error EmptyCommitment();
    error RoundNotReached(uint64 round, uint256 unlockTime);
    error AlreadyRevealed(bytes32 key);
    error CommitmentMismatch();
    error NothingToRetry(bytes32 key);

    constructor(IRoundOracle oracle_) {
        oracle = oracle_;
    }

    /// @notice Key under which `creator`'s capsule `clientId` is stored. Scoped by creator,
    ///         so nobody can front-run a seal transaction and squat its key.
    function capsuleKey(address creator, bytes32 clientId) public pure returns (bytes32) {
        return keccak256(abi.encode(creator, clientId));
    }

    function seal(
        bytes32 clientId,
        uint64 round,
        bytes32 commitment,
        string calldata uri,
        address hook,
        bytes calldata hookData
    ) external returns (bytes32 key) {
        if (round == 0 || oracle.roundTime(round) <= block.timestamp) revert InvalidRound();
        if (commitment == bytes32(0)) revert EmptyCommitment();
        key = capsuleKey(msg.sender, clientId);
        if (_capsules[key].creator != address(0)) revert CapsuleExists(key);

        _capsules[key] = Capsule({
            creator: msg.sender,
            round: round,
            sealedAt: uint64(block.timestamp),
            revealed: false,
            hookExecuted: false,
            hook: hook,
            commitment: commitment,
            uri: uri,
            hookData: hookData
        });
        unchecked {
            capsuleCount++;
        }
        emit CapsuleSealed(key, msg.sender, round, commitment, uri, hook);
    }

    /// @notice Reveal a capsule once its round is reached. Callable by anyone.
    function reveal(bytes32 key, bytes32 salt, bytes calldata revealData) external {
        Capsule storage c = _capsules[key];
        if (c.creator == address(0)) revert UnknownCapsule(key);
        if (c.revealed) revert AlreadyRevealed(key);
        if (!oracle.isRoundReached(c.round)) revert RoundNotReached(c.round, oracle.roundTime(c.round));
        if (keccak256(abi.encodePacked(salt, revealData)) != c.commitment) revert CommitmentMismatch();

        c.revealed = true;
        _revealData[key] = revealData;
        emit CapsuleRevealed(key, msg.sender, revealData);

        if (c.hook != address(0)) _runHook(key, c);
    }

    /// @notice Re-run a hook that failed during reveal (e.g. out of gas). Callable by anyone.
    function retryHook(bytes32 key) external {
        Capsule storage c = _capsules[key];
        if (!c.revealed || c.hook == address(0) || c.hookExecuted) revert NothingToRetry(key);
        _runHook(key, c);
    }

    function _runHook(bytes32 key, Capsule storage c) private {
        try IChronosHook(c.hook).onReveal(key, c.creator, _revealData[key], c.hookData) {
            c.hookExecuted = true;
            emit HookExecuted(key, c.hook);
        } catch (bytes memory reason) {
            emit HookFailed(key, c.hook, reason);
        }
    }

    function getCapsule(bytes32 key) external view returns (Capsule memory) {
        return _capsules[key];
    }

    function revealedData(bytes32 key) external view returns (bytes memory) {
        return _revealData[key];
    }

    /// @notice What was committed, by whom, and since when.
    function proofOfExistence(bytes32 key)
        external
        view
        returns (address creator, bytes32 commitment, uint64 sealedAt, uint64 round, bool revealed)
    {
        Capsule storage c = _capsules[key];
        if (c.creator == address(0)) revert UnknownCapsule(key);
        return (c.creator, c.commitment, c.sealedAt, c.round, c.revealed);
    }

    function isRevealable(bytes32 key) external view returns (bool) {
        Capsule storage c = _capsules[key];
        return c.creator != address(0) && !c.revealed && oracle.isRoundReached(c.round);
    }
}
