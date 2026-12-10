// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

/// @notice Contract executed by `ChronosRegistry` when a capsule is revealed on-chain.
interface IChronosHook {
    /**
     * @param key         registry capsule key
     * @param creator     account that sealed the capsule
     * @param revealData  data proven against the capsule's commitment
     * @param hookData    opaque configuration stored at seal time
     */
    function onReveal(bytes32 key, address creator, bytes calldata revealData, bytes calldata hookData) external;
}
