// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

/// @notice Source of truth for "has beacon round N been emitted?".
interface IRoundOracle {
    /// @notice True once the beacon for `round` exists (and thus time locks for it are decryptable).
    function isRoundReached(uint64 round) external view returns (bool);

    /// @notice Unix time at which `round` is scheduled.
    function roundTime(uint64 round) external view returns (uint256);
}
