// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IChronosHook} from "../interfaces/IChronosHook.sol";

/// @dev Records the last reveal it received (tests / example of a game "unlock" hook).
contract RecordingHook is IChronosHook {
    bytes32 public lastKey;
    address public lastCreator;
    bytes public lastRevealData;
    bytes public lastHookData;
    uint256 public calls;

    event Unlocked(bytes32 indexed key, bytes revealData);

    function onReveal(bytes32 key, address creator, bytes calldata revealData, bytes calldata hookData) external {
        lastKey = key;
        lastCreator = creator;
        lastRevealData = revealData;
        lastHookData = hookData;
        calls++;
        emit Unlocked(key, revealData);
    }
}

/// @dev Fails until switched on. Used to test HookFailed / retryHook.
contract FlakyHook is IChronosHook {
    bool public enabled;
    uint256 public calls;

    function enable() external {
        enabled = true;
    }

    function onReveal(bytes32, address, bytes calldata, bytes calldata) external {
        require(enabled, "hook disabled");
        calls++;
    }
}

/// @dev Mock oracle with a manually-set reached round (no BLS), for unit tests.
contract MockRoundOracle {
    uint64 public reached;
    uint64 public immutable genesisTime;
    uint64 public immutable period;

    constructor(uint64 genesisTime_, uint64 period_) {
        genesisTime = genesisTime_;
        period = period_;
    }

    function setReached(uint64 round) external {
        reached = round;
    }

    function isRoundReached(uint64 round) external view returns (bool) {
        return round <= reached;
    }

    function roundTime(uint64 round) external view returns (uint256) {
        return uint256(genesisTime) + uint256(round == 0 ? 0 : round - 1) * period;
    }
}
