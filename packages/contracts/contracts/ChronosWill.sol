// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

/**
 * @title ChronosWill
 * @notice Digital will: a dead-man's switch for ETH, paired with a Chronos capsule
 *         (the "letter") registered in `ChronosRegistry`.
 *
 * The owner proves liveness with `heartbeat()`. If no heartbeat arrives for
 * `heartbeatInterval`, anyone may `execute()`, which credits each heir with its
 * basis-point share; heirs then `withdraw()`.
 *
 * The funds stay revocable while the owner is alive (they can withdraw, change heirs,
 * or keep sending heartbeats). The letter is not: once its beacon round is reached, the
 * capsule opens for its recipients and cannot be cancelled. Seal it with a recipients or
 * threshold policy and a date the owner accepts.
 */
contract ChronosWill {
    address public immutable owner;
    uint64 public heartbeatInterval;
    uint64 public lastHeartbeat;
    bool public executed;

    address[] private _heirs;
    uint16[] private _sharesBps;

    /// @notice Optional link to the will's letter in a ChronosRegistry.
    address public letterRegistry;
    bytes32 public letterCapsule;

    mapping(address heir => uint256) public pendingWithdrawals;
    bool private _locked;

    event Heartbeat(uint64 at, uint64 nextDeadline);
    event HeirsUpdated(address[] heirs, uint16[] sharesBps);
    event LetterLinked(address indexed registry, bytes32 indexed capsuleKey);
    event Deposited(address indexed from, uint256 amount);
    event WillExecuted(address indexed executor, uint256 total);
    event Withdrawal(address indexed account, uint256 amount);

    error NotOwner();
    error AlreadyExecuted();
    error OwnerStillAlive(uint256 deadline);
    error InvalidHeirs();
    error InvalidInterval();
    error NothingToWithdraw();
    error TransferFailed();
    error Reentrancy();

    modifier onlyOwner() {
        if (msg.sender != owner) revert NotOwner();
        _;
    }

    modifier notExecuted() {
        if (executed) revert AlreadyExecuted();
        _;
    }

    modifier nonReentrant() {
        if (_locked) revert Reentrancy();
        _locked = true;
        _;
        _locked = false;
    }

    constructor(
        address[] memory heirs_,
        uint16[] memory sharesBps_,
        uint64 heartbeatInterval_,
        address letterRegistry_,
        bytes32 letterCapsule_
    ) payable {
        owner = msg.sender;
        _setHeirs(heirs_, sharesBps_);
        if (heartbeatInterval_ < 1 days) revert InvalidInterval();
        heartbeatInterval = heartbeatInterval_;
        lastHeartbeat = uint64(block.timestamp);
        letterRegistry = letterRegistry_;
        letterCapsule = letterCapsule_;
        if (msg.value > 0) emit Deposited(msg.sender, msg.value);
        if (letterRegistry_ != address(0)) emit LetterLinked(letterRegistry_, letterCapsule_);
    }

    receive() external payable notExecuted {
        emit Deposited(msg.sender, msg.value);
    }

    function heartbeat() public onlyOwner notExecuted {
        lastHeartbeat = uint64(block.timestamp);
        emit Heartbeat(lastHeartbeat, uint64(deadline()));
    }

    function setHeirs(address[] calldata heirs_, uint16[] calldata sharesBps_) external onlyOwner notExecuted {
        _setHeirs(heirs_, sharesBps_);
        heartbeat();
    }

    function setHeartbeatInterval(uint64 interval) external onlyOwner notExecuted {
        if (interval < 1 days) revert InvalidInterval();
        heartbeatInterval = interval;
        heartbeat();
    }

    function linkLetter(address registry, bytes32 capsuleKey) external onlyOwner notExecuted {
        letterRegistry = registry;
        letterCapsule = capsuleKey;
        emit LetterLinked(registry, capsuleKey);
        heartbeat();
    }

    /// @notice The owner can take funds back at any time before execution.
    function ownerWithdraw(uint256 amount) external onlyOwner notExecuted nonReentrant {
        (bool ok, ) = owner.call{value: amount}("");
        if (!ok) revert TransferFailed();
        lastHeartbeat = uint64(block.timestamp);
    }

    function deadline() public view returns (uint256) {
        return uint256(lastHeartbeat) + heartbeatInterval;
    }

    function isExecutable() external view returns (bool) {
        return !executed && block.timestamp > deadline();
    }

    /// @notice Callable by anyone once the owner has missed the heartbeat deadline.
    function execute() external notExecuted {
        uint256 d = deadline();
        if (block.timestamp <= d) revert OwnerStillAlive(d);
        executed = true;
        uint256 total = address(this).balance;
        uint256 distributed;
        uint256 n = _heirs.length;
        for (uint256 i = 0; i < n; i++) {
            uint256 part = i == n - 1 ? total - distributed : (total * _sharesBps[i]) / 10_000;
            distributed += part;
            pendingWithdrawals[_heirs[i]] += part;
        }
        emit WillExecuted(msg.sender, total);
    }

    function withdraw() external nonReentrant {
        uint256 amount = pendingWithdrawals[msg.sender];
        if (amount == 0) revert NothingToWithdraw();
        pendingWithdrawals[msg.sender] = 0;
        (bool ok, ) = msg.sender.call{value: amount}("");
        if (!ok) revert TransferFailed();
        emit Withdrawal(msg.sender, amount);
    }

    function heirs() external view returns (address[] memory, uint16[] memory) {
        return (_heirs, _sharesBps);
    }

    function _setHeirs(address[] memory heirs_, uint16[] memory sharesBps_) private {
        uint256 n = heirs_.length;
        if (n == 0 || n != sharesBps_.length || n > 50) revert InvalidHeirs();
        uint256 sum;
        for (uint256 i = 0; i < n; i++) {
            if (heirs_[i] == address(0) || sharesBps_[i] == 0) revert InvalidHeirs();
            sum += sharesBps_[i];
        }
        if (sum != 10_000) revert InvalidHeirs();
        _heirs = heirs_;
        _sharesBps = sharesBps_;
        emit HeirsUpdated(heirs_, sharesBps_);
    }
}
